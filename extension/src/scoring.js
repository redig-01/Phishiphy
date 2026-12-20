// Applies validation-fitted temperature scaling to a raw phishing probability
export function applyTemperature(rawPhishingProb, temperature = 1.0) {
    const safeTemp = temperature > 0 ? temperature : 1.0;
    const clamped = Math.min(1 - 1e-7, Math.max(1e-7, rawPhishingProb));
    const logit = Math.log(clamped / (1 - clamped));
    const scaled = logit / safeTemp;
    return 1 / (1 + Math.exp(-scaled));
}

// Lightweight local cue extractor to make AI verdicts easier to understand
export function explainAiSignals(rawEmail) {
    const text = rawEmail || "";
    const cues = [];
    const cueChecks = [
        { pattern: /\b(send|reply|provide|enter|confirm|verify|share|submit).{0,25}\b(password|passcode|pin|credentials|ssn|social security)\b/i, label: "Requests sensitive credentials or login details" },
        { pattern: /\b(gift\s+cards?|wire\s+transfer|send\s+(me\s+)?the\s+codes|bitcoin|crypto\s+wallet)\b/i, label: "Mentions unusual payment methods (gift card, wire, or crypto)" },
        { pattern: /\b(account\s+(has\s+been\s+)?(locked|suspended|closed|disabled|terminated)|final\s+warning|within\s+\d+\s+hours|act\s+now\s+or|avoid\s+suspension)\b/i, label: "Uses urgency or account-threat pressure" },
        { pattern: /\b(click\s+(here|below|the\s+link)\s+to\s+(verify|confirm|unlock|sign\s+in)|verify\s+your\s+(account|identity)\s+(now|immediately|below))\b/i, label: "Prompts you to verify or sign in via an action link" },
    ];

    for (const check of cueChecks) {
        if (check.pattern.test(text)) {
            cues.push(check.label);
        }
    }

    const sentences = text.split(/(?<=[.!?])\s+|\n+/).map(s => s.trim()).filter(s => s.length >= 15);
    let bestSentence = "";
    let bestHits = 0;
    for (const sentence of sentences) {
        let hits = 0;
        for (const check of cueChecks) {
            if (check.pattern.test(sentence)) hits += 1;
        }
        if (hits > bestHits) {
            bestHits = hits;
            bestSentence = sentence.length > 140 ? sentence.slice(0, 137) + "..." : sentence;
        }
    }

    if (bestSentence) {
        cues.push(`Flagged excerpt: "${bestSentence}"`);
    }
    return cues;
}

// Blends Layer 1 rule score with calibrated Layer 2 ML probability and DOM auth context into a 3-tier verdict
export function combineScores({ ruleResult, mlProb, calibration, isAllowlisted = false, rawEmail = "", emailMeta = {} }) {
    const cal = calibration || {
        temperature: 1.0,
        suspiciousThreshold: 0.35,
        phishingThreshold: 0.60,
    };

    const calibratedProb = applyTemperature(mlProb ?? 0, cal.temperature);
    const mlScore = calibratedProb * 100;
    const mlRisk = Math.round(mlScore);

    // allowlist overrides soft cues and AI, but never hides a hard-blocked link or dangerous attachment
    if (isAllowlisted && !ruleResult.hardBlock && !ruleResult.hasDangerousAttachment) {
        return {
            verdict: "SAFE",
            color: "green",
            risk: 0,
            mlRisk,
            reasons: ["Sender domain is in your local allowlist"],
            source: "Allowlist",
        };
    }

    if (ruleResult.hardBlock) {
        return {
            verdict: "PHISHING",
            color: "red",
            risk: Math.max(95, mlRisk),
            mlRisk,
            reasons: ruleResult.signals,
            source: "Rule Engine + Local AI",
        };
    }

    const aiCues = explainAiSignals(rawEmail);
    const structuralScore = ruleResult.structuralScore ?? ruleResult.ruleScore ?? 0;
    const keywordScore = ruleResult.keywordScore ?? 0;
    const structuralBoost = Math.min(65, structuralScore);
    const keywordBoost = Math.min(25, keywordScore);
    const combinedRuleBoost = Math.min(75, structuralBoost + keywordBoost);
    let risk = Math.min(100, Math.round(mlScore + combinedRuleBoost * (1 - mlScore / 100)));

    // multi-signal structural convergence escalates directly without waiting on ML
    if (structuralScore >= 70) {
        risk = Math.max(risk, 85);
    }

    // apply context dampening ONLY when zero structural red flags and no dangerous attachment fired
    const hasAuthOrPromoCue = Boolean(emailMeta.hasUnsubscribe || emailMeta.hasVerifiedBadge);
    const cleanCorporate = Boolean(
        ruleResult.senderDomain &&
        !ruleResult.isFreeWebmail &&
        aiCues.length === 0
    );
    if (!ruleResult.hardBlock && !ruleResult.hasDangerousAttachment && structuralScore === 0) {
        if (cleanCorporate && ruleResult.linksMatchSender === true && hasAuthOrPromoCue) {
            // All links stay on the sender's own brand + mail-client verified Unsubscribe/badge + zero structural/AI cues
            risk = Math.max(0, risk - 40);
        } else {
            if (ruleResult.linksMatchSender === true && calibratedProb < 0.92) {
                risk = Math.max(0, risk - 15);
            }
            if (cleanCorporate && hasAuthOrPromoCue && calibratedProb < 0.96) {
                risk = Math.max(0, risk - 20);
            }
        }
    }

    const phishingPct = Math.round(cal.phishingThreshold * 100);
    const suspiciousPct = Math.round(cal.suspiciousThreshold * 100);

    let verdict = "SAFE";
    let color = "green";
    if (risk >= phishingPct) {
        verdict = "PHISHING";
        color = "red";
    } else if (risk >= suspiciousPct) {
        verdict = "SUSPICIOUS";
        color = "amber";
    }

    const reasons = [...(ruleResult.signals || [])];
    if (verdict !== "SAFE") {
        for (const cue of aiCues) {
            if (!reasons.includes(cue)) reasons.push(cue);
        }
        if (reasons.length === 0) {
            reasons.push("Local AI detected phrasing patterns common in phishing emails");
        }
    } else if (reasons.length === 0) {
        reasons.push("No suspicious patterns detected by local AI");
    }

    const source = ruleResult.signals && ruleResult.signals.length > 0
        ? "Rule Engine + Local AI"
        : "Local AI";

    return { verdict, color, risk, mlRisk, reasons, source };
}
