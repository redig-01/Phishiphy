import { pipeline, env } from "./lib/transformers.min.js";
import { emailCleaner, splitIntoChunks } from "./cleaner.js";
import { checkRules } from "./rules.js";
import { combineScores } from "./scoring.js";

// force 100% local offline inference using bundled model and WASM files
env.allowRemoteModels = false;
env.allowLocalModels = true;
env.localModelPath = chrome.runtime.getURL("");
env.backends.onnx.wasm.wasmPaths = chrome.runtime.getURL("src/lib/");

let modelStatus = "loading";
let initError = null;
let chromeModel = null;
let rules = null;
let calibration = null;
let threatBloom = null;

async function initializeOfflineEngine() {
    try {
        const [loadedModel, rulesResp, calResp, bloomResp] = await Promise.all([
            pipeline("text-classification", "model-chrome", { dtype: "q8" }),
            fetch(chrome.runtime.getURL("data/rules.json")),
            fetch(chrome.runtime.getURL("data/calibration.json")),
            fetch(chrome.runtime.getURL("data/threat-bloom.json")).catch(() => null),
        ]);
        chromeModel = loadedModel;
        rules = await rulesResp.json();
        calibration = await calResp.json();
        if (bloomResp && bloomResp.ok) {
            threatBloom = await bloomResp.json();
        }
        modelStatus = "ready";
    } catch (error) {
        modelStatus = "error";
        initError = error && error.message ? error.message : String(error);
    }
}

const initPromise = initializeOfflineEngine();

async function runPhishingScan({ rawEmail, emailMeta = {}, allowlist = [] }) {
    await initPromise;
    if (modelStatus !== "ready") {
        throw new Error(initError || "Local model failed to load");
    }

    const startTimer = performance.now();
    const ruleResult = checkRules(rawEmail, rules, emailMeta, threatBloom);

    const normalizedAllowlist = new Set(allowlist.map(domain => domain.toLowerCase()));
    const isAllowlisted = Boolean(
        ruleResult.senderDomain && normalizedAllowlist.has(ruleResult.senderDomain)
    );

    let mlProb = 0;
    const skipMl = ruleResult.hardBlock
        || (!isAllowlisted && (ruleResult.structuralScore || 0) >= 70)
        || (isAllowlisted && !ruleResult.hardBlock && !ruleResult.hasDangerousAttachment);
    if (!skipMl) {
        const emailCleaned = emailCleaner(rawEmail);
        const chunks = splitIntoChunks(emailCleaned, 200, 180, 2);
        const maxLength = calibration.maxLength || 256;
        const chunkProbs = [];

        for (const chunk of chunks) {
            if (!chunk) continue;
            const [prediction] = await chromeModel(chunk, { truncation: true, max_length: maxLength });
            const phishingProb = prediction.label === "LABEL_1"
                ? prediction.score
                : 1 - prediction.score;
            chunkProbs.push(phishingProb);
        }

        if (chunkProbs.length === 1) {
            mlProb = chunkProbs[0];
        } else if (chunkProbs.length >= 2) {
            const headProb = chunkProbs[0];
            const tailProb = chunkProbs[1];
            if (tailProb >= 0.92 && headProb >= 0.35) {
                mlProb = tailProb;
            } else {
                mlProb = 0.70 * headProb + 0.30 * tailProb;
            }
        }
    }

    const result = combineScores({
        ruleResult,
        mlProb,
        calibration,
        isAllowlisted,
        rawEmail,
        emailMeta,
    });

    const scanTimeMs = Math.round(performance.now() - startTimer);
    return {
        ...result,
        scanTimeMs,
        senderDomain: ruleResult.senderDomain || "",
        linkAlerts: ruleResult.linkAlerts || [],
        hasDangerousAttachment: Boolean(ruleResult.hasDangerousAttachment),
    };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || message.target !== "offscreen") {
        return false;
    }

    if (message.type === "GET_MODEL_STATUS") {
        sendResponse({ status: modelStatus, error: initError });
        return false;
    }

    if (message.type === "SCAN_EMAIL") {
        runPhishingScan(message.payload || {})
            .then(result => sendResponse({ ok: true, result }))
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    return false;
});
