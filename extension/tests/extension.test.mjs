import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { bloomHas } from "../src/bloom.js";
import { emailCleaner, splitIntoChunks } from "../src/cleaner.js";
import { checkBrandMatch, checkRules, getRootDomain, unwrapTrackingUrl } from "../src/rules.js";
import { applyTemperature, combineScores, explainAiSignals } from "../src/scoring.js";

const testDir = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(testDir, "..");
const rules = JSON.parse(fs.readFileSync(path.join(extRoot, "data/rules.json"), "utf8"));
const manifest = JSON.parse(fs.readFileSync(path.join(extRoot, "manifest.json"), "utf8"));
const bloomPath = path.join(extRoot, "data/threat-bloom.json");

test("emailCleaner matches clean2.py preprocessing rules", () => {
    const raw = "<style>.a{color:red;}</style><p>Hello&nbsp;WORLD! Reach me at user@monkey.org - #123</p>";
    assert.equal(emailCleaner(raw), "a hello world reach me at 123");
});

test("splitIntoChunks keeps short emails intact and caps long emails at 2 windows", () => {
    assert.deepEqual(splitIntoChunks("short sample email"), ["short sample email"]);
    const mediumWords = Array.from({ length: 225 }, (_, idx) => `w${idx}`).join(" ");
    assert.equal(splitIntoChunks(mediumWords).length, 1);
    const longWords = Array.from({ length: 420 }, (_, idx) => `w${idx}`).join(" ");
    const chunks = splitIntoChunks(longWords);
    assert.equal(chunks.length, 2);
    assert.ok(chunks[0].startsWith("w0 "));
    assert.ok(chunks[1].includes("w419"));
});

test("getRootDomain handles normal and multi-part ccTLD domains", () => {
    assert.equal(getRootDomain("login.paypal.com"), "paypal.com");
    assert.equal(getRootDomain("alerts.bank.co.uk"), "bank.co.uk");
    assert.equal(getRootDomain("shop.store.com.au"), "store.com.au");
});

test("unwrapTrackingUrl decodes AWS SES awstrack.me and flags malicious targets", () => {
    const sesLegit = "https://abc123.r.us-east-1.awstrack.me/L0/https:%2F%2Ftebex.io%2Freceipt/1/token";
    const unwrappedLegit = unwrapTrackingUrl(sesLegit, rules);
    assert.equal(unwrappedLegit.viaTracker, true);
    assert.equal(unwrappedLegit.opaqueTracker, false);
    assert.equal(unwrappedLegit.effectiveUrl, "https://tebex.io/receipt");

    const tebexRes = checkRules("Payment complete on XR Development", rules, {
        senderName: "Tebex",
        senderEmail: "support@tebex.io",
        links: [{ text: "tebex.io", href: sesLegit }],
    });
    assert.equal(tebexRes.hardBlock, false);
    assert.equal(tebexRes.ruleScore, 0);
    assert.equal(tebexRes.linksMatchSender, true);

    const sesBad = "https://abc123.r.us-east-1.awstrack.me/L0/https:%2F%2Fevil.sbs%2Flogin/1/token";
    const badRes = checkRules("Verify account", rules, {
        senderName: "Tebex",
        senderEmail: "support@tebex.io",
        links: [{ text: "tebex.io", href: sesBad }],
    });
    assert.ok(badRes.signals.some(s => s.includes("does not match real destination")));
    assert.ok(badRes.linkAlerts.some(a => a.severity === "hard" && a.targetDomain === "evil.sbs"));
});

test("opaque SendGrid tracker does not trigger link mismatch penalty", () => {
    const sgLink = "https://ct.sendgrid.net/ls/click?upn=opaque123";
    const res = checkRules("Monthly digest from our team", rules, {
        senderEmail: "news@examplecorp.com",
        links: [{ text: "examplecorp.com", href: sgLink }],
    });
    assert.equal(res.hardBlock, false);
    assert.equal(res.ruleScore, 0);
    assert.ok(!res.signals.some(s => s.includes("does not match")));
});

test("checkBrandMatch prevents substring false positives like purchase and pineapple", () => {
    assert.equal(checkBrandMatch("chase", "purchase.example.com", "example.com", ["chase.com"]), false);
    assert.equal(checkBrandMatch("chase", "showcase.io", "showcase.io", ["chase.com"]), false);
    assert.equal(checkBrandMatch("apple", "pineapple.com", "pineapple.com", ["apple.com"]), false);
    assert.equal(checkBrandMatch("apple", "snapple.com", "snapple.com", ["apple.com"]), false);

    assert.equal(checkBrandMatch("chase", "chase-verify.net", "chase-verify.net", ["chase.com"]), true);
    assert.equal(checkBrandMatch("chase", "chasebank.example.net", "example.net", ["chase.com"]), true);
    assert.equal(checkBrandMatch("paypal", "paypa1-login.com", "paypa1-login.com", ["paypal.com"]), true);
    assert.equal(checkBrandMatch("apple", "myapple-id.example.net", "example.net", ["apple.com"]), true);
});

test("attachment-only extensions (.html/.js/.zip) ignore normal body URLs", () => {
    const urlRes = checkRules("Visit https://www.53.com/content/fifth-third/en.html for details", rules, {
        senderEmail: "FifthThirdBank@53.com",
        links: [{ text: "View statement", href: "https://www.53.com/content/fifth-third/en.html" }],
    });
    assert.equal(urlRes.ruleScore, 0);
    assert.equal(urlRes.hasDangerousAttachment, false);

    const attachRes = checkRules("See attached statement", rules, {
        attachments: ["invoice.html"],
    });
    assert.equal(attachRes.hasDangerousAttachment, true);
    assert.ok(attachRes.signals.some(s => s.includes(".html")));
});

test("youtube.com and google.com share the google brand group", () => {
    const ytRes = checkRules("Import playlists on YouTube Music Premium", rules, {
        senderName: "YouTube Premium",
        senderEmail: "no-reply@youtube.com",
        links: [
            { text: "Import playlists", href: "https://music.youtube.com/transfer" },
            { text: "Privacy Policy", href: "https://policies.google.com/privacy" },
        ],
    });
    assert.equal(ytRes.hardBlock, false);
    assert.equal(ytRes.ruleScore, 0);
    assert.equal(ytRes.linksMatchSender, true);
});

test("checkRules hard-blocks exact blacklist, IP URLs, and @-authority spoofing", () => {
    assert.equal(checkRules("Visit https://sub.securinotice.start.page/login now", rules).hardBlock, true);
    assert.equal(checkRules("Go to securinotice.start.page to unlock", rules).hardBlock, true);
    assert.equal(checkRules("Docs at https://notsecurinotice.example.com/guide", rules).hardBlock, false);
    assert.equal(checkRules("Sign in at http://192.168.1.50/verify", rules).hardBlock, true);
    assert.equal(checkRules("Open https://paypal.com@evil.example/login", rules).hardBlock, true);
});

test("checkRules detects DOM spoofing, Reply-To mismatch, shorteners, double extensions, and word-boundary keywords", () => {
    const domResult = checkRules("Please review your invoice", rules, {
        senderName: "PayPal Security",
        senderEmail: "support@random-mailer.net",
        replyTo: "collector@other-domain.org",
        links: [{ text: "https://paypal.com/account", href: "https://evil-login.net/steal" }],
        attachments: ["invoice.pdf.exe"],
    });
    assert.equal(domResult.hardBlock, true);
    assert.ok(domResult.signals.some(s => s.includes("does not match real destination")));
    assert.ok(domResult.signals.some(s => s.includes("claims to be paypal")));
    assert.ok(domResult.signals.some(s => s.includes("Reply-To domain")));
    assert.ok(domResult.signals.some(s => s.includes("double-extension")));
    assert.equal(domResult.hasDangerousAttachment, true);

    assert.ok(checkRules("Click https://bit.ly/3abc123", rules).signals.some(s => s.toLowerCase().includes("shortener")));
    const kwRes = checkRules("Please update your payment information regarding your overdue invoice.", rules);
    assert.equal(kwRes.hardBlock, false);
    assert.equal(kwRes.structuralScore, 0);
    assert.equal(kwRes.keywordScore, 10);
    assert.equal(kwRes.ruleScore, 10);
});

test("typosquatting and confusables catch spoofs without flagging benign English domains", () => {
    assert.equal(checkBrandMatch("amazon", "arnazon.com", "arnazon.com", ["amazon.com"]), true);
    assert.equal(checkBrandMatch("paypal", "paypel.com", "paypel.com", ["paypal.com"]), true);
    assert.equal(checkBrandMatch("microsoft", "micr0sft.com", "micr0sft.com", ["microsoft.com"]), true);
    assert.equal(checkBrandMatch("chase", "chasse.com", "chasse.com", ["chase.com"]), true);
    assert.equal(checkBrandMatch("tebex", "tebexx.io", "tebexx.io", ["tebex.io"]), true);

    assert.equal(checkBrandMatch("steam", "stream.com", "stream.com", ["steampowered.com"]), false);
    assert.equal(checkBrandMatch("apple", "apply.com", "apply.com", ["apple.com"]), false);
    assert.equal(checkBrandMatch("chase", "phase.io", "phase.io", ["chase.com"]), false);
    assert.equal(checkBrandMatch("adobe", "above.com", "above.com", ["adobe.com"]), false);
    assert.equal(checkBrandMatch("stripe", "strike.com", "strike.com", ["stripe.com"]), false);
});

test("multi-word display spoofing, webmail BEC, HTML threats, URL checks, and quishing", () => {
    for (const [display, expected] of [
        ["Bank of America", "bank of america"],
        ["Fifth Third Bank", "fifth third"],
        ["Wells Fargo", "wells fargo"],
    ]) {
        const res = checkRules("Notice", rules, { senderName: display, senderEmail: "alerts@not-official.net" });
        assert.ok(res.signals.some(s => s.toLowerCase().includes(expected)), `Expected spoof signal for ${display}`);
    }

    const becRes = checkRules("Buy gift cards", rules, { senderName: "HR Payroll", senderEmail: "hr.pay@gmail.com" });
    assert.ok(becRes.signals.some(s => s.includes("free webmail")));

    const formRes = checkRules("Sign in below", rules, {
        senderEmail: "hr@corp-notice.net",
        forms: [{ action: "https://evil-post.net/submit", hasPasswordInput: true }],
    });
    assert.equal(formRes.hardBlock, true);

    const jsLinkRes = checkRules("Open doc", rules, {
        senderEmail: "doc@corp-notice.net",
        dangerousSchemes: ["javascript:void(0)"],
    });
    assert.equal(jsLinkRes.hardBlock, true);

    const pathRes = checkRules("Check https://portal.pages.dev/paypal/login?email=user@example.org", rules, {
        senderEmail: "notice@other.net",
    });
    assert.ok(pathRes.signals.some(s => s.includes("sign-in path")));
    assert.ok(pathRes.signals.some(s => s.includes("Free hosting site")));
    assert.ok(pathRes.signals.some(s => s.includes("pre-fills an email")));

    const quishRes = checkRules("Please scan the QR code to verify your account.", rules, {
        senderEmail: "alert@notice.xyz",
        hasEmbeddedImage: true,
    });
    assert.ok(quishRes.signals.some(s => s.includes("quishing")));
});

test("applyTemperature and combineScores handle calibration, unsubscribe dampening, and allowlist attachment safety", () => {
    const cooled = applyTemperature(0.9, 2.0);
    assert.ok(cooled < 0.9 && cooled > 0.5);

    const cal = { temperature: 1.0, suspiciousThreshold: 0.45, phishingThreshold: 0.65 };

    // promo with native Unsubscribe header, corporate sender, matching links, zero rules, and zero AI cues gets -40 dampening
    const promo = combineScores({
        ruleResult: { hardBlock: false, hasDangerousAttachment: false, ruleScore: 0, signals: [], senderDomain: "youtube.com", isFreeWebmail: false, linksMatchSender: true },
        mlProb: 0.85,
        calibration: cal,
        rawEmail: "Curated your playlists and don't want to start over? Import your playlists to YouTube Music.",
        emailMeta: { hasUnsubscribe: true },
    });
    assert.equal(promo.risk, 45); // 85 - 40 (combined corporate promo auth dampening)
    assert.equal(promo.verdict, "SUSPICIOUS");

    // high-confidence ML score (0.99) still receives -40 dampening when all 5 clean corporate-promo conditions hold
    const highMlPromo = combineScores({
        ruleResult: { hardBlock: false, hasDangerousAttachment: false, ruleScore: 0, signals: [], senderDomain: "youtube.com", isFreeWebmail: false, linksMatchSender: true },
        mlProb: 0.99,
        calibration: cal,
        rawEmail: "Curated your playlists and want to listen ad-free on YouTube Music?",
        emailMeta: { hasUnsubscribe: true },
    });
    assert.equal(highMlPromo.risk, 59);
    assert.equal(highMlPromo.verdict, "SUSPICIOUS");

    // credential cues (aiCues.length > 0) MUST prevent -40 dampening even with hasUnsubscribe + linksMatchSender
    const credPhish = combineScores({
        ruleResult: { hardBlock: false, hasDangerousAttachment: false, ruleScore: 0, signals: [], senderDomain: "corp.example", isFreeWebmail: false, linksMatchSender: true },
        mlProb: 0.99,
        calibration: cal,
        rawEmail: "Please send me your password right away.",
        emailMeta: { hasUnsubscribe: true },
    });
    assert.equal(credPhish.risk, 99);
    assert.equal(credPhish.verdict, "PHISHING");

    // free webmail sender MUST prevent -40 dampening even with hasUnsubscribe + linksMatchSender + zero cues
    const webmailSender = combineScores({
        ruleResult: { hardBlock: false, hasDangerousAttachment: false, ruleScore: 0, signals: [], senderDomain: "gmail.com", isFreeWebmail: true, linksMatchSender: true },
        mlProb: 0.99,
        calibration: cal,
        rawEmail: "Check out this special newsletter update.",
        emailMeta: { hasUnsubscribe: true },
    });
    assert.equal(webmailSender.risk, 99);
    assert.equal(webmailSender.verdict, "PHISHING");

    // never dampen if ruleScore > 0 or AI cues fire
    const flagged = combineScores({
        ruleResult: { hardBlock: false, hasDangerousAttachment: false, ruleScore: 15, signals: ["shortener"], senderDomain: "example.com", isFreeWebmail: false },
        mlProb: 0.80,
        calibration: cal,
        rawEmail: "Your account has been locked! Send me your password within 24 hours.",
        emailMeta: { hasUnsubscribe: true },
    });
    assert.equal(flagged.verdict, "PHISHING");

    // multi-signal structural convergence (>= 70) escalates to PHISHING even with low ML probability
    const multiStruct = combineScores({
        ruleResult: { hardBlock: false, hasDangerousAttachment: false, structuralScore: 75, keywordScore: 0, ruleScore: 75, signals: ["brand spoof", "link mismatch"], senderDomain: "spoof.net", isFreeWebmail: false },
        mlProb: 0.10,
        calibration: cal,
        rawEmail: "Please review your latest statement.",
    });
    assert.equal(multiStruct.verdict, "PHISHING");
    assert.ok(multiStruct.risk >= 85);

    // harmless keyword alone (structuralScore === 0) must NOT break corporate context dampening
    const benignKw = combineScores({
        ruleResult: { hardBlock: false, hasDangerousAttachment: false, structuralScore: 0, keywordScore: 10, ruleScore: 10, signals: [], senderDomain: "youtube.com", isFreeWebmail: false, linksMatchSender: true },
        mlProb: 0.80,
        calibration: cal,
        rawEmail: "Your monthly newsletter update.",
        emailMeta: { hasUnsubscribe: true },
    });
    assert.ok(benignKw.risk < 50);

    // allowlist must NOT suppress dangerous attachment or hardBlock
    const allowedAttach = combineScores({
        ruleResult: { hardBlock: false, hasDangerousAttachment: true, ruleScore: 25, signals: ["Potentially dangerous attachment type detected: .exe"] },
        mlProb: 0.70,
        calibration: cal,
        isAllowlisted: true,
    });
    assert.notEqual(allowedAttach.source, "Allowlist");
    assert.equal(allowedAttach.verdict, "PHISHING");

    assert.equal(explainAiSignals("If you do not recognize this purchase, please contact Customer Service immediately by calling 1-800-972-3030.").length, 0);
});

test("offline threat Bloom filter detects known phishing hosts and skips official domains", () => {
    if (!fs.existsSync(bloomPath)) return; // generated by harness/src/build-threat-bloom.py
    const bloom = JSON.parse(fs.readFileSync(bloomPath, "utf8"));
    assert.equal(bloomHas(bloom, "securinotice.start.page"), true);
    assert.equal(bloomHas(bloom, "allegro.iqprzedmiot31413413.sbs"), true);

    const feedPath = path.resolve(extRoot, "../harness/data/threat-feed.txt");
    if (fs.existsSync(feedPath)) {
        const firstFeed = fs.readFileSync(feedPath, "utf8").split(/\r?\n/).find(l => l.trim() && !l.trim().startsWith("#"));
        if (firstFeed) assert.equal(bloomHas(bloom, firstFeed.trim()), true);
    }

    assert.equal(bloomHas(bloom, "vercel.app"), false);
    assert.equal(bloomHas(bloom, "youtube.com"), false);
    assert.equal(bloomHas(bloom, "tebex.io"), false);
    assert.equal(bloomHas(bloom, "53.com"), false);
    assert.equal(bloomHas(bloom, "google.com"), false);
    assert.equal(bloomHas(bloom, "capitalone360.com"), false);
});

test("manifest, brand icons, and slim WASM runtime files are intact", () => {
    assert.equal(manifest.manifest_version, 3);
    const readPackage = file => JSON.parse(fs.readFileSync(path.join(extRoot, file), "utf8"));
    assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
    assert.equal(manifest.version, readPackage("package.json").version);
    assert.equal(manifest.version, readPackage("package-lock.json").packages[""].version);
    assert.equal(manifest.minimum_chrome_version, "116");
    assert.equal(manifest.host_permissions, undefined);
    assert.ok(manifest.web_accessible_resources[0].resources.includes("icons/phishiphy-logo-dark.svg"));
    assert.ok(manifest.content_security_policy.extension_pages.includes("connect-src 'self'"));
    for (const iconSize of ["16", "32", "48", "128"]) {
        assert.ok(fs.existsSync(path.join(extRoot, manifest.icons[iconSize])), `Missing icon ${iconSize}`);
    }
    const libFiles = fs.readdirSync(path.join(extRoot, "src/lib"));
    assert.deepEqual(
        libFiles.sort(),
        ["ort-wasm-simd-threaded.asyncify.mjs", "ort-wasm-simd-threaded.asyncify.wasm", "transformers.min.js"]
    );
});
