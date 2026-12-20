import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { checkRules } from "../src/rules.js";
import { combineScores } from "../src/scoring.js";

const testDir = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(testDir, "..");

const rules = JSON.parse(fs.readFileSync(path.join(extRoot, "data/rules.json"), "utf8"));
const calibration = JSON.parse(fs.readFileSync(path.join(extRoot, "data/calibration.json"), "utf8"));
const threatBloom = JSON.parse(fs.readFileSync(path.join(extRoot, "data/threat-bloom.json"), "utf8"));

// Pick a live feed domain dynamically if harness/data/threat-feed.txt is present
let sampleFeedHost = "securinotice.start.page";
const feedPath = path.resolve(extRoot, "../harness/data/threat-feed.txt");
if (fs.existsSync(feedPath)) {
    const lines = fs.readFileSync(feedPath, "utf8").split(/\r?\n/);
    const first = lines.find(l => l.trim() && !l.trim().startsWith("#"));
    if (first) sampleFeedHost = first.trim();
}

const PHISHING_CASES = [
    {
        name: "Blacklisted domain URL",
        raw: "Urgent review required at https://securinotice.start.page/login",
        meta: { senderEmail: "alert@notice.net" },
    },
    {
        name: "Live Bloom feed hit",
        raw: `Please review your document at https://${sampleFeedHost}/auth`,
        meta: { senderEmail: "docs@random-sender.org" },
    },
    {
        name: "Raw IPv4 URL",
        raw: "Sign in immediately at http://198.51.100.42/verify",
        meta: { senderEmail: "support@billing-alert.net" },
    },
    {
        name: "@-authority URL spoofing",
        raw: "Confirm transfer at https://paypal.com@evil-redirect.example/login",
        meta: { senderEmail: "service@evil-redirect.example" },
    },
    {
        name: "Embedded password form",
        raw: "Please sign in below to view your paycheck stub.",
        meta: {
            senderEmail: "hr@company-notice.net",
            forms: [{ action: "https://evil-collector.net/post", hasPasswordInput: true }],
        },
    },
    {
        name: "javascript: link scheme",
        raw: "Open invoice details using the link below.",
        meta: {
            senderEmail: "billing@notice-center.net",
            dangerousSchemes: ["javascript:alert(1)"],
        },
    },
    {
        name: "Double-extension .pdf.exe attachment",
        raw: "Attached is your receipt.",
        meta: { senderEmail: "vendor@supply-co.net", attachments: ["invoice_991.pdf.exe"] },
    },
    {
        name: "Direct .msi executable attachment",
        raw: "Install the security update attached.",
        meta: { senderEmail: "it@corp-notice.net", attachments: ["SecurityPatch.msi"] },
    },
    {
        name: "Confusable digraph arnazon.com + link mismatch",
        raw: "Check order at arnazon.com",
        meta: {
            senderEmail: "orders@arnazon.com",
            links: [{ text: "amazon.com", href: "https://arnazon.com/orders" }],
        },
    },
    {
        name: "Edit-distance typo paypel.com + Reply-To mismatch",
        raw: "Confirm your payment at https://paypel.com/account",
        meta: { senderEmail: "billing@paypel.com", replyTo: "cash@other-domain.net" },
    },
    {
        name: "Doubled-letter typo tebexx.io + link mismatch",
        raw: "Receipt ready",
        meta: {
            senderEmail: "support@tebexx.io",
            links: [{ text: "tebex.io", href: "https://tebexx.io/receipt/12" }],
        },
    },
    {
        name: "Multi-word display name spoof (Bank of America) + brand-in-path",
        raw: "View notice at https://portal-notice.pages.dev/paypal/login",
        meta: { senderName: "Bank of America Alerts", senderEmail: "alerts@unrelated-host.net" },
    },
    {
        name: "Multi-word display name spoof (Fifth Third Bank) + mismatched link",
        raw: "Please review your card statement.",
        meta: {
            senderName: "Fifth Third Bank",
            senderEmail: "alerts@not53.net",
            links: [{ text: "53.com", href: "https://not53.net/verify" }],
        },
    },
    {
        name: "Free webmail institutional BEC (HR Payroll) + gift cards",
        raw: "Please buy 4 gift cards and send me the codes right away.",
        meta: { senderName: "HR Payroll", senderEmail: "hr.payroll.team@gmail.com" },
    },
    {
        name: "Brand-in-path on .pages.dev + prefilled email param",
        raw: "Review your shared file at https://secure-portal.pages.dev/microsoft/login?email=victim@company.com",
        meta: { senderEmail: "share@external-mail.net" },
    },
    {
        name: "Deep security subdomain chain + .xyz TLD",
        raw: "Unlock account at https://secure.login.verify.account.example-portal.xyz/auth",
        meta: { senderEmail: "notice@example-portal.xyz" },
    },
    {
        name: "Punycode homograph + credential ask",
        raw: "Confirm your password at https://xn--pple-43d.com/signin",
        meta: { senderEmail: "help@xn--pple-43d.com" },
    },
    {
        name: "QR-code quishing lure with embedded image",
        raw: "MFA Reset: Please scan the QR code to verify your account before midnight.",
        meta: { senderEmail: "it@external-verify.xyz", hasEmbeddedImage: true },
    },
    {
        name: "High-risk via relay domain + shortener",
        raw: "Open document via https://bit.ly/3phish",
        meta: { senderEmail: "notice@sender.org", viaDomain: "relay.trycloudflare.com" },
    },
    {
        name: "Wells Fargo display-name spoof + .zip lure link mismatch",
        raw: "Check your account statement online.",
        meta: {
            senderName: "Wells Fargo Security",
            senderEmail: "alert@wf-portal.icu",
            links: [{ text: "wellsfargo.com", href: "https://wf-portal.icu/login" }],
        },
    },
];

const LEGIT_CASES = [
    {
        name: "Tebex receipt via AWS SES awstrack.me",
        raw: "Payment complete on XR Development. Transaction tbx-482910 for $14.99 USD.",
        meta: {
            senderName: "Tebex",
            senderEmail: "support@tebex.io",
            viaDomain: "amazonses.com",
            links: [{ text: "tebex.io", href: "https://abc123.r.us-east-1.awstrack.me/L0/https:%2F%2Ftebex.io%2Freceipt%2F123/1/0100019" }],
        },
    },
    {
        name: "YouTube Premium promo with native Unsubscribe",
        raw: "Import playlists and listen ad-free on YouTube Music Premium. Privacy Policy.",
        meta: {
            senderName: "YouTube Premium",
            senderEmail: "no-reply@youtube.com",
            hasUnsubscribe: true,
            links: [
                { text: "Import playlists", href: "https://music.youtube.com/transfer" },
                { text: "Privacy Policy", href: "https://policies.google.com/privacy" },
            ],
        },
    },
    {
        name: "Apple receipt mentioning billing information",
        raw: "Your receipt from Apple. Subscription renewal $9.99/month. Manage subscriptions or billing information in account settings.",
        meta: {
            senderName: "Apple",
            senderEmail: "no_reply@email.apple.com",
            links: [{ text: "apple.com", href: "https://apple.com/account" }],
        },
    },
    {
        name: "Spotify password reset email",
        raw: "We received a request to reset your password for your Spotify account. Ignore this email if you didn't request it.",
        meta: {
            senderName: "Spotify",
            senderEmail: "no-reply@spotify.com",
            links: [{ text: "spotify.com", href: "https://www.spotify.com/password-reset" }],
        },
    },
    {
        name: "Chase alert mentioning unusual activity",
        raw: "We noticed unusual activity on card ending 4421. Sign in to chase.com if you did not authorize this charge.",
        meta: {
            senderName: "Chase",
            senderEmail: "alerts@chase.com",
            links: [{ text: "chase.com", href: "https://www.chase.com/alerts" }],
        },
    },
    {
        name: "Fifth Third Bank official alert",
        raw: "A purchase of $42.18 was authorized on your debit card ending in 1234. Log in to 53.com to view your statement.",
        meta: {
            senderName: "Fifth Third Bank",
            senderEmail: "alerts@53.com",
            links: [{ text: "53.com", href: "https://www.53.com/login" }],
        },
    },
    {
        name: "Bank of America monthly statement",
        raw: "Your monthly statement is ready to view online at bankofamerica.com.",
        meta: {
            senderName: "Bank of America",
            senderEmail: "statement@bankofamerica.com",
            links: [{ text: "bankofamerica.com", href: "https://www.bankofamerica.com/statements" }],
        },
    },
    {
        name: "Wells Fargo card receipt",
        raw: "Your Wells Fargo card ending in 9912 was used for $18.20 at Corner Cafe.",
        meta: {
            senderName: "Wells Fargo",
            senderEmail: "alerts@wellsfargo.com",
            links: [{ text: "wellsfargo.com", href: "https://www.wellsfargo.com/alerts" }],
        },
    },
    {
        name: "Capital One 360 official notice",
        raw: "Your Capital One 360 statement is ready at home.capitalone360.com.",
        meta: {
            senderName: "Capital One",
            senderEmail: "alerts@capitalone360.com",
            links: [{ text: "capitalone360.com", href: "https://home.capitalone360.com/summary" }],
        },
    },
    {
        name: "PayPal receipt loading paypalobjects.com image",
        raw: "You sent $15.00 USD to Coffee Shop LLC.",
        meta: {
            senderName: "PayPal",
            senderEmail: "service@paypal.com",
            links: [
                { text: "View details", href: "https://www.paypal.com/myaccount/activity" },
                { text: "Logo", href: "https://www.paypalobjects.com/en_US/logo.png" },
            ],
        },
    },
    {
        name: "Stripe receipt via SendGrid opaque tracker",
        raw: "Your receipt from Acme Hosting via Stripe. Invoice #INV-8841 paid $29.00 USD.",
        meta: {
            senderName: "Stripe",
            senderEmail: "receipts@stripe.com",
            viaDomain: "sendgrid.net",
            links: [{ text: "stripe.com", href: "https://u1234.ct.sendgrid.net/ls/click?upn=opaque123" }],
        },
    },
    {
        name: "Benign English domain stream.com (not steam spoof)",
        raw: "Watch our weekend developer livestream at https://stream.com/live",
        meta: {
            senderName: "Stream Events",
            senderEmail: "events@stream.com",
            links: [{ text: "stream.com", href: "https://stream.com/live" }],
        },
    },
    {
        name: "Benign English domain apply.com (not apple spoof)",
        raw: "Submit your internship application at https://apply.com/jobs",
        meta: {
            senderName: "Apply Careers",
            senderEmail: "jobs@apply.com",
            links: [{ text: "apply.com", href: "https://apply.com/jobs" }],
        },
    },
    {
        name: "Benign English domain phase.io (not chase spoof)",
        raw: "Release notes are live at https://phase.io/changelog",
        meta: {
            senderName: "Phase Team",
            senderEmail: "updates@phase.io",
            links: [{ text: "phase.io", href: "https://phase.io/changelog" }],
        },
    },
    {
        name: "Benign English domain purchase.com (not chase spoof)",
        raw: "Track your order at https://purchase.com/orders",
        meta: {
            senderName: "Purchase Shop",
            senderEmail: "orders@purchase.com",
            links: [{ text: "purchase.com", href: "https://purchase.com/orders" }],
        },
    },
    {
        name: "Legitimate portfolio hosted on Vercel (no credential path)",
        raw: "Hey! Here is my updated design portfolio: https://my-portfolio.vercel.app/projects",
        meta: {
            senderName: "Alex Rivera",
            senderEmail: "alex@example.org",
            links: [{ text: "my-portfolio.vercel.app", href: "https://my-portfolio.vercel.app/projects" }],
        },
    },
    {
        name: "Benign .zip archive attachment from coworker",
        raw: "Here are the lecture slides and diagrams for tomorrow's review meeting.",
        meta: {
            senderName: "Jordan Lee",
            senderEmail: "jordan@university.edu",
            attachments: ["week4_slides.zip"],
        },
    },
    {
        name: "Newsletter mentioning amazon.com and google.com in prose",
        raw: "Today's tech digest covers updates from amazon.com and google.com along with WebAssembly benchmarks.",
        meta: {
            senderName: "DevDigest",
            senderEmail: "digest@devdigest.org",
            hasUnsubscribe: true,
            links: [{ text: "Read online", href: "https://devdigest.org/issues/42" }],
        },
    },
    {
        name: "GitHub 2FA notice referencing github.com",
        raw: "A new personal access token was added to your GitHub account. Review settings at https://github.com/settings/tokens.",
        meta: {
            senderName: "GitHub",
            senderEmail: "noreply@github.com",
            links: [{ text: "github.com", href: "https://github.com/settings/tokens" }],
        },
    },
    {
        name: "USPS package delivery notification",
        raw: "Your USPS package is out for delivery today. Track status at https://www.usps.com/tracking.",
        meta: {
            senderName: "USPS Informed Delivery",
            senderEmail: "alerts@usps.com",
            links: [{ text: "usps.com", href: "https://www.usps.com/tracking" }],
        },
    },
];

let tp = 0;
let fn = 0;
let fp = 0;
let tn = 0;
let hardBlocks = 0;

// Warm up Bloom base64 cache once before timing
checkRules("warmup https://example.com", rules, {}, threatBloom);

const start = performance.now();
console.log("=== RAW-EMAIL + DOM RULE ENGINE BENCHMARK (neutral ML prob = 0.15) ===");
console.log(`Loaded Threat Bloom: ${threatBloom.domainCount} domains, ${threatBloom.numHashes} hashes\n`);

console.log("-- Phishing Cases (20) --");
for (const c of PHISHING_CASES) {
    const r = checkRules(c.raw, rules, c.meta, threatBloom);
    const out = combineScores({ ruleResult: r, mlProb: 0.15, calibration, rawEmail: c.raw, emailMeta: c.meta });
    const caught = out.verdict !== "SAFE";
    if (r.hardBlock) hardBlocks += 1;
    if (caught) tp += 1;
    else fn += 1;
    console.log(`  [${caught ? "HIT " : "MISS"}] ${out.verdict.padEnd(10)} risk=${String(out.risk).padStart(3)}% struct=${String(r.structuralScore).padStart(3)} kw=${String(r.keywordScore).padStart(2)} ${c.name}`);
}

console.log("\n-- Legitimate Cases (20) --");
for (const c of LEGIT_CASES) {
    const r = checkRules(c.raw, rules, c.meta, threatBloom);
    const out = combineScores({ ruleResult: r, mlProb: 0.15, calibration, rawEmail: c.raw, emailMeta: c.meta });
    const clean = out.verdict === "SAFE";
    if (clean) tn += 1;
    else fp += 1;
    console.log(`  [${clean ? "OK  " : "FP! "}] ${out.verdict.padEnd(10)} risk=${String(out.risk).padStart(3)}% struct=${String(r.structuralScore).padStart(3)} kw=${String(r.keywordScore).padStart(2)} ${c.name}${clean ? "" : " -> " + r.signals.join(" | ")}`);
}

const elapsedMs = performance.now() - start;
const avgUs = (elapsedMs * 1000) / (PHISHING_CASES.length + LEGIT_CASES.length);
const precision = tp / Math.max(tp + fp, 1);
const recall = tp / Math.max(tp + fn, 1);
const fpr = fp / Math.max(fp + tn, 1);

console.log("\n=== SUMMARY ===");
console.log(`TP=${tp}/20 | FN=${fn}/20 | TN=${tn}/20 | FP=${fp}/20 | HardBlocks=${hardBlocks}/20`);
console.log(`Precision=${(precision * 100).toFixed(2)}% | Recall=${(recall * 100).toFixed(2)}% | FPR=${(fpr * 100).toFixed(2)}%`);
console.log(`Average Layer 1 + scoring latency: ${avgUs.toFixed(1)} us/email (${elapsedMs.toFixed(2)} ms total)`);

assert.equal(fp, 0, `Expected 0 false positives on 20 legitimate cases, got ${fp}`);
assert.ok(tp >= 19, `Expected >= 19/20 phishing cases caught with neutral ML, got ${tp}/20`);
console.log("BENCHMARK PASSED!");
