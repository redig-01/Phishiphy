import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const testDir = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(process.env.PHISHIPHY_TEST_DIR || path.join(testDir, ".."));

const CHROME_CANDIDATES = [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
];

function findChromeExecutable() {
    // Use the matching Playwright build on Windows, macOS and Linux.
    const bundled = chromium.executablePath();
    if (fs.existsSync(bundled)) return bundled;
    // prefer Playwright's Chromium for Testing build because branded Chrome 137+ disables --load-extension
    const msPlaywrightDir = process.env.LOCALAPPDATA
        ? path.join(process.env.LOCALAPPDATA, "ms-playwright")
        : "";
    if (msPlaywrightDir && fs.existsSync(msPlaywrightDir)) {
        const revisions = fs.readdirSync(msPlaywrightDir)
            .filter(name => /^chromium-\d+$/.test(name))
            .sort((a, b) => Number(b.split("-")[1]) - Number(a.split("-")[1]));
        for (const rev of revisions) {
            for (const sub of ["chrome-win64", "chrome-win"]) {
                const candidate = path.join(msPlaywrightDir, rev, sub, "chrome.exe");
                if (fs.existsSync(candidate)) return candidate;
            }
        }
    }
    for (const candidate of CHROME_CANDIDATES) {
        if (fs.existsSync(candidate)) return candidate;
    }
    throw new Error("No local Chromium/Chrome executable found for E2E test");
}

const TEBEX_SES_LINK =
    "https://abc123.r.us-east-1.awstrack.me/L0/https:%2F%2Ftebex.io%2Freceipt%2F123/1/0100019";

const MOCK_GMAIL_HTML = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Mock Gmail</title></head>
<body>
<div role="main">
  <h2 class="hP" id="subject">Payment complete on XR Development</h2>
  <div id="thread-container">
    <div class="adn" id="tebex-card">
      <div class="gE">
        <span class="gD" email="support@tebex.io" name="Tebex">Tebex</span>
      </div>
      <div class="ii">
        <div class="a3s aiL" id="tebex-body">
          Thank you for your purchase through Tebex. Transaction ID tbx-482910 for $14.99 USD is complete.
          View receipt at <a id="tebex-link" href="${TEBEX_SES_LINK}">tebex.io</a>.
        </div>
      </div>
    </div>
  </div>
</div>
</body>
</html>`;

async function waitForBanner(page, timeoutMs = 30000) {
    await page.waitForFunction(() => {
        const banners = document.querySelectorAll("[data-phishiphy-banner]");
        for (const banner of banners) {
            if (banner.offsetParent !== null && banner.shadowRoot?.querySelector("strong")) {
                return true;
            }
        }
        return false;
    }, { timeout: timeoutMs });

    return page.evaluate(() => {
        const banners = [...document.querySelectorAll("[data-phishiphy-banner]")];
        const visible = banners.filter(b => b.offsetParent !== null);
        const banner = visible[visible.length - 1];
        const sr = banner.shadowRoot;
        return {
            verdict: sr.querySelector("strong")?.textContent?.trim() || "",
            riskText: sr.querySelector(".risk")?.textContent?.trim() || "",
            footerText: sr.querySelector("footer span")?.textContent?.trim() || "",
            trustText: sr.querySelector(".trust-btn")?.textContent?.trim() || "",
            feedbackText: sr.querySelector(".feedback-btn")?.textContent?.trim() || "",
            reasons: [...sr.querySelectorAll("li")].map(li => li.textContent?.trim() || ""),
        };
    });
}

async function main() {
    const executablePath = findChromeExecutable();
    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "phishiphy-e2e-"));
    const consoleErrors = [];

    const context = await chromium.launchPersistentContext(userDataDir, {
        executablePath,
        headless: true,
        args: [
            "--headless=new",
            `--disable-extensions-except=${extDir}`,
            `--load-extension=${extDir}`,
            "--no-first-run",
            "--no-default-browser-check",
        ],
    });

    try {
        // intercept mail.google.com completely offline (zero external network access)
        await context.route("https://mail.google.com/**", route => {
            route.fulfill({
                status: 200,
                contentType: "text/html; charset=utf-8",
                body: MOCK_GMAIL_HTML,
            });
        });

        let [sw] = context.serviceWorkers();
        if (!sw) {
            sw = await context.waitForEvent("serviceworker", { timeout: 15000 });
        }
        const extensionId = new URL(sw.url()).host;
        console.log("Loaded extension ID:", extensionId);

        const page = await context.newPage();
        page.on("pageerror", err => consoleErrors.push(`pageerror: ${err.message}`));
        page.on("console", msg => {
            if (msg.type() === "error") consoleErrors.push(`console.error: ${msg.text()}`);
        });

        // Test 1: Tebex receipt with AWS SES awstrack.me link
        await page.goto("https://mail.google.com/mail/u/0/#inbox/tebex1");
        const tebexBanner = await waitForBanner(page);
        console.log("Test 1 (Tebex + awstrack.me):", tebexBanner);
        assert.equal(tebexBanner.trustText, "Trust tebex.io");
        assert.ok(!tebexBanner.reasons.some(r => r.includes("does not match")), `Unexpected awstrack mismatch: ${tebexBanner.reasons}`);
        assert.equal(tebexBanner.verdict, "Safe", `Expected Safe for Tebex, got ${JSON.stringify(tebexBanner)}`);

        // Test 2: Gmail SPA navigation to YouTube Premium while keeping hidden Tebex .adn/.gD in DOM
        await page.evaluate(() => {
            const tebexCard = document.getElementById("tebex-card");
            tebexCard.style.display = "none"; // simulate Gmail keeping previous thread hidden in DOM
            document.getElementById("subject").textContent = "Import playlists and listen ad-free on YouTube Music Premium";

            const ytCard = document.createElement("div");
            ytCard.className = "adn";
            ytCard.id = "yt-card";
            ytCard.innerHTML = `
                <div class="gE">
                    <span class="gD" email="no-reply@youtube.com" name="YouTube Premium">YouTube Premium</span>
                    <button type="button" aria-label="Unsubscribe">Unsubscribe</button>
                </div>
                <div class="ii">
                    <div class="a3s aiL" id="yt-body">
                        No playlist left behind. Curated your playlists and don't want to start over?
                        Import your favorite playlists to the YouTube Music app and start listening instantly.
                        <a href="https://music.youtube.com/transfer">Import playlists</a>
                        <a href="https://policies.google.com/privacy">Privacy Policy</a>
                    </div>
                </div>
            `;
            document.getElementById("thread-container").appendChild(ytCard);
            window.location.hash = "#inbox/youtube2";
        });
        await page.waitForFunction(() => {
            const ytBody = document.getElementById("yt-body");
            const prev = ytBody?.previousElementSibling;
            return Boolean(prev && prev.hasAttribute("data-phishiphy-banner") && prev.shadowRoot?.querySelector(".trust-btn"));
        }, { timeout: 15000 });
        const ytBanner = await waitForBanner(page);
        console.log("Test 2 (SPA YouTube Premium):", ytBanner);
        assert.equal(ytBanner.trustText, "Trust youtube.com", `Stale sender regression! Got: ${ytBanner.trustText}`);
        assert.equal(ytBanner.verdict, "Safe", `Expected Safe for YouTube promo, got ${JSON.stringify(ytBanner)}`);

        // Test 3: Phishing email with blacklisted link -> banner, inline highlight, click guard modal, local feedback
        await page.evaluate(() => {
            document.getElementById("yt-card").style.display = "none";
            document.getElementById("subject").textContent = "URGENT: Your account has been locked";

            const phishCard = document.createElement("div");
            phishCard.className = "adn";
            phishCard.id = "phish-card";
            phishCard.innerHTML = `
                <div class="gE">
                    <span class="gD" email="alert@evil-sender.net" name="Bank Security">Bank Security</span>
                </div>
                <div class="ii">
                    <div class="a3s aiL" id="phish-body">
                        Your account has been locked. Verify your password immediately at
                        <a id="bad-link" href="https://securinotice.start.page/login">https://securinotice.start.page/login</a>.
                    </div>
                </div>
            `;
            document.getElementById("thread-container").appendChild(phishCard);
            window.location.hash = "#inbox/phish3";
        });
        await page.waitForFunction(() => {
            const body = document.getElementById("phish-body");
            const prev = body?.previousElementSibling;
            return Boolean(prev && prev.hasAttribute("data-phishiphy-banner"));
        }, { timeout: 15000 });
        const phishBanner = await waitForBanner(page);
        console.log("Test 3 (Phishing + Link Guard):", phishBanner);
        assert.equal(phishBanner.verdict, "Phishing");
        assert.equal(phishBanner.trustText, "Trust evil-sender.net");

        // verify risky link is annotated and clicking opens Shadow DOM guard modal
        const guardAttr = await page.getAttribute("#bad-link", "data-phishiphy-guarded");
        assert.equal(guardAttr, "hard");
        await page.click("#bad-link");
        const modalVisible = await page.evaluate(() => Boolean(document.querySelector("[data-phishiphy-modal]")?.shadowRoot?.querySelector('[role="alertdialog"]')));
        assert.equal(modalVisible, true, "Click guard modal did not appear!");
        await page.evaluate(() => document.querySelector("[data-phishiphy-modal]")?.shadowRoot?.querySelector(".safe")?.click());

        // click "Not phishing" local feedback button
        await page.evaluate(() => {
            const body = document.getElementById("phish-body");
            body.previousElementSibling.shadowRoot.querySelector(".feedback-btn").click();
        });
        await page.waitForFunction(() => {
            const body = document.getElementById("phish-body");
            return body?.previousElementSibling?.shadowRoot?.querySelector(".feedback-btn")?.textContent === "Feedback saved";
        }, { timeout: 5000 });

        // Test 4: Extension popup loads cleanly, scans safely, and shows saved local feedback
        const popup = await context.newPage();
        popup.on("pageerror", err => consoleErrors.push(`popup pageerror: ${err.message}`));
        await popup.goto(`chrome-extension://${extensionId}/src/main.html`);
        await popup.waitForFunction(
            () => document.getElementById("model-status")?.textContent === "Scanner ready",
            { timeout: 30000 }
        );
        await popup.fill("#email-content", "Hello, someone logged in to your account. Send me your password and buy gift cards ASAP.");
        await popup.click("#scan-now");
        await popup.waitForFunction(() => !document.getElementById("result-card")?.hidden, { timeout: 15000 });
        const popupVerdict = await popup.textContent("#extension-results");
        const fbCount = await popup.textContent("#feedback-count");
        console.log("Test 4 (Popup):", { popupVerdict, fbCount });
        assert.equal(popupVerdict?.trim(), "Phishing");
        assert.equal(fbCount?.trim(), "1");

        // Check the actual persistence and export boundaries, not just the UI.
        const state = () => popup.evaluate(() => chrome.storage.local.get(null));
        const request = message => popup.evaluate(m => chrome.runtime.sendMessage(m), message);
        const initial = await state();
        assert.equal(initial.feedbackLog.version, 1);
        assert.equal(initial.feedbackLog.iv.length, 12);
        assert.ok(initial.feedbackLog.data.length > 16);
        const expected = [{ feedbackType: "false_positive", verdict: "PHISHING", risk: 95 }];
        assert.deepEqual((await request({ type: "GET_FEEDBACK" })).feedbackLog, expected);
        await popup.locator("#feedback-panel summary").click();
        const downloaded = popup.waitForEvent("download");
        await popup.click("#feedback-export");
        const download = await downloaded;
        assert.deepEqual(JSON.parse(fs.readFileSync(await download.path(), "utf8")), expected);
        await popup.click("#feedback-clear");
        await popup.locator("#feedback-count").waitFor({ state: "hidden" });
        assert.equal((await state()).feedbackLog, undefined);

        // Re-create a pre-2.0.2 install using synthetic data only. Run the same
        // migration as the worker in another extension context to test key reuse.
        const migrated = await popup.evaluate(async () => {
            const storage = await import("./private-storage.js");
            await chrome.storage.local.set({
                autoScanEnabled: false,
                allowlist: ["Trusted.example", "trusted.example"],
                feedbackLog: [{
                    feedbackType: "false_negative", verdict: "SAFE", risk: 8,
                    senderDomain: "secret.example", reasons: ["private text"],
                    timestamp: "2026-12-19", source: "private source",
                }, { verdict: "private text", risk: 12, feedbackType: "false_positive" }],
            });
            await storage.migrateLocalData();
            const once = await chrome.storage.local.get(null);
            await storage.migrateLocalData();
            return [once, await chrome.storage.local.get(null)];
        });
        assert.deepEqual(migrated[0], migrated[1]);
        assert.equal(migrated[0].autoScanEnabled, false);
        assert.equal(migrated[0].allowlist.version, 1);
        assert.equal(migrated[0].feedbackLog.version, 1);
        assert.doesNotMatch(JSON.stringify(migrated), /private|secret|trusted|example|false_negative/i);
        const safe = { feedbackType: "false_negative", verdict: "SAFE", risk: 8 };
        assert.deepEqual((await request({ type: "GET_FEEDBACK" })).feedbackLog, [safe]);
        assert.deepEqual((await request({ type: "GET_SETTINGS" })).allowlist, ["trusted.example"]);
        const saves = await Promise.all([1, 2].map(risk => request({
            type: "SAVE_FEEDBACK", entry: { ...safe, risk, reasons: ["private"], senderDomain: "secret.example" },
        })));
        assert.ok(saves.every(s => s.ok));
        assert.notDeepEqual((await state()).feedbackLog.iv, migrated[0].feedbackLog.iv);
        const records = (await request({ type: "GET_FEEDBACK" })).feedbackLog;
        assert.deepEqual(records.sort((a,b) => a.risk - b.risk), [{ ...safe, risk: 1 }, { ...safe, risk: 2 }, safe]);
        await request({ type: "REMOVE_ALLOWLIST_DOMAIN", domain: "trusted.example" });
        await request({ type: "CLEAR_FEEDBACK" });
        assert.deepEqual(await state(), { autoScanEnabled: false });
        console.log("Encrypted storage, upgrade, concurrent saves, export and clearing passed.");

        assert.equal(consoleErrors.length, 0, `Unexpected browser console errors:\n${consoleErrors.join("\n")}`);
        console.log("ALL 4 PLAYWRIGHT E2E TESTS PASSED!");
    } finally {
        await context.close();
        fs.rmSync(userDataDir, { recursive: true, force: true });
    }
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
