// Gmail and Outlook Web inline scanner (100% local/offline via offscreen worker)
(() => {
    const BANNER_ATTR = "data-phishiphy-banner";
    const MODAL_ATTR = "data-phishiphy-modal";
    const LINK_GUARD_ATTR = "data-phishiphy-guarded";
    const EMAIL_REGEX = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
    let autoScanEnabled = true;
    let debounceTimer = null;
    let scannedFingerprints = new WeakMap();
    const guardedLinks = new WeakMap();

    function detectProvider() {
        const host = window.location.hostname.toLowerCase();
        if (host === "mail.google.com") return "gmail";
        if (host.includes("outlook.")) return "outlook";
        return "";
    }

    function isVisible(el) {
        if (!el || !el.isConnected) return false;
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0 && el.offsetParent !== null;
    }

    function extractLinks(container) {
        if (!container) return [];
        const links = [];
        for (const anchor of container.querySelectorAll("a[href]")) {
            const href = anchor.getAttribute("href") || "";
            if (!/^https?:\/\//i.test(href)) continue;
            links.push({
                text: (anchor.textContent || "").trim().slice(0, 200),
                href: href.trim(),
            });
        }
        return links.slice(0, 50);
    }

    function extractHtmlThreatSignals(bodyEl) {
        if (!bodyEl) return { forms: [], dangerousSchemes: [], hasEmbeddedImage: false };
        const forms = [...bodyEl.querySelectorAll("form")].slice(0, 10).map(form => ({
            action: (form.getAttribute("action") || "").trim(),
            hasPasswordInput: Boolean(form.querySelector('input[type="password"]')),
        }));
        const dangerousSchemes = [];
        for (const anchor of bodyEl.querySelectorAll("a[href]")) {
            const href = (anchor.getAttribute("href") || "").trim();
            if (/^(?:javascript|data|vbscript):/i.test(href)) {
                dangerousSchemes.push(href.slice(0, 120));
                if (dangerousSchemes.length >= 10) break;
            }
        }
        return {
            forms,
            dangerousSchemes,
            hasEmbeddedImage: bodyEl.querySelectorAll("img").length > 0,
        };
    }

    function extractGmailMessages() {
        const bodies = [...document.querySelectorAll(".a3s.aiL, .a3s")].filter(isVisible);
        if (bodies.length === 0) return [];

        const subjectEl = [...document.querySelectorAll("h2.hP")].find(isVisible);
        const subject = subjectEl ? (subjectEl.textContent || "").trim() : "";

        // thread-level native Unsubscribe control in Gmail's header next to sender
        const threadHasUnsubscribe = [...document.querySelectorAll("span, button, a")]
            .filter(el => {
                if (!isVisible(el) || el.closest(`[${BANNER_ATTR}]`) || el.closest(".a3s")) return false;
                const label = `${el.getAttribute("aria-label") || ""} ${el.textContent || ""}`.trim();
                return /^unsubscribe$/i.test(label);
            })
            .length > 0;

        const messages = [];
        for (const bodyEl of bodies) {
            // strictly use outer message card (.adn/.gs/.h7) — NEVER .ii, which lacks the sender header
            const messageCard = bodyEl.closest(".adn, .gs, .h7");
            if (!messageCard) continue;

            const senderEl = [...messageCard.querySelectorAll("span.gD, span[email], .gD")].find(isVisible)
                || messageCard.querySelector("span.gD[email], span.gD, .gD");
            const attachmentEls = messageCard.querySelectorAll(".aV3, .aZo span");
            const replyToEl = messageCard.querySelector(".ajv .gI span[email]");

            let senderEmail = senderEl ? (senderEl.getAttribute("email") || "").trim() : "";
            if (!senderEmail && senderEl) {
                const senderMatch = (senderEl.textContent || "").match(EMAIL_REGEX);
                if (senderMatch) senderEmail = senderMatch[0];
            }
            if (!senderEmail) {
                const headerEl = messageCard.querySelector("h3, .gE, .go");
                const headerMatch = headerEl ? (headerEl.textContent || "").match(EMAIL_REGEX) : null;
                if (headerMatch) senderEmail = headerMatch[0];
            }

            const senderName = senderEl ? (senderEl.getAttribute("name") || senderEl.textContent || "").trim() : "";
            const replyTo = replyToEl ? (replyToEl.getAttribute("email") || "").trim() : "";
            const bodyText = (bodyEl.innerText || bodyEl.textContent || "").trim();
            const attachments = [...attachmentEls].map(el => (el.textContent || "").trim()).filter(Boolean).slice(0, 20);
            if (!bodyText) continue;

            // Phase 3 local DOM authentication/bulk cues
            const hasVerifiedBadge = Boolean(
                messageCard.querySelector('[aria-label*="verified" i], [data-tooltip*="verified" i]')
            );
            const hasCardUnsubscribe = [...messageCard.querySelectorAll("span, button, a")].some(el => {
                if (el.closest(".a3s")) return false;
                const txt = `${el.getAttribute("aria-label") || ""} ${el.textContent || ""}`.trim();
                return /^unsubscribe$/i.test(txt);
            });
            const viaEl = messageCard.querySelector(".gE .go, .gE span");
            const viaMatch = viaEl ? (viaEl.textContent || "").match(/\bvia\s+([a-z0-9.-]+\.[a-z]{2,})/i) : null;
            const viaDomain = viaMatch ? viaMatch[1].toLowerCase() : "";

            const htmlThreats = extractHtmlThreatSignals(bodyEl);
            messages.push({
                mountTarget: bodyEl,
                rawEmail: `${subject}\n\n${bodyText}`.trim(),
                emailMeta: {
                    senderEmail,
                    senderName,
                    replyTo,
                    links: extractLinks(bodyEl),
                    attachments,
                    hasUnsubscribe: Boolean(hasCardUnsubscribe || threadHasUnsubscribe),
                    hasVerifiedBadge,
                    viaDomain,
                    forms: htmlThreats.forms,
                    dangerousSchemes: htmlThreats.dangerousSchemes,
                    hasEmbeddedImage: htmlThreats.hasEmbeddedImage,
                },
            });
        }
        return messages;
    }

    function extractOutlookMessages() {
        const bodyEl = [...document.querySelectorAll(
            '[aria-label="Message body"], .ReadingPaneContents, [data-test-id="mailMessageBodyContainer"]'
        )].find(isVisible);
        if (!bodyEl) return [];

        const subjectEl = [...document.querySelectorAll('[role="heading"][aria-level="2"], .allowTextSelection')].find(isVisible);
        const senderEl = [...document.querySelectorAll('[data-testid="FromContainer"], .OZZZK, span[title*="@"]')].find(isVisible);
        const senderText = senderEl ? ((senderEl.getAttribute("title") || "") + " " + (senderEl.textContent || "")).trim() : "";
        const emailMatch = senderText.match(EMAIL_REGEX);
        const senderEmail = emailMatch ? emailMatch[0] : "";
        const senderName = senderEl ? (senderEl.textContent || "").replace(senderEmail, "").trim() : "";
        const subject = subjectEl ? (subjectEl.textContent || "").trim() : "";
        const bodyText = (bodyEl.innerText || bodyEl.textContent || "").trim();
        if (!bodyText) return [];

        // extract Outlook attachment filenames and Reply-To when visible
        const container = bodyEl.closest('[role="region"], [data-test-id="ReadingPaneContainer"]') || document;
        const attachmentEls = container.querySelectorAll('[data-testid*="Attachment"], [aria-label*="Attachment" i], .attachmentName');
        const attachments = [...attachmentEls]
            .map(el => (el.getAttribute("aria-label") || el.textContent || "").trim())
            .filter(name => /\.[a-z0-9]{2,5}\b/i.test(name))
            .slice(0, 20);
        const replyToEl = container.querySelector('[data-testid*="ReplyTo" i], [aria-label*="Reply-To" i]');
        const replyMatch = replyToEl ? (replyToEl.textContent || "").match(EMAIL_REGEX) : null;
        const replyTo = replyMatch ? replyMatch[0] : "";
        const hasUnsubscribe = [...container.querySelectorAll("button, a, span")].some(el => {
            if (bodyEl.contains(el) || !isVisible(el)) return false;
            const label = `${el.getAttribute("aria-label") || ""} ${el.textContent || ""}`.trim();
            return /^unsubscribe$/i.test(label);
        });

        const htmlThreats = extractHtmlThreatSignals(bodyEl);
        return [{
            mountTarget: bodyEl,
            rawEmail: `${subject}\n\n${bodyText}`.trim(),
            emailMeta: {
                senderEmail,
                senderName,
                replyTo,
                links: extractLinks(bodyEl),
                attachments,
                hasUnsubscribe,
                hasVerifiedBadge: false,
                viaDomain: "",
                forms: htmlThreats.forms,
                dangerousSchemes: htmlThreats.dangerousSchemes,
                hasEmbeddedImage: htmlThreats.hasEmbeddedImage,
            },
        }];
    }

    function removeBannerFor(mountTarget) {
        const prev = mountTarget && mountTarget.previousElementSibling;
        if (prev && prev.hasAttribute(BANNER_ATTR)) {
            prev.remove();
        }
    }

    function removeAllBanners() {
        for (const node of document.querySelectorAll(`[${BANNER_ATTR}]`)) {
            node.remove();
        }
        scannedFingerprints = new WeakMap();
    }

    // Isolate the scan UI from Gmail and Outlook's typography and button styles.
    const bannerSheet = new CSSStyleSheet();
    bannerSheet.replaceSync(`
        :host { all: initial; display: block; margin: 0 0 14px; container-type: inline-size; }
        section {
            --tone: #057358;
            --wash: #edfbf6;
            --edge: #b2e6d7;
            background: white;
            border: 1px solid var(--edge);
            border-radius: 12px;
            overflow: hidden;
            overflow-wrap: anywhere;
            font: 13px/1.5 system-ui, sans-serif;
            color: #10234b;
        }
        .red { --tone: #af2236; --wash: #fff4f5; --edge: #f6bac2; }
        .amber { --tone: #894a00; --wash: #fff8e9; --edge: #f0d499; }
        header, footer, button, .verdict, .footer-actions { display: flex; align-items: center; }
        header { padding: 10px 12px 10px 16px; gap: 10px; background: var(--wash); flex-wrap: wrap; }
        img { width: 112px; margin-right: 4px; }
        .verdict { border-left: 1px solid var(--edge); padding-left: 16px; gap: 8px; color: var(--tone); }
        strong { font-size: 15px; letter-spacing: -.25px; }
        .risk { font-weight: 500; font-variant-numeric: tabular-nums; }
        .risk::before { content: "·"; margin-right: 8px; }
        button {
            border: 0;
            padding: 5px 8px;
            border-radius: 6px;
            color: #354566;
            background: transparent;
            cursor: pointer;
            font: 600 12px/1.5 system-ui, sans-serif;
        }
        button:hover:not(:disabled) { background: #10234b0d; }
        button:disabled { opacity: 0.65; cursor: default; }
        button:focus-visible { outline: 2px solid #1946cf; }
        .details { margin-left: auto; gap: 8px; }
        .details::after {
            content: "";
            width: 6px;
            height: 6px;
            border: solid currentColor;
            border-width: 0 1.5px 1.5px 0;
            transform: translateY(-2px) rotate(45deg);
        }
        .details[aria-expanded=true]::after { transform: translateY(2px) rotate(225deg); }
        .dismiss { font: 20px/1 Arial, sans-serif; }
        ul { margin: 14px 18px 10px 34px; padding: 0; }
        li + li { margin-top: 4px; }
        li:only-child { list-style: none; margin-left: -16px; }
        li::marker { color: var(--tone); }
        footer { margin: 0 18px; padding: 8px 0 10px; border-top: 1px solid #e5eaf2; gap: 8px 12px; flex-wrap: wrap; font-size: 12px; color: #576784; }
        .footer-actions { margin-left: auto; gap: 14px; flex-wrap: wrap; }
        footer button { padding: 4px 0; color: #435372; text-align: left; }
        footer button:hover:not(:disabled) { color: #1946cf; text-decoration: underline; background: transparent; }
        @container (max-width: 470px) {
            header { display: grid; grid-template-columns: auto 1fr auto; gap: 4px; padding: 8px 10px 12px 16px; }
            .verdict { border: 0; padding: 0; grid-row: 2; grid-column: 1 / -1; }
            .dismiss { grid-column: 3; grid-row: 1; }
            footer { gap: 6px 18px; }
        }
        @container (max-width: 255px) {
            img { width: 86px; margin: 0; }
            header { padding-inline: 8px; gap: 0; }
            .details { padding-inline: 4px; }
        }
        @media (prefers-color-scheme: dark) {
            section {
                --tone: #3de0b3;
                --wash: #0c2b27;
                --edge: #1c5b50;
                background: #101929;
                color: #f1f5ff;
            }
            .red { --tone: #ff7b89; --wash: #34131c; --edge: #6f2635; }
            .amber { --tone: #f5b951; --wash: #31230c; --edge: #6c4d18; }
            button { color: #c7d5ee; }
            button:hover:not(:disabled) { background: #ffffff14; }
            button:focus-visible { outline-color: #94b7ff; }
            footer { border-top-color: #283750; color: #b1c0d8; }
            footer button { color: #c7d5ee; }
            footer button:hover:not(:disabled) { color: #94b7ff; }
        }
    `);

    const modalSheet = new CSSStyleSheet();
    modalSheet.replaceSync(`
        :host { all: initial; position: fixed; inset: 0; z-index: 2147483647; display: grid; place-items: center; background: rgba(16, 35, 75, 0.45); font: 14px/1.5 system-ui, sans-serif; }
        .dialog { width: min(440px, 92vw); background: #fff; color: #10234b; border-radius: 14px; padding: 20px; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.25); border-top: 5px solid #af2236; }
        h2 { margin: 0 0 8px; font-size: 17px; color: #af2236; }
        p { margin: 0 0 10px; font-size: 13px; overflow-wrap: anywhere; }
        .dest { background: #fff4f5; border: 1px solid #f6bac2; border-radius: 8px; padding: 8px 10px; font-family: ui-monospace, monospace; font-size: 12px; color: #7f1d1d; }
        .actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 16px; }
        button { cursor: pointer; border: 0; border-radius: 8px; padding: 8px 14px; font: 600 13px system-ui, sans-serif; }
        .safe { background: #1946cf; color: #fff; }
        .proceed { background: #f1f5f9; color: #475569; }
        @media (prefers-color-scheme: dark) {
            :host { background: rgba(5, 10, 20, 0.65); }
            .dialog { background: #101929; color: #f1f5ff; border-top-color: #ff7b89; }
            h2 { color: #ff7b89; }
            .dest { background: #34131c; border-color: #6f2635; color: #ffb4bc; }
            .safe { background: #345dec; color: #fff; }
            .proceed { background: #1d2b44; color: #dbe6fa; }
        }
    `);

    function element(tag, text, className) {
        const node = document.createElement(tag);
        if (text) node.textContent = text;
        if (className) node.className = className;
        if (tag === "button") node.type = "button";
        return node;
    }

    function showLinkGuardModal(alertInfo) {
        for (const existing of document.querySelectorAll(`[${MODAL_ATTR}]`)) {
            existing.remove();
        }
        const host = element("div");
        host.setAttribute(MODAL_ATTR, "true");
        const root = host.attachShadow({ mode: "open" });
        root.adoptedStyleSheets = [modalSheet];

        const dialog = element("div", "", "dialog");
        dialog.setAttribute("role", "alertdialog");
        dialog.setAttribute("aria-modal", "true");
        dialog.append(
            element("h2", "Phishiphy blocked a risky link"),
            element("p", alertInfo.reason),
            element("p", alertInfo.unwrappedHref || alertInfo.href, "dest")
        );

        const actions = element("div", "", "actions");
        const backBtn = element("button", "Go back (Safe)", "safe");
        const proceedBtn = element("button", "Continue anyway", "proceed");
        backBtn.addEventListener("click", () => host.remove());
        proceedBtn.addEventListener("click", () => {
            host.remove();
            window.open(alertInfo.unwrappedHref || alertInfo.href, "_blank", "noopener,noreferrer");
        });
        actions.append(proceedBtn, backBtn);
        dialog.append(actions);
        root.append(dialog);
        document.body.append(host);
        backBtn.focus();
    }

    // Phase 3 inline link highlighting and click guard for risky links
    function annotateRiskyLinks(bodyEl, linkAlerts) {
        if (!Array.isArray(linkAlerts) || linkAlerts.length === 0) return;
        const alertByHref = new Map();
        for (const alert of linkAlerts) {
            alertByHref.set(alert.href.trim(), alert);
        }

        for (const anchor of bodyEl.querySelectorAll("a[href]")) {
            const href = (anchor.getAttribute("href") || "").trim();
            const alert = alertByHref.get(href);
            if (!alert) continue;

            const strokeColor = alert.severity === "hard" ? "#dc2626" : "#d97706";
            anchor.style.textDecoration = `underline dashed 2px ${strokeColor}`;
            anchor.style.textUnderlineOffset = "3px";
            anchor.title = `Phishiphy warning: ${alert.reason} (Destination: ${alert.targetDomain || href})`;
            anchor.setAttribute(LINK_GUARD_ATTR, alert.severity);
            guardedLinks.set(anchor, alert);

            if (alert.severity === "hard" && !anchor.dataset.phishiphyBound) {
                anchor.dataset.phishiphyBound = "1";
                anchor.addEventListener("click", event => {
                    const currentAlert = guardedLinks.get(anchor);
                    if (!currentAlert || currentAlert.severity !== "hard") return;
                    event.preventDefault();
                    event.stopPropagation();
                    showLinkGuardModal(currentAlert);
                }, true);
            }
        }
    }

    function renderBanner(mountTarget, result) {
        if (!mountTarget.isConnected) return;
        removeBannerFor(mountTarget);
        const banner = element("div");
        banner.setAttribute(BANNER_ATTR, "true");
        const root = banner.attachShadow({ mode: "open" });
        root.adoptedStyleSheets = [bannerSheet];
        const panel = element("section", "", result.color);
        panel.setAttribute("aria-label", "Phishiphy scan result");
        const header = element("header");
        const picture = element("picture");
        const darkSource = document.createElement("source");
        darkSource.media = "(prefers-color-scheme: dark)";
        darkSource.srcset = chrome.runtime.getURL("icons/phishiphy-logo-dark.svg");
        const logo = element("img");
        logo.src = chrome.runtime.getURL("icons/phishiphy-logo.svg");
        logo.alt = "Phishiphy";
        picture.append(darkSource, logo);
        const verdict = result.verdict.charAt(0) + result.verdict.slice(1).toLowerCase();
        const summary = element("div", "", "verdict");
        summary.append(element("strong", verdict), element("span", `${result.risk}% risk`, "risk"));
        header.append(picture, summary);

        const details = element("div");
        details.id = "explanation";
        const toggle = element("button", "Details", "details");
        toggle.setAttribute("aria-controls", details.id);
        function expand(open) {
            details.hidden = !open;
            toggle.setAttribute("aria-expanded", String(open));
        }
        expand(result.color !== "green");
        toggle.addEventListener("click", () => expand(details.hidden));

        const dismiss = element("button", "×", "dismiss");
        dismiss.setAttribute("aria-label", "Dismiss scan result");
        dismiss.addEventListener("click", () => banner.remove());
        header.append(toggle, dismiss);

        const list = element("ul");
        for (const reason of (result.reasons || []).slice(0, 4)) {
            list.append(element("li", reason));
        }
        const footer = element("footer");
        footer.append(element("span", `${result.source} · ${result.scanTimeMs} ms`));

        const footerActions = element("div", "", "footer-actions");

        // Phase 4 local-only feedback button (stored strictly in chrome.storage.local)
        const isFlagged = result.verdict !== "SAFE";
        const feedbackBtn = element("button", isFlagged ? "Not phishing" : "Report missed", "feedback-btn");
        feedbackBtn.addEventListener("click", async () => {
            feedbackBtn.disabled = true;
            try {
                const resp = await chrome.runtime.sendMessage({
                    type: "SAVE_FEEDBACK",
                    entry: {
                        senderDomain: result.senderDomain || "",
                        verdict: result.verdict,
                        risk: result.risk,
                        source: result.source,
                        feedbackType: isFlagged ? "false_positive" : "false_negative",
                        reasons: (result.reasons || []).slice(0, 3),
                    },
                });
                if (!resp?.ok) throw new Error();
                feedbackBtn.textContent = "Feedback saved";
            } catch {
                feedbackBtn.disabled = false;
                feedbackBtn.textContent = "Retry feedback";
            }
        });
        footerActions.append(feedbackBtn);

        if (result.senderDomain && result.source !== "Allowlist") {
            const trust = element("button", `Trust ${result.senderDomain}`, "trust-btn");
            trust.addEventListener("click", async () => {
                trust.disabled = true;
                try {
                    const response = await chrome.runtime.sendMessage({
                        type: "ADD_ALLOWLIST_DOMAIN",
                        domain: result.senderDomain,
                    });
                    if (!response?.ok) throw new Error();
                    scannedFingerprints.delete(mountTarget);
                    scheduleScan(150);
                } catch {
                    trust.disabled = false;
                    trust.textContent = "Could not save domain. Retry";
                }
            });
            footerActions.append(trust);
        }

        footer.append(footerActions);
        details.append(list, footer);
        panel.append(header, details);
        root.append(panel);
        mountTarget.before(banner);
    }

    async function runAutoScan() {
        if (!autoScanEnabled) return;
        const provider = detectProvider();
        if (!provider) return;

        const messages = provider === "gmail" ? extractGmailMessages() : extractOutlookMessages();
        for (const extracted of messages) {
            const fingerprint = `${extracted.emailMeta.senderEmail}|${extracted.rawEmail.slice(0, 240)}`;
            if (scannedFingerprints.get(extracted.mountTarget) === fingerprint) continue;
            scannedFingerprints.set(extracted.mountTarget, fingerprint);

            try {
                const response = await chrome.runtime.sendMessage({
                    type: "SCAN_EMAIL",
                    rawEmail: extracted.rawEmail,
                    emailMeta: extracted.emailMeta,
                });
                if (
                    autoScanEnabled &&
                    extracted.mountTarget.isConnected &&
                    scannedFingerprints.get(extracted.mountTarget) === fingerprint &&
                    response?.ok &&
                    response.result
                ) {
                    renderBanner(extracted.mountTarget, response.result);
                    annotateRiskyLinks(extracted.mountTarget, response.result.linkAlerts);
                }
            } catch {
                // ignore transient navigation or extension reload errors
            }
        }
    }

    function scheduleScan(delayMs = 400) {
        if (!autoScanEnabled) return;
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(runAutoScan, delayMs);
    }

    function shouldIgnoreMutations(mutations) {
        return mutations.every(mutation => {
            const target = mutation.target;
            if (!(target instanceof Element)) return false;
            return Boolean(target.closest(`[${BANNER_ATTR}], [${MODAL_ATTR}]`));
        });
    }

    function startObserver() {
        chrome.runtime.sendMessage({ type: "GET_SETTINGS" }, response => {
            if (response && response.ok) {
                autoScanEnabled = Boolean(response.autoScanEnabled);
            }
            if (autoScanEnabled) scheduleScan(200);
        });

        chrome.storage.onChanged.addListener((changes, areaName) => {
            if (areaName !== "local") return;
            if (changes.autoScanEnabled) {
                autoScanEnabled = Boolean(changes.autoScanEnabled.newValue);
                if (!autoScanEnabled) {
                    removeAllBanners();
                } else {
                    for (const bodyEl of document.querySelectorAll(".a3s.aiL, .a3s, [aria-label='Message body']")) {
                        scannedFingerprints.delete(bodyEl);
                    }
                    scheduleScan(200);
                }
            }
            if (changes.allowlist) {
                for (const bodyEl of document.querySelectorAll(".a3s.aiL, .a3s, [aria-label='Message body']")) {
                    scannedFingerprints.delete(bodyEl);
                }
                if (autoScanEnabled) scheduleScan(200);
            }
        });

        // fast rescan on Gmail/Outlook SPA hash navigation
        window.addEventListener("hashchange", () => {
            removeAllBanners();
            if (autoScanEnabled) scheduleScan(250);
        });

        const observeRoot = document.querySelector('div[role="main"]') || document.body;
        const observer = new MutationObserver(mutations => {
            if (shouldIgnoreMutations(mutations)) return;
            scheduleScan(400);
        });
        observer.observe(observeRoot, { childList: true, subtree: true });
    }

    if (document.body) {
        startObserver();
    } else {
        document.addEventListener("DOMContentLoaded", startObserver);
    }
})();
