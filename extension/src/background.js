const OFFSCREEN_PATH = "src/offscreen.html";
let creatingOffscreen = null;

function normalizeDomain(rawDomain) {
    const cleaned = (rawDomain || "").trim().toLowerCase()
        .replace(/^https?:\/\//, "")
        .replace(/\/.*$/, "")
        .replace(/^www\./, "");
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleaned) ? cleaned : "";
}

async function getSettings() {
    const stored = await chrome.storage.local.get({
        allowlist: [],
        autoScanEnabled: true,
    });
    const allowlist = Array.isArray(stored.allowlist)
        ? [...new Set(stored.allowlist.map(normalizeDomain).filter(Boolean))]
        : [];
    return {
        allowlist,
        autoScanEnabled: Boolean(stored.autoScanEnabled),
    };
}

async function ensureOffscreenDocument() {
    const existing = await chrome.runtime.getContexts({
        contextTypes: ["OFFSCREEN_DOCUMENT"],
        documentUrls: [chrome.runtime.getURL(OFFSCREEN_PATH)],
    });
    if (existing.length > 0) return;

    if (!creatingOffscreen) {
        creatingOffscreen = chrome.offscreen.createDocument({
            url: OFFSCREEN_PATH,
            reasons: ["WORKERS"],
            justification: "Run local ONNX phishing detection model offline",
        });
    }

    try {
        await creatingOffscreen;
    } finally {
        creatingOffscreen = null;
    }
}

async function sendToOffscreen(type, payload = {}) {
    await ensureOffscreenDocument();
    return chrome.runtime.sendMessage({
        target: "offscreen",
        type,
        payload,
    });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || message.target === "offscreen") {
        return false;
    }

    if (message.type === "GET_MODEL_STATUS") {
        sendToOffscreen("GET_MODEL_STATUS")
            .then(status => sendResponse({ ok: true, ...status }))
            .catch(error => sendResponse({ ok: false, status: "error", error: error.message || String(error) }));
        return true;
    }

    if (message.type === "GET_SETTINGS") {
        getSettings()
            .then(settings => sendResponse({ ok: true, ...settings }))
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    if (message.type === "SET_AUTO_SCAN") {
        chrome.storage.local.set({ autoScanEnabled: Boolean(message.enabled) })
            .then(() => sendResponse({ ok: true, autoScanEnabled: Boolean(message.enabled) }))
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    if (message.type === "ADD_ALLOWLIST_DOMAIN") {
        const domain = normalizeDomain(message.domain);
        if (!domain) {
            sendResponse({ ok: false, error: "Enter a valid domain such as example.com" });
            return false;
        }
        getSettings()
            .then(async settings => {
                const updated = [...new Set([...settings.allowlist, domain])].sort();
                await chrome.storage.local.set({ allowlist: updated });
                sendResponse({ ok: true, allowlist: updated });
            })
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    if (message.type === "REMOVE_ALLOWLIST_DOMAIN") {
        const domain = normalizeDomain(message.domain);
        getSettings()
            .then(async settings => {
                const updated = settings.allowlist.filter(entry => entry !== domain);
                await chrome.storage.local.set({ allowlist: updated });
                sendResponse({ ok: true, allowlist: updated });
            })
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    if (message.type === "SAVE_FEEDBACK") {
        const entry = message.entry || {};
        const record = {
            timestamp: new Date().toISOString(),
            senderDomain: normalizeDomain(entry.senderDomain),
            verdict: String(entry.verdict || ""),
            risk: Number.isFinite(entry.risk) ? Math.max(0, Math.min(100, Math.round(entry.risk))) : 0,
            source: String(entry.source || ""),
            feedbackType: entry.feedbackType === "false_negative" ? "false_negative" : "false_positive",
            reasons: Array.isArray(entry.reasons) ? entry.reasons.slice(0, 3).map(String) : [],
        };
        chrome.storage.local.get({ feedbackLog: [] })
            .then(async stored => {
                const updated = [record, ...(Array.isArray(stored.feedbackLog) ? stored.feedbackLog : [])].slice(0, 100);
                await chrome.storage.local.set({ feedbackLog: updated });
                sendResponse({ ok: true, feedbackLog: updated });
            })
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    if (message.type === "GET_FEEDBACK") {
        chrome.storage.local.get({ feedbackLog: [] })
            .then(stored => sendResponse({ ok: true, feedbackLog: Array.isArray(stored.feedbackLog) ? stored.feedbackLog : [] }))
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    if (message.type === "CLEAR_FEEDBACK") {
        chrome.storage.local.set({ feedbackLog: [] })
            .then(() => sendResponse({ ok: true, feedbackLog: [] }))
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    if (message.type === "SCAN_EMAIL") {
        getSettings()
            .then(settings =>
                sendToOffscreen("SCAN_EMAIL", {
                    rawEmail: message.rawEmail || "",
                    emailMeta: message.emailMeta || {},
                    allowlist: settings.allowlist,
                })
            )
            .then(response => sendResponse(response))
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    return false;
});
