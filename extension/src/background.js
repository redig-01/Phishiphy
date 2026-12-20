import { feedbackRecord, migrateLocalData, normalizeDomain, seal, unseal } from "./private-storage.js";

const OFFSCREEN_PATH = "src/offscreen.html";
let creatingOffscreen = null;

// Serialize storage changes across inbox tabs, popup actions and upgrades.
let pending = Promise.resolve();
let migrated = false;
function withStorage(action) {
    const result = pending.then(async () => {
        if (!migrated) {
            await migrateLocalData();
            migrated = true;
        }
        return action();
    });
    pending = result.catch(() => {});
    return result;
}

function upgrade() {
    withStorage(() => {}).catch(() => console.warn("Local data migration will retry on next use."));
}
chrome.runtime.onInstalled.addListener(upgrade);
chrome.runtime.onStartup.addListener(upgrade);

async function getSettings() {
    const data = await chrome.storage.local.get(["autoScanEnabled", "allowlist"]);
    return {
        allowlist: await unseal("allowlist", data.allowlist),
        autoScanEnabled: data.autoScanEnabled !== false,
    };
}

async function updateDomain(message) {
    const domain = normalizeDomain(message.domain);
    if (!domain) throw new Error("Enter a valid domain such as example.com");
    const settings = await getSettings();
    const domains = new Set(settings.allowlist);
    if (message.type === "ADD_ALLOWLIST_DOMAIN") domains.add(domain);
    else domains.delete(domain);
    const allowlist = [...domains].sort();
    if (allowlist.length) {
        await chrome.storage.local.set({ allowlist: await seal("allowlist", allowlist) });
    } else {
        await chrome.storage.local.remove("allowlist");
    }
    return { allowlist };
}

async function feedback(message) {
    if (message.type === "CLEAR_FEEDBACK") {
        await chrome.storage.local.remove("feedbackLog");
        return { feedbackLog: [] };
    }
    const stored = await chrome.storage.local.get("feedbackLog");
    const feedbackLog = await unseal("feedbackLog", stored.feedbackLog);
    if (message.type === "GET_FEEDBACK") return { feedbackLog };
    const record = feedbackRecord(message.entry);
    if (!record) throw new Error("Invalid feedback");
    const updated = [record, ...feedbackLog].slice(0, 100);
    await chrome.storage.local.set({ feedbackLog: await seal("feedbackLog", updated) });
    return {};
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

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || message.target === "offscreen") {
        return false;
    }

    if (message.type === "GET_MODEL_STATUS") {
        sendToOffscreen("GET_MODEL_STATUS")
            .then(status => sendResponse({ ok: true, ...status }))
            .catch(error => sendResponse({ ok: false, status: "error", error: error.message || String(error) }));
        return true;
    }

    const fromPopup = sender.url === chrome.runtime.getURL("src/main.html");
    if (!fromPopup && ["GET_FEEDBACK", "CLEAR_FEEDBACK", "SET_AUTO_SCAN", "REMOVE_ALLOWLIST_DOMAIN"].includes(message.type)) {
        sendResponse({ ok: false, error: "Open the Phishiphy popup to manage settings." });
        return false;
    }

    function respond(action) {
        withStorage(action)
            .then(data => sendResponse({ ok: true, ...data }))
            .catch(error => sendResponse({ ok: false, error: error.message || String(error) }));
        return true;
    }

    if (message.type === "GET_SETTINGS") {
        return respond(async () => {
            const settings = await getSettings();
            return fromPopup ? settings : { autoScanEnabled: settings.autoScanEnabled };
        });
    }
    if (message.type === "SET_AUTO_SCAN") {
        return respond(async () => {
            const autoScanEnabled = Boolean(message.enabled);
            await chrome.storage.local.set({ autoScanEnabled });
            return { autoScanEnabled };
        });
    }
    if (message.type === "ADD_ALLOWLIST_DOMAIN" || message.type === "REMOVE_ALLOWLIST_DOMAIN") {
        return respond(async () => {
            const settings = await updateDomain(message);
            return fromPopup ? settings : {};
        });
    }
    if (["SAVE_FEEDBACK", "GET_FEEDBACK", "CLEAR_FEEDBACK"].includes(message.type)) {
        return respond(() => feedback(message));
    }

    if (message.type === "SCAN_EMAIL") {
        withStorage(getSettings)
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
