// Keep the non-extractable key in this extension's IndexedDB, separate from
// chrome.storage.local. It survives service worker restarts in this profile.
const encoder = new TextEncoder();
let keyPromise;

async function openKey() {
    const db = await new Promise((resolve, reject) => {
        const request = indexedDB.open("phishiphy-local", 1);
        request.onupgradeneeded = () => request.result.createObjectStore("keys");
        request.onerror = () => reject(request.error);
        request.onsuccess = () => resolve(request.result);
    });
    try {
        // Prepare outside the transaction so it stays active during get/add.
        const candidate = await crypto.subtle.generateKey(
            { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
        );
        return await new Promise((resolve, reject) => {
            const tx = db.transaction("keys", "readwrite");
            const store = tx.objectStore("keys");
            const request = store.get("local-v1");
            request.onsuccess = () => {
                if (!request.result) store.add(candidate, "local-v1");
            };
            tx.oncomplete = () => resolve(request.result || candidate);
            tx.onabort = () => reject(tx.error || new Error("Local key unavailable"));
        });
    } finally {
        db.close();
    }
}

function localKey() {
    keyPromise ??= openKey().catch(error => {
        keyPromise = null;
        throw error;
    });
    return keyPromise;
}

function params(field, iv) {
    return { name: "AES-GCM", iv, additionalData: encoder.encode("phishiphy:v1:" + field) };
}

export async function seal(field, value) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const bytes = await crypto.subtle.encrypt(params(field, iv), await localKey(),
        encoder.encode(JSON.stringify(value)));
    // Chrome storage accepts JSON values, not ArrayBuffers.
    return { version: 1, iv: Array.from(iv), data: Array.from(new Uint8Array(bytes)) };
}

export async function unseal(field, record) {
    if (record === undefined) return [];
    if (record?.version !== 1 || record.iv?.length !== 12 || !Array.isArray(record.data)) {
        throw new Error("Invalid local storage format");
    }
    const bytes = await crypto.subtle.decrypt(params(field, new Uint8Array(record.iv)),
        await localKey(), new Uint8Array(record.data));
    return JSON.parse(new TextDecoder().decode(bytes));
}

export function feedbackRecord(entry) {
    // Project untrusted and legacy messages onto the same closed schema.
    // Never copy strings such as source, sender, explanations or excerpts.
    const { verdict, risk, feedbackType } = entry ?? {};
    if (!["SAFE", "SUSPICIOUS", "PHISHING"].includes(verdict)
        || !["false_positive", "false_negative"].includes(feedbackType)
        || !Number.isFinite(risk)) return null;
    return { feedbackType, verdict, risk: Math.min(100, Math.max(0, Math.round(risk))) };
}

export function normalizeDomain(rawDomain) {
    if (typeof rawDomain !== "string") return "";
    const cleaned = rawDomain.trim().toLowerCase()
        .replace(/^https?:\/\//, "")
        .replace(/\/.*$/, "")
        .replace(/^www\./, "");
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleaned) ? cleaned : "";
}

export async function migrateLocalData() {
    const { feedbackLog, allowlist } = await chrome.storage.local.get(["feedbackLog", "allowlist"]);
    const updates = {};
    if (Array.isArray(feedbackLog)) {
        const records = feedbackLog.map(feedbackRecord).filter(Boolean).slice(0, 100);
        if (records.length) updates.feedbackLog = await seal("feedbackLog", records);
        else await chrome.storage.local.remove("feedbackLog");
    }
    if (Array.isArray(allowlist)) {
        const domains = [...new Set(allowlist.map(normalizeDomain).filter(Boolean))].sort();
        if (domains.length) updates.allowlist = await seal("allowlist", domains);
        else await chrome.storage.local.remove("allowlist");
    }
    if (Object.keys(updates).length) await chrome.storage.local.set(updates);
}
