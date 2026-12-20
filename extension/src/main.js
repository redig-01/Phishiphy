const emailInput = document.getElementById("email-content");
const scanButton = document.getElementById("scan-now");
const clearButton = document.getElementById("clear-input");
const modelStatusEl = document.getElementById("model-status");
const autoScanToggle = document.getElementById("auto-scan-toggle");
const resultCard = document.getElementById("result-card");
const resultBadge = document.getElementById("extension-results");
const resultMeta = document.getElementById("result-meta");
const riskBar = document.getElementById("risk-bar");
const explanationList = document.getElementById("extension-explanation");
const allowlistCount = document.getElementById("allowlist-count");
const allowlistInput = document.getElementById("allowlist-input");
const allowlistAdd = document.getElementById("allowlist-add");
const allowlistError = document.getElementById("allowlist-error");
const allowlistItems = document.getElementById("allowlist-items");
const feedbackCount = document.getElementById("feedback-count");
const feedbackItems = document.getElementById("feedback-items");
const feedbackExport = document.getElementById("feedback-export");
const feedbackClear = document.getElementById("feedback-clear");
let latestFeedback = [];

const scanLabel = scanButton.querySelector("span");
const resultSource = document.getElementById("result-source");
const settingsError = document.getElementById("settings-error");
const editor = document.querySelector(".editor");
const editorTools = document.querySelector(".editor-tools");
const nextStep = document.getElementById("next-step");
const guidance = {
    green: "If in doubt, verify the sender.",
    amber: "Verify the sender before you reply.",
    red: "Avoid links and attachments.",
    error: "Edit the email and try again.",
};
const modifier = navigator.platform.startsWith("Mac") ? "⌘" : "Ctrl";
document.getElementById("scan-hint").textContent = `${modifier} + Enter to scan`;
let revision = 0;

function setResultView({ verdict, color, risk, source, scanTimeMs, reasons = [] }) {
    resultCard.className = color;
    resultBadge.textContent = verdict.charAt(0) + verdict.slice(1).toLowerCase();
    nextStep.textContent = guidance[color];
    resultMeta.textContent = risk == null ? "" : `${risk}%`;
    riskBar.style.strokeDasharray = `${Math.max(0, Math.min(100, risk ?? 0))} 100`;
    resultSource.textContent = source ? `${source} · ${scanTimeMs} ms` : "";
    explanationList.replaceChildren();
    for (const reason of reasons) {
        const item = document.createElement("li");
        item.textContent = reason;
        explanationList.append(item);
    }
    editor.hidden = scanButton.hidden = true;
    resultCard.hidden = false;
    resultBadge.focus();
}

function renderAllowlist(domains) {
    allowlistCount.hidden = domains.length === 0;
    allowlistCount.textContent = String(domains.length);
    allowlistItems.replaceChildren();
    for (const domain of domains) {
        const row = document.createElement("li");
        const label = document.createElement("span");
        label.textContent = domain;
        const remove = document.createElement("button");
        remove.type = "button";
        remove.className = "remove-domain";
        remove.textContent = "Remove";
        remove.setAttribute("aria-label", `Remove ${domain}`);
        remove.addEventListener("click", () => updateDomains("REMOVE_ALLOWLIST_DOMAIN", domain));
        row.append(label, remove);
        allowlistItems.append(row);
    }
}

async function request(message) {
    const response = await chrome.runtime.sendMessage(message);
    if (!response?.ok) throw new Error(response?.error || "Scanner unavailable. Reopen Phishiphy to retry.");
    return response;
}

async function updateDomains(type, domain) {
    allowlistError.textContent = "";
    try {
        const response = await request({ type, domain });
        renderAllowlist(response.allowlist);
        if (type === "ADD_ALLOWLIST_DOMAIN") {
            allowlistInput.value = "";
            allowlistInput.focus();
        }
    } catch (error) {
        allowlistError.textContent = error.message;
    }
}

async function pollModelStatus() {
    try {
        const response = await request({ type: "GET_MODEL_STATUS" });
        if (response.status === "ready") {
            modelStatusEl.textContent = "Scanner ready";
            modelStatusEl.className = "ready";
            scanButton.disabled = false;
            return;
        }
        if (response.status === "error") throw new Error(response.error || "Could not load the local model.");
        setTimeout(pollModelStatus, 400);
    } catch (error) {
        modelStatusEl.textContent = "Scanner unavailable";
        modelStatusEl.className = "error";
        document.getElementById("model-error").textContent = error.message;
    }
}

function renderFeedback(entries) {
    latestFeedback = Array.isArray(entries) ? entries : [];
    feedbackCount.hidden = latestFeedback.length === 0;
    feedbackCount.textContent = String(latestFeedback.length);
    feedbackExport.disabled = latestFeedback.length === 0;
    feedbackClear.disabled = latestFeedback.length === 0;
    feedbackItems.replaceChildren();
    for (const entry of latestFeedback.slice(0, 10)) {
        const row = document.createElement("li");
        const label = document.createElement("span");
        label.textContent = entry.feedbackType === "false_negative" ? "Missed" : "False positive";
        const meta = document.createElement("small");
        meta.textContent = `${entry.verdict} ${entry.risk}%`;
        row.append(label, meta);
        feedbackItems.append(row);
    }
}

async function loadFeedback() {
    try {
        const response = await request({ type: "GET_FEEDBACK" });
        renderFeedback(response.feedbackLog);
    } catch {
        settingsError.textContent = "Unable to read local feedback.";
        renderFeedback([]);
        feedbackClear.disabled = false;
    }
}

async function loadSettings() {
    try {
        const settings = await request({ type: "GET_SETTINGS" });
        autoScanToggle.checked = settings.autoScanEnabled;
        autoScanToggle.disabled = false;
        renderAllowlist(settings.allowlist);
    } catch (error) {
        settingsError.textContent = error.message;
    }
    await loadFeedback();
}

scanButton.addEventListener("click", async () => {
    const rawEmail = emailInput.value;
    if (!rawEmail.trim()) {
        emailInput.focus();
        emailInput.setCustomValidity("Paste an email before scanning.");
        emailInput.reportValidity();
        return;
    }

    const scanRevision = revision;
    resultCard.hidden = true;
    scanButton.disabled = true;
    scanButton.setAttribute("aria-busy", "true");
    scanLabel.textContent = "Scanning…";
    try {
        const response = await request({ type: "SCAN_EMAIL", rawEmail, emailMeta: {} });
        if (revision === scanRevision) setResultView(response.result);
    } catch (error) {
        if (revision === scanRevision) {
            setResultView({ verdict: "Scan failed", color: "error", reasons: [error.message] });
        }
    } finally {
        scanButton.disabled = false;
        scanButton.removeAttribute("aria-busy");
        scanLabel.textContent = "Scan email";
    }
});

function resetResult() {
    revision++;
    resultCard.hidden = true;
    editor.hidden = scanButton.hidden = false;
    editorTools.hidden = !emailInput.value;
    emailInput.setCustomValidity("");
}

function clearEmail() {
    emailInput.value = "";
    resetResult();
    explanationList.replaceChildren();
    emailInput.focus();
}

emailInput.addEventListener("input", resetResult);
emailInput.addEventListener("keydown", event => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey) && !event.isComposing) {
        event.preventDefault();
        scanButton.click();
    }
});

// Accept a user-initiated paste from the initial popup without reading the clipboard in advance.
document.addEventListener("paste", event => {
    if (!resultCard.hidden || !["BODY", "BUTTON"].includes(event.target.tagName)
        || event.target.closest(".settings") || emailInput.value) return;
    const text = event.clipboardData?.getData("text/plain");
    if (!text) return;
    event.preventDefault();
    emailInput.value = text;
    resetResult();
    emailInput.focus();
});

clearButton.addEventListener("click", clearEmail);
document.getElementById("new-scan").addEventListener("click", clearEmail);
document.getElementById("edit-email").addEventListener("click", () => {
    resetResult();
    emailInput.focus();
});

autoScanToggle.addEventListener("change", async () => {
    settingsError.textContent = "";
    try {
        await request({ type: "SET_AUTO_SCAN", enabled: autoScanToggle.checked });
    } catch (error) {
        autoScanToggle.checked = !autoScanToggle.checked;
        settingsError.textContent = error.message;
    }
});

allowlistAdd.form.addEventListener("submit", event => {
    event.preventDefault();
    updateDomains("ADD_ALLOWLIST_DOMAIN", allowlistInput.value);
});

feedbackExport.addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(latestFeedback, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "phishiphy-feedback.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
});

feedbackClear.addEventListener("click", async () => {
    try {
        const response = await request({ type: "CLEAR_FEEDBACK" });
        renderFeedback(response.feedbackLog);
    } catch (error) {
        settingsError.textContent = error.message;
    }
});

loadSettings();
pollModelStatus();
