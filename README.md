<p align="center">
  <img src="docs/images/phishiphy.png" width="100%" alt="Phishiphy — Spot phishing before you click. Offline email checks for Chrome.">
</p>

<p align="center">
  <b><a href="#install-in-chrome">Install</a></b> ·
  <a href="#inside-the-inbox">Preview</a> ·
  <a href="#how-it-works">Design</a> ·
  <a href="#evaluation">Results</a> ·
  <a href="PRIVACY.md">Privacy</a>
</p>

**Phishiphy** checks messages you open in Gmail and Outlook Web. It shows where a link really goes, explains suspicious requests, and warns you before you follow a high-risk link. For any other inbox, paste the message into the Chrome popup.

The scanner runs entirely on your device. The extension bundles its own language model, rules, and domain filter, so it can check a message without sending it to a server.

## Install in Chrome

1. [**Download Phishiphy**](https://github.com/redig-01/Phishiphy/archive/refs/heads/main.zip) and extract the ZIP, or clone this repository.
2. Open `chrome://extensions` in Chrome and turn on **Developer mode**.
3. Click **Load unpacked** and select the [`extension/`](extension/) folder inside the project. It contains `manifest.json`.
4. Pin **Phishiphy**, wait for **Scanner ready**, and refresh any open Gmail or Outlook Web tabs.

No build step, API key, or model download is required. Keep the extracted folder in place while the extension is installed.

## Inside the inbox

A link says **example.org**, but its destination is **example.net**. Phishiphy shows both domains next to the message, along with the wording that raised the risk score.

<p align="center">
  <img src="docs/images/verdict.png" width="740" alt="Example Phishiphy warning showing a mismatched link, a request for credentials, and the flagged sentence.">
</p>

- **Check a message manually.** Paste the subject and body into the popup and press <kbd>Ctrl</kbd> + <kbd>Enter</kbd> or <kbd>⌘</kbd> + <kbd>Enter</kbd>. Plain text can lose link destinations and sender details that the inbox scan can see.
- **Inspect a flagged link.** If you click a link marked as high risk, Phishiphy pauses navigation and shows the [actual destination](docs/images/link-warning.png).
- **Choose what gets scanned.** Auto-scan starts enabled. Turn it off in the popup to scan only when you choose. Trusted domains can bypass softer checks, but hard warnings still apply.

> [!NOTE]
> A **Safe** result can still be wrong. The score combines rules and model output. It is not a probability that a message is genuine.

## How it works

The domain counts below describe this repository. The Chrome Web Store 2.0.2 package uses a smaller filter built from seven bundled domains. It omits external feeds and retains the same language model and structural checks.

| Stage | What happens in Chrome |
| :--- | :--- |
| **01 &nbsp; Inspect** | [Inbox extraction](extension/src/content.js) collects the visible message, sender details, links, and attachment names. [Rules](extension/src/rules.js) compare domains, check for impersonation, and query a [local filter](extension/src/bloom.js) built from 149,092 domains. |
| **02 &nbsp; Read** | Clear threats can skip inference. For other messages, [an offscreen document](extension/src/offscreen.js) runs an INT8 DistilBERT model through ONNX Runtime Web. Long emails use up to two text windows. |
| **03 &nbsp; Explain** | [Scoring](extension/src/scoring.js) combines the calibrated model output with rule signals and sender context. The popup and inbox show **Safe**, **Suspicious**, or **Phishing** with reasons. |

**What stays on your device?** Phishiphy encrypts trusted domains and up to 100 optional feedback entries. Each entry keeps only the correction type, verdict, and score. You can clear them or export an unencrypted JSON file under **Local feedback**. [Read the privacy policy →](PRIVACY.md)

## Evaluation

The recorded evaluation used **775 held-out messages**. The hybrid classifier caught **375 of 381** phishing messages and flagged **5 of 394** legitimate messages.

| Classifier | Accuracy | False positives | Missed phishing |
| :--- | ---: | ---: | ---: |
| TF-IDF + logistic regression | 96.90% | 9 | 15 |
| DistilBERT · INT8 ONNX | 98.58% | 5 | 6 |
| **Rules + INT8 ONNX** | **98.58%** | **5** | **6** |

The benchmark used cleaned text and a binary phishing threshold. It does not measure live inbox performance or the benefit of inspecting link destinations and HTML. The [evaluation report](harness/README.md) breaks down human-written, AI-generated, and transactional messages.

## Development

Use Node.js 22 for the extension tests. From the repository root, run the following commands.

```sh
cd extension
npm ci
node --test tests/extension.test.mjs
npm run bench:rules
```

For browser tests, install Playwright Chromium with `npx playwright-core install chromium` and run `npm test`. To build the extension ZIP, run `npm run pack` with Python 3 available as `python`.

[Extension guide](extension/README.md) &nbsp; · &nbsp; [Training and evaluation](harness/README.md) &nbsp; · &nbsp; [Data preparation](data-sets/tools/)

---

<p align="center">
  <img src="extension/icons/phishiphy-48.png" width="32" alt=""><br>
  <a href="#install-in-chrome"><b>Install Phishiphy</b></a> &nbsp; · &nbsp; <a href="PRIVACY.md">Privacy</a>
</p>
