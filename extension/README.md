# Phishiphy for Chrome

[Install the extension](../README.md#install-in-chrome) · [Privacy](../PRIVACY.md) · [Training and evaluation](../harness/README.md)

This folder is a loadable Manifest V3 extension. The [manifest](manifest.json) specifies Chrome 116 or later. The browser loads the bundled model and runtime directly. Node.js and Python are development tools.

## Following a scan

1. [content.js](src/content.js) extracts visible messages in Gmail and Outlook Web. It compares displayed and actual link destinations, tracks changes between threads, and renders warnings in a shadow root. [main.js](src/main.js) handles pasted text, settings and feedback exports.
2. [background.js](src/background.js) routes requests to an offscreen document and manages local preferences and feedback.
3. [rules.js](src/rules.js) checks sender and link domains, attachment names, credential forms and message wording. It unwraps supported tracking links before checking [rules.json](data/rules.json) and the [Bloom filter](src/bloom.js). The filter is a snapshot and can return false positives.
4. [offscreen.js](src/offscreen.js) keeps the model available between scans. Hard blocks can skip inference. For longer text, the model reads up to two windows, so it may miss text in the middle.
5. [scoring.js](src/scoring.js) applies temperature scaling, combines structural signals with wording and context, and returns a verdict. The [bundled calibration](data/calibration.json) sets the Suspicious threshold at 42 and Phishing at 57 on the 0–100 scale.

## Local records

[private-storage.js](src/private-storage.js) accepts only correction type, verdict and risk score for feedback. On upgrade it migrates legacy arrays before the worker handles storage requests. Feedback and trusted domains use separate AES-GCM records with fresh IVs and field-specific authenticated data. The extension keeps its non-extractable key in IndexedDB in the same browser profile. Exports contain only the three feedback fields in plain JSON.

## Runtime files

| Path | Contents |
| --- | --- |
| [model-chrome/](model-chrome/) | INT8 DistilBERT weights, tokenizer, vocabulary and model configuration |
| [src/lib/](src/lib/) | Transformers.js, ONNX Runtime Web module and WebAssembly binary |
| [data/](data/) | Rules, calibration and compiled domain filter |
| [icons/](icons/) and [src/fonts/](src/fonts/) | Phishiphy wordmarks, toolbar icons and Manrope |

## Test and package

Run these commands from this directory with Node.js 22 and Python 3.

```sh
npm ci
npx playwright-core install chromium
npm test
npm run bench:rules
npm run pack
```

The [browser test](tests/e2e.test.mjs) loads the unpacked extension into an isolated Chromium profile and intercepts Gmail with fixture HTML. It checks message changes, link warnings, local feedback and popup scanning. It does not require an inbox login.

The [rule benchmark](tests/benchmark-rules.mjs) runs 40 cases with a fixed model score to isolate rule behavior. The [packager](scripts/pack-cws.py) writes a versioned ZIP under `../dist/` with the manifest at its root. It excludes development dependencies, tests and training artifacts.
