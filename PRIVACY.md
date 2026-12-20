# Phishiphy privacy policy

Last updated December 20, 2026

Phishiphy checks email inside Chrome. It does not send your messages, scan results, or feedback to the developer or a remote inference service. Your webmail provider still handles your email as usual.

## What the scanner reads

With auto-scan enabled, Phishiphy reads visible messages in Gmail and Outlook Web. It uses the subject and body, sender details, visible reply and relay information, attachment names, links, and indicators such as embedded forms. Manual scans read the text you paste into the popup.

The [model and rules](extension/src/offscreen.js) run locally. The extension disables remote models and restricts extension page connections to its own resources in the [manifest](extension/manifest.json). It uses no analytics or advertising services.

## What Chrome saves

Phishiphy uses `chrome.storage.local` for your auto-scan preference, trusted sender domains, and optional feedback. Ordinary scans do not create a saved message history.

Choosing **Not phishing** or **Report missed** saves a local record. It includes the time, sender domain, verdict, risk score, scan source, feedback type, and up to three reasons. Reasons can include domains or a [flagged excerpt of up to 140 characters](extension/src/scoring.js). The log retains the latest 100 records.

## Your controls

- Turn off **Auto-scan** in the popup to stop automatic checks.
- Add or remove entries under **Trusted domains**.
- Open **Local feedback** to export a JSON copy or clear the saved log. Exported files can include message excerpts. Clearing the log does not delete copies you exported.

## Contact

Open an issue in the Phishiphy repository for privacy questions. Please omit personal information, email content, and feedback exports.
