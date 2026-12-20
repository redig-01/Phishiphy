# Phishiphy privacy policy

Last updated December 20, 2026 · Version 2.0.2

Phishiphy checks email inside Chrome. It does not send your messages, scan results, or feedback to the developer or a remote inference service. Your webmail provider still handles your email as usual.

## What the scanner reads

With auto-scan enabled, Phishiphy reads visible messages in Gmail and Outlook Web. It uses the subject and body, sender details, visible reply and relay information, attachment names, links, and indicators such as embedded forms. Manual scans read the text you paste into the popup.

On supported webmail pages, Phishiphy detects changes in the open message and handles clicks on flagged links to show a warning before navigation. It does not keep a click log or a browsing history. If you choose to continue, your browser opens the destination, which may receive information from that visit.

The [model and rules](extension/src/offscreen.js) run locally. The extension disables remote models and restricts extension page connections to its own resources in the [manifest](extension/manifest.json). It uses no analytics or advertising services.

## Limited Use

Phishiphy’s use of information received from Google APIs complies with the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq), including the [Limited Use requirements](https://developer.chrome.com/docs/webstore/program-policies/limited-use). Phishiphy uses this information only to check email for phishing, explain the results, and warn about suspicious links. It does not sell or share this information, use it for advertising, or send it to people for review.

## What Chrome saves

Phishiphy uses `chrome.storage.local` for your auto-scan preference, trusted sender domains, and optional feedback. Ordinary scans do not create a saved message history.

Choosing **Not phishing** or **Report missed** saves only the correction type, original verdict, and numeric risk score. The log retains the latest 100 corrections. Explanations can show a sentence from the message while you review a result. Phishiphy does not save that sentence, sender details, links, or timestamps in the feedback log.

Phishiphy encrypts the feedback log and trusted domains with AES-GCM before saving them. Chrome stores the non-extractable key in the extension’s local IndexedDB. This protects the stored records but does not prevent someone with access to your open browser profile from using the popup. The Auto-scan switch is stored separately as an on/off preference. Phishiphy does not sync these settings or logs.

**Upgrading from earlier builds.** Previous feedback records could include sender domains and quoted text. Version 2.0.2 converts those records to the three fields above and encrypts them on upgrade. It does not modify files you previously exported.

## Your controls

- Turn off **Auto-scan** in the popup to stop automatic checks.
- Add or remove entries under **Trusted domains**.
- Open **Local feedback** to clear the saved log or export an unencrypted JSON copy of the three fields. Clearing the log does not delete exported copies. Older exports may contain excerpts or other identifying information.

## Contact

Open an issue in the Phishiphy repository for privacy questions. Please omit personal information, email content, and feedback exports.
