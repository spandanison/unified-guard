# Privacy Architecture

## 1. Local Processing

The following is processed only on the device:

- Page DOM, forms, scripts, iframes, text samples.
- Password strength and reuse digests (salted SHA-256 prefix only).
- File hashes (SHA-256) for download inspection.
- Fingerprinting and tracker detection.
- All risk scoring and AI reasoning (local heuristics).

## 2. Data That May Leave the Device

Only with user consent and where needed:

- First 5 hex characters of a SHA-1 password hash (HIBP k-anonymity). Can be disabled.
- URLs or hashes queried to VirusTotal / Google Safe Browsing / AbuseIPDB / AlienVault OTX (only if API keys set by user).
- Domain names for RDAP / Certificate Transparency lookups (only if free live feeds enabled).

No page content, passwords, or personal data is uploaded.

## 3. Retention

- History: last 250 entries (configurable).
- Download logs: last 100 entries.
- Metrics: aggregate counts only.
- Cached intel: feed data with timestamp.
- All stored in chrome.storage.local.

## 4. Encryption

- Cloud calls use HTTPS.
- Local storage relies on browser profile encryption.
- No plaintext passwords are stored.

## 5. User Consent and Control

- Cloud feeds can be disabled via "Local-Only Privacy Mode".
- HIBP password check can be disabled.
- User can view, export, and delete all stored data from the dashboard.
- User can bypass warnings (audited in history).

## 6. Deletion

- "Clear all data" removes history, logs, metrics, cached intel, and password digests.
- Uninstalling the extension removes all extension storage.
