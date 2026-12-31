# Threat Model

## 1. Assets

- User credentials (passwords, tokens, session cookies).
- Personal data (PII, browsing history, form inputs).
- Financial assets (payment cards, crypto wallets, seed phrases).
- Device resources (CPU, battery, storage).
- Browser state (extensions, settings, permissions).
- The extension itself (code, storage, configuration).

## 2. Threat Actors

- **Opportunistic scammers** — fake shops, giveaways, phishing kits.
- **Organized cybercrime** — banking trojans, ransomware, credential stuffing.
- **State-sponsored actors** — targeted surveillance, watering-hole attacks.
- **Malicious extension developers** — supply-chain attacks, permission abuse.
- **Compromised legitimate sites** — injected scripts, delayed payloads.
- **AI-assisted attackers** — generated phishing, deepfakes, prompt injection.

## 3. Attack Surfaces

- Web pages and their DOM, scripts, and network requests.
- Downloads and file handlers.
- Browser extensions and their permissions.
- Clipboard and crypto wallet providers.
- User inputs (passwords, forms, chat).
- AI assistants reading page content (prompt injection).

## 4. Trust Boundaries

- Browser sandbox boundary: extension cannot see OS processes.
- Origin boundary: content scripts run per-origin; data must not leak across origins.
- Cloud boundary: only k-anonymous or aggregated data leaves the device.
- User boundary: user can bypass warnings (audited).

## 5. Assumptions

- The browser enforces its security model (same-origin, sandbox).
- The extension code is not tampered with (update integrity verified).
- Threat intelligence feeds are best-effort and may be stale.
- Users may ignore warnings.

## 6. Mitigations (mapped to engines)

- Phishing: brand impersonation, URL tricks, form exfiltration detection.
- Malware: obfuscation, cryptominers, hidden iframes, WebAssembly detection.
- Privacy: fingerprinting, trackers, clipboard, camera/mic abuse.
- Identity: breach history, password reuse, k-anonymity HIBP.
- Crypto: wallet drainers, clipboard swap, unlimited approvals.
- AI threats: prompt injection, generated scams, fake reviews.
- Supply chain: extension permission audit, install/enable notifications.
- Scams: investment, giveaway, tech support, fake shops, charity fraud.

## 7. Residual Risk

- OS-level malware is out of scope.
- Zero-day browser exploits cannot be detected by an extension.
- A determined attacker with a compromised legitimate site may evade heuristics until correlated signals accumulate.
- The system states uncertainty when confidence is low.
