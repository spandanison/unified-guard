# Architecture: Layered Security Platform

This document describes the layered architecture of the browser security extension. It replaces the earlier "collection of independent features" design with a single evidence-driven pipeline.

## 1. Layers (in order)

1. **Signal Collection** — gathers raw observations from the browser and the page.
   - Sources: content scripts (DOM, forms, scripts, iframes, permissions), runtime hooks (canvas, WebGL, audio, clipboard, Web3 RPC, media, notifications, popups), webNavigation (redirect chains), downloads, chrome.management (extensions), storage.
   - Rule: collection is read-only and passive. It never changes page behavior.

2. **Feature Extraction** — converts raw signals into typed features.
   - Examples: `hasPasswordField`, `thirdPartyDomainCount`, `obfuscatedJsCount`, `redirectHopCount`, `walletApprovalUnlimited`, `hiddenPromptInjectionCount`.
   - Output: a normalized feature vector per tab.

3. **Normalization** — cleans and scales features.
   - Deduplicates, clamps, fills missing values with safe defaults, converts units.
   - Ensures every engine receives the same shape of input.

4. **Threat Correlation** — combines features across engines.
   - Looks for multi-signal patterns (e.g., brand impersonation + login form + suspicious TLD).
   - Uses temporal correlation: signals from the same registrable domain across tabs and visits.

5. **Threat Graph Analysis** — builds a graph of entities and relationships.
   - Nodes: domains, IPs, scripts, extensions, wallets, forms, iframes.
   - Edges: "loads", "submits to", "redirects to", "approves", "fingerprints".
   - Detects clusters of weak indicators that together indicate an attack.

6. **Risk Scoring** — produces multidimensional scores.
   - Dimensions: phishing, malware, privacy, identity, tracking, reputation, crypto, AI-threat, overall trust.
   - Each dimension has its own 0-100 score. The overall trust score is a weighted, non-linear combination.

7. **AI Reasoning** — explainable, reproducible inference.
   - Stages: feature extraction -> model inference -> confidence estimation -> consensus across detectors -> explainable reasoning.
   - No single model decides alone. Multiple detectors must agree for a high-severity verdict.

8. **Confidence Calibration** — adjusts confidence based on signal coverage.
   - Low signal coverage lowers confidence. Insufficient confidence produces an "uncertain" verdict, not a definitive claim.

9. **Evidence Generation** — builds the evidence list.
   - Every finding becomes an evidence item with id, engine, severity, title, technical detail, and MITRE ATT&CK tag where applicable.

10. **User-Facing Decisions** — turns the assessment into actions.
    - Badge color and score, inline warning banner, interstitial block page, popup, dashboard, notifications.
    - Actions: allow, caution, block, bypass (with audit).

## 2. Multidimensional Assessment

Each tab receives:

- `phishingScore`, `malwareScore`, `privacyScore`, `identityScore`, `trackingScore`, `reputationScore`, `cryptoScore`, `aiThreatScore`
- `overallTrustScore` (0-100)
- `threatLevel` (TRUSTED, LOW_RISK, CAUTION, HIGH_RISK, CRITICAL)
- `confidence` (0-99)
- `uncertain` (boolean)
- `evidence[]`
- `contributingSignals`
- `recommendedAction`

## 3. Correlation Over Time

- The system keeps a per-registrable-domain memory of weak signals.
- A single weak signal is not enough for a high-severity verdict.
- Repeated or combined weak signals raise the score through non-linear escalation.
- Delayed payloads are caught by re-scanning on DOM mutations and on user actions (form submit, wallet request).

## 4. Browser Extension Security Boundaries

The extension runs inside the browser sandbox. It can observe:

- DOM content and structure
- Network requests metadata (URLs, headers) where the API allows
- Permissions granted to sites and extensions
- Downloads metadata
- Clipboard access events (via hooks)
- Web3 provider RPC calls (via hooks)

It cannot observe:

- OS-level processes, kernel rootkits, or native malware
- Traffic outside the browser
- Memory of other processes
- Encrypted payloads it cannot decrypt

The system must not claim protection against threats outside these boundaries. The README and UI state this limitation clearly.

## 5. Failure Modes

- Cloud services unavailable: continue with local engines and cached intel. Mark results as "local-only".
- Threat feed unavailable: use cached feed data. Show feed status in dashboard.
- Content script not injected: service worker falls back to URL-only reputation analysis.
- Storage failure: use in-memory fallback (already implemented).
- Any engine throws: catch, log, continue with remaining engines. Never crash the pipeline.

## 6. Privacy by Design

See PRIVACY.md. Summary: local-first analysis, minimum data leaves the device, k-anonymity for password checks, user consent for cloud feeds, full data deletion on request.

## 7. Files

- `src/pipeline/*.js` — pipeline stage modules.
- `src/engines/*.js` — per-domain detectors (unchanged, called by pipeline).
- `src/utils/*` — storage, URL, crypto helpers.
- `docs/*` — this document, threat model, privacy, engineering goals.
