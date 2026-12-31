# AegisGuard AI

A privacy-first browser security platform that gives every website a 0-100 Trust Score.

## Mission

Help people browse safely without giving up their privacy. Every verdict is explainable, every signal is traceable, and every claim is defensible.

## Product Philosophy

- Calm, not alarming. We inform; we do not scare.
- Local first. Analysis runs on the device by default.
- Transparent. Evidence, confidence, and uncertainty are always shown.
- Honest. We state what we cannot detect.
- Minimal. We add capability only when it improves user outcomes.

## What It Does

- Scores every website from 0 to 100.
- Detects phishing, scams, malware, privacy abuse, crypto drainers, and AI-generated threats.
- Blocks critical threats with an interstitial warning page.
- Protects downloads and passwords.
- Audits installed browser extensions.
- Tracks trackers and fingerprinting.
- Produces weekly security reports.

## What It Does Not Do

- It does not replace endpoint antivirus.
- It cannot detect OS-level malware or browser zero-days.
- It cannot see traffic outside the browser.
- It does not claim perfect detection.

## Architecture (High Level)

The system is a 15-layer pipeline:

1. User Experience
2. Browser Integration
3. Signal Collection
4. Feature Extraction
5. Threat Intelligence
6. Threat Knowledge Graph
7. Correlation Engine
8. AI Inference
9. Risk Engine
10. Policy Engine
11. Decision Engine
12. Explanation Engine
13. Privacy Layer
14. Telemetry and Observability
15. Update and Trust

See `docs/ARCHITECTURE.md`.

## Trust Model

- All analysis is local by default.
- Optional cloud feeds require explicit user consent and API keys.
- Password checks use k-anonymity (only 5 hex chars sent).
- No page content leaves the device.

## Performance Budgets

- Page analysis <= 200 ms.
- CPU <= 5% during analysis.
- Memory <= 50 MB.
- Idle CPU <= 1%.

## Documentation

- `docs/EXECUTIVE_OVERVIEW.md`
- `docs/PRODUCT_VISION.md`
- `docs/ARCHITECTURE.md`
- `docs/AI_ARCHITECTURE.md`
- `docs/SECURITY_MODEL.md`
- `docs/PRIVACY.md`
- `docs/ENGINEERING_GOALS.md`
- `docs/DEPLOYMENT.md`
- `docs/API.md`
- `docs/DEVELOPER_GUIDE.md`
- `docs/OPERATIONAL_HANDBOOK.md`
- `docs/TROUBLESHOOTING.md`
- `docs/CHANGELOG.md`
- `docs/ROADMAP.md`
- `docs/GLOSSARY.md`
- `docs/THREAT_MODEL.md`

## Install

1. Open chrome://extensions.
2. Enable Developer mode.
3. Click Load unpacked.
4. Select this folder.

## Verify

```
npm run validate
npm test
```

## License

MIT.
