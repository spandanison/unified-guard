# Deployment Guide

## Load Unpacked (Development)

1. Open chrome://extensions.
2. Enable Developer mode.
3. Click Load unpacked.
4. Select the unified-guard folder.

## Production

- Publish to Chrome Web Store / Edge Add-ons.
- Enterprise: deploy via policy (ExtensionInstallForcelist).

## Configuration

- API keys (optional): VirusTotal, Google Safe Browsing, AbuseIPDB, AlienVault OTX, PhishTank.
- Local-only mode disables all outbound feeds.

## Verification

Run `npm run validate` and `npm test` before every release.
