# Developer Guide

## Setup

- Node.js 18+.
- No npm dependencies for runtime (zero external packages).

## Scripts

- `npm run generate-icons` — regenerate icons.
- `npm run validate` — validate manifest, CSP, files.
- `npm test` — run unit/integration tests.

## Code Layout

- `src/engines/` — per-domain detectors.
- `src/pipeline/` — layered pipeline stages.
- `src/utils/` — storage, URL, crypto helpers.
- `src/intel/` — threat feed integrations.
- `src/data/` — static data and threat databases.
- `background/` — service worker.
- `content/` — content scripts.
- `ui/` — popup, dashboard, warning pages.

## Adding an Engine

1. Create `src/engines/<name>.js` exporting `analyzeX(rawUrl, pageData, context)`.
2. Return `{ engine, label, riskScore, trustScore, findings, meta }`.
3. Register in `src/engines/trust-engine.js`.
4. Add tests in `tests/engines.test.js`.

## Coding Standards

- Use ES modules.
- No remote code execution.
- Keep functions pure where possible.
- Add JSDoc comments.
