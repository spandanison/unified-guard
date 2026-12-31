# API Contracts (Version 1)

## Principles

- Messages are versioned by extension version.
- Every response includes `ok: boolean`.
- Errors include `error: string`.
- No breaking changes without major version bump.

## Envelope

Request: `{ type: string, ...params }`
Response: `{ ok: boolean, ...data }` or `{ ok: false, error: string }`

## Stability

- New fields are additive.
- Removed fields require deprecation cycle.
- See `docs/API.md` for the full message list.
