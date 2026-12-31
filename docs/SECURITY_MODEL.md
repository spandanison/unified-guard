# Security Model

## Trust Boundaries

- Browser sandbox: extension cannot access OS processes.
- Origin boundary: content scripts are scoped per origin.
- Cloud boundary: only k-anonymous or aggregated data leaves.
- User boundary: user can bypass warnings (audited).

## Attack Surface

- Web pages, scripts, downloads, extensions, clipboard, crypto providers.

## Assumptions

- Browser enforces same-origin and sandbox.
- Extension code is not tampered with (validated by script).
- Threat feeds are best-effort.

## Mitigations

- CSP on extension pages.
- No eval of remote code.
- Signed updates via store.
- Dependency-free core (zero npm runtime deps).

## Browser API Limitations

The extension cannot detect OS malware, kernel rootkits, or browser zero-days. It states this in UI and docs.

## Update Process

- Versioned releases.
- Validation script checks manifest, CSP, and referenced files.
- Rollback by installing previous version.

## Vulnerability Disclosure

Report security issues privately to the maintainer. Do not open public issues for vulnerabilities.
