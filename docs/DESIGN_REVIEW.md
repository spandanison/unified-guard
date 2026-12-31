# Design Review — AegisGuard AI

## Overall Product Identity

**Weakness:** The product has two identities: "AegisGuard AI" in UI and "unified-guard" as the folder. The name "AegisGuard" is generic.
**Impact:** Confuses branding; weakens trust.
**Fix:** Pick one name and apply it everywhere (manifest, docs, UI). Use "AegisGuard AI" or rename to a unique brand.

## User Experience

**Weakness:** The popup has two modes (Simple/Tech) but the toggle is small and the difference is not explained.
**Impact:** Users may not discover advanced details.
**Fix:** Add a one-line hint under the toggle. Keep Simple as default.

**Weakness:** Dashboard has many tabs (Overview, Active Site, Privacy, Downloads, Passwords, Lab, Extensions, Settings). That is a lot.
**Impact:** Cognitive load.
**Fix:** Group into fewer tabs: Overview, Activity, Tools, Settings.

## Onboarding

**Weakness:** No first-run guide. Users see a score with no explanation of what it means.
**Impact:** Confusion on first use.
**Fix:** Add a 3-step onboarding card on first run.

## Popup

**Weakness:** Score ring uses inline styles; status colors are hardcoded.
**Impact:** Inconsistent theming.
**Fix:** Use CSS variables for all status colors.

## Dashboard

**Weakness:** Inline styles throughout (style="..."). Hard to maintain.
**Impact:** Design drift, hard to restyle.
**Fix:** Move all styles to CSS classes.

**Weakness:** Tables with many columns may overflow on small screens.
**Impact:** Poor responsive behavior.
**Fix:** Make tables scrollable horizontally or collapse columns.

## Settings

**Weakness:** API keys stored in plain chrome.storage.local.
**Impact:** Security risk if device is compromised.
**Fix:** Use chrome.storage.session for keys or encrypt at rest.

## Warning Pages

**Weakness:** Warning page is minimal (32 lines HTML). No explanation of why blocked.
**Impact:** User may not trust the block.
**Fix:** Add evidence list and confidence to the warning page.

## Visual Hierarchy

**Weakness:** Many elements use the same font weight and size.
**Impact:** Hard to scan.
**Fix:** Establish a type scale (12/14/16/20/28) with clear weights.

## Typography

**Weakness:** Font stack relies on Inter/JetBrains Mono which may not be installed.
**Impact:** Fallback to system fonts; inconsistent look.
**Fix:** Bundle fonts or accept system fallback gracefully (already does).

## Spacing

**Weakness:** Mixed px values (8, 12, 16, 24) with no scale.
**Impact:** Visual inconsistency.
**Fix:** Define spacing tokens (4, 8, 12, 16, 24, 32).

## Accessibility

**Weakness:** No ARIA labels on interactive elements. No keyboard navigation tested.
**Impact:** Screen reader users cannot use the extension.
**Fix:** Add aria-labels, role, and keyboard handlers.

**Weakness:** Color-only status indicators.
**Impact:** Colorblind users cannot distinguish states.
**Fix:** Add icons or text labels alongside color.

## Animations

**Weakness:** Transitions on "all" properties (transition: all 0.15s).
**Impact:** Performance cost, janky on low-end devices.
**Fix:** Transition specific properties (background, color, transform).

## Consistency

**Weakness:** Mixed naming: "AegisGuard" vs "AegisGuard AI". Mixed case in messages.
**Impact:** Unprofessional feel.
**Fix:** Standardize naming and capitalization.

## Interaction Design

**Weakness:** Buttons change text on click ("Scanning…") with no spinner.
**Impact:** Unclear state.
**Fix:** Use a spinner icon and disable properly.

## Information Architecture

**Weakness:** The "Lab" tab mixes phishing, prompt injection, and crypto samples. Too much in one place.
**Impact:** Overwhelming.
**Fix:** Split into separate, clearly labeled tools or remove from main dashboard.

## Documentation

**Weakness:** Many docs repeat each other. No single source of truth.
**Impact:** Drift and confusion.
**Fix:** Consolidate into a docs index with one canonical doc per topic.

## Code Organization

**Weakness:** `src/layers/` contains empty index.js files. They add no value.
**Impact:** Clutter, false impression of structure.
**Fix:** Either populate with real interfaces or remove.

**Weakness:** `src/pipeline/` and `src/engines/` overlap in responsibility.
**Impact:** Confusing module boundaries.
**Fix:** Define clear ownership: engines produce findings, pipeline orchestrates.

## Naming

**Weakness:** Inconsistent file names (camelCase vs kebab-case).
**Impact:** Hard to navigate.
**Fix:** Standardize on kebab-case for files.

## APIs

**Weakness:** Message types are strings with no versioning.
**Impact:** Breaking changes risk.
**Fix:** Add version prefix (e.g., `v1/GET_ACTIVE_TAB_REPORT`).

## Engineering Practices

**Weakness:** No linting or formatting config.
**Impact:** Inconsistent code style.
**Fix:** Add ESLint + Prettier config.

**Weakness:** Tests only cover engines, not pipeline or UI.
**Impact:** Regressions in orchestration go unnoticed.
**Fix:** Add integration tests for the pipeline.

## Security Model

**Weakness:** Content Security Policy allows 'unsafe-inline' for styles.
**Impact:** XSS risk if style injection occurs.
**Fix:** Move styles to external files and remove 'unsafe-inline'.

**Weakness:** No input validation on message handlers.
**Impact:** Malformed messages could crash the worker.
**Fix:** Validate all incoming messages with a schema.

## AI Architecture

**Weakness:** "AI" is used loosely; most detection is heuristic, not ML.
**Impact:** Misleading claims.
**Fix:** Rename "AI" components to "heuristic engines" or clearly state they are rule-based.

**Weakness:** No evaluation datasets or benchmarks.
**Impact:** Cannot measure accuracy.
**Fix:** Add a labeled dataset and evaluation script.

## Privacy

**Weakness:** History stored indefinitely in chrome.storage.local.
**Impact:** Privacy risk, storage growth.
**Fix:** Add retention policy (e.g., 30 days) and user-controlled deletion.

## Performance

**Weakness:** No performance budgets enforced in code.
**Impact:** Regressions unnoticed.
**Fix:** Add timing assertions in tests.

## Scalability

**Weakness:** In-memory caches in service worker may be evicted.
**Impact:** Repeated work, inconsistent state.
**Fix:** Persist critical state to storage.

## Maintainability

**Weakness:** Large files (dashboard.js is 578 lines).
**Impact:** Hard to navigate and test.
**Fix:** Split into modules per tab.

## Testing

**Weakness:** No browser-level (E2E) tests.
**Impact:** UI regressions not caught.
**Fix:** Add Playwright tests for popup and warning pages.

## Release Readiness

**Weakness:** No changelog automation, no versioning discipline.
**Impact:** Hard to track releases.
**Fix:** Adopt semantic versioning and automated changelog.

---

## Prioritized Release Checklist

### Critical (Before Launch)
1. Fix API key storage (encrypt or session storage).
2. Add input validation to message handlers.
3. Remove 'unsafe-inline' from CSP.
4. Add ARIA labels and keyboard navigation.
5. Standardize product name.

### Important
6. Reduce dashboard tabs.
7. Add onboarding.
8. Move inline styles to CSS classes.
9. Add spacing and type scale tokens.
10. Add performance timing assertions.

### Nice-to-Have Polish
11. Add spinner icons for loading states.
12. Add colorblind-friendly indicators.
13. Improve warning page with evidence.
14. Bundle fonts.

### Technical Debt
15. Remove empty layer index files or populate them.
16. Split dashboard.js into modules.
17. Add linting and formatting.
18. Add integration tests.

### Long-Term Roadmap
19. Add labeled evaluation datasets.
20. Add E2E browser tests.
21. Implement retention policies.
22. Add enterprise policy management.
