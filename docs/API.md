# API Documentation (Message Types)

The service worker handles these message types:

- PAGE_ANALYSIS_DATA — content script submits page data; returns result.
- GET_ACTIVE_TAB_REPORT — returns current tab report and settings.
- FORCE_RESCAN_TAB — deep rescan with live intel.
- CHECK_PASSWORD_EVENT — password reuse + breach check.
- CHECK_PASSWORD_MANUAL — manual password check.
- INSPECT_URL_AND_TEXT — inspect a URL/text sample.
- SCAN_LOCAL_FILE — analyze a downloaded file by hash.
- LOOKUP_DOMAIN_INTEL — RDAP + CT lookup.
- REFRESH_FEEDS — refresh threat feeds.
- AUDIT_EXTENSIONS — run extension auditor.
- BYPASS_WARNING — bypass a critical warning.
- ADD_TO_LIST / REMOVE_FROM_LIST — allowlist/blocklist management.
- GET_DASHBOARD_DATA — full dashboard data.
- SAVE_SETTINGS — save settings.
- OPEN_DASHBOARD — open dashboard tab.
- GET_METRICS — return metrics.
- REPORT_FEEDBACK — record user feedback.

All responses include `{ ok, ... }` or an error.
