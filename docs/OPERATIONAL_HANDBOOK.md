# Operational Handbook

## Health Checks

- Service worker responds to GET_DASHBOARD_DATA.
- Feed refresh alarm fires every 12 hours.
- Validation script passes.

## Diagnostics

- Console logs in service worker and content scripts.
- `GET_METRICS` returns analysis count and latency.
- Dashboard shows feed status.

## Common Issues

- Badge not showing: check showFloatingBadge setting.
- No score: page may be a browser internal page (not analyzable).
- Feed errors: check network and API keys.

## Rollback

- Install previous extension version.
- Clear storage if corrupted.
