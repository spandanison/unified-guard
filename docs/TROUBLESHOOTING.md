# Troubleshooting

## Extension will not load

- Check manifest.json is valid JSON.
- Run `npm run validate`.

## No badge on pages

- Enable showFloatingBadge in settings.
- Reload the page.

## Scores seem wrong

- Run a manual rescan from the popup.
- Check if the site is allowlisted/blocklisted.

## Cloud feeds failing

- Check API keys.
- Enable local-only mode to disable outbound calls.

## High CPU usage

- Disable floating badge.
- Reduce rescan frequency.
