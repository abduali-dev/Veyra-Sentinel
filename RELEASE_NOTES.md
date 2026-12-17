# Veyra Sentinel 1.1.0 — Account & Brute-Force Protection Audit

## What's New
- Local account metadata audit with aggregate-only output.
- Detection of multiple UID 0 accounts.
- Read-only Fail2ban status and active-jail checks.
- New `--account-audit` and `--fail2ban-audit` commands.
- Security Doctor and JSON/HTML reports include the new checks.
- Updated interactive menu and versioned installer.

## Privacy
- Account names are not included in audit results.
- No raw authentication logs are exported.
- Fail2ban configuration is never modified.
- No telemetry or remote uploads.

## Testing
See the release build verification results.
