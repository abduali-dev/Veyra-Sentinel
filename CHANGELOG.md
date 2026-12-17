# Changelog

## 1.1.0 — Account & Brute-Force Protection Audit

- Added local account metadata audit with aggregate-only output.
- Detects additional UID 0 accounts as a high-priority review item.
- Added read-only Fail2ban health and active-jail check.
- Integrated new checks into the security doctor and JSON/HTML reports.
- Added `--account-audit` and `--fail2ban-audit` CLI commands.
- Expanded the interactive menu and updated installation paths.
- No third-party Python runtime dependencies added.

## 1.0.0 — Initial Release

- Added read-only Linux system security checks.
- Added effective OpenSSH configuration audit via `sshd -T`.
- Added privacy-minimized authentication failure summaries.
- Added listening TCP/UDP socket audit with bind-scope classification.
- Added local file-integrity baselines using SHA-256 and metadata only.
- Added JSON and HTML security reports.
- Added CLI and lightweight interactive menu.
- Added current-user installer and uninstaller.
- Added unit tests and GitHub Actions CI workflow.
