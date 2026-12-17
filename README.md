# Veyra Sentinel 1.1.0

**Lightweight, local-first Linux security monitoring.**

Veyra Sentinel is a small defensive host-inspection tool written for Linux. It uses Python's standard library and common operating-system utilities. Version 1.1.0 expands read-only account and brute-force protection auditing while preserving privacy-minimized reporting and local file-integrity baselines.

> Veyra Sentinel does not automatically block addresses, modify firewall rules, edit SSH configuration, start/stop services, or upload collected information.

## Features

- **System security checks:** inspect selected kernel sysctl settings and permissions on important SSH/sudo configuration files.
- **SSH security audit:** read effective OpenSSH server settings through `sshd -T` where available.
- **Local account audit:** detect additional UID 0 accounts and count interactive regular-UID accounts without disclosing usernames.
- **Fail2ban audit:** check whether Fail2ban responds and reports active jails; it never changes jail configuration.
- **Authentication log summary:** count common failed-login indicators from the system journal or conventional auth logs. Usernames, IP addresses, and raw log lines are not included in summaries.
- **Listening port audit:** list local TCP/UDP listeners from `ss -H -lntu`, showing protocol, port, state, and bind scope (loopback, interface, or wildcard). Process command lines and local IP addresses are omitted.
- **File integrity baseline:** store SHA-256 digests and metadata for a short allowlist of important configuration files. File contents are never copied into a baseline.
- **JSON and HTML reports:** create local reports with restrictive file permissions.
- **Interactive menu:** a simple keyboard/input-driven menu for terminals.
- **Low resource use:** no third-party Python runtime dependencies.

## Requirements

- Linux
- Python 3.10 or newer
- `ss` from `iproute2` for listening socket information (optional)
- `journalctl` for journal-based authentication summaries (optional)
- `sshd` for effective SSH configuration checks (optional)
- `fail2ban-client` for Fail2ban status checks (optional)

On Arch Linux / CachyOS:

```bash
sudo pacman -S --needed python iproute2 openssh
```

On Debian / Ubuntu / Linux Mint:

```bash
sudo apt install python3 iproute2 openssh-client
```

Some distributions keep authentication logs in `/var/log/auth.log` or `/var/log/secure`; reading them may require membership in a log-reading group or administrator assistance. The application does not ask for root access automatically.

## Quick start

Run without installing:

```bash
python3 -m veyra_sentinel --doctor
```

Or:

```bash
chmod +x veyra-sentinel
./veyra-sentinel
```

## Install for the current user

```bash
chmod +x install.sh uninstall.sh
./install.sh
```

The installer places the command under `~/.local/bin` and the Python package under `~/.local/lib/veyra-sentinel/1.1.0`. It does not require `sudo`.

For Bash, add the command directory to PATH if needed:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

For Fish:

```fish
fish_add_path ~/.local/bin
```

Uninstall:

```bash
./uninstall.sh
```

Uninstalling removes the launcher and application code but keeps local reports and baselines.

## CLI reference

```bash
veyra-sentinel --version
veyra-sentinel --about
veyra-sentinel --doctor
veyra-sentinel --doctor-json
veyra-sentinel --ports
veyra-sentinel --ssh-audit
veyra-sentinel --account-audit
veyra-sentinel --fail2ban-audit
veyra-sentinel --account-audit
veyra-sentinel --fail2ban-audit
veyra-sentinel --log-audit
veyra-sentinel --log-audit-json
veyra-sentinel --export-json
veyra-sentinel --export-json ./sentinel-report.json
veyra-sentinel --export-html
veyra-sentinel --export-html ./sentinel-report.html
veyra-sentinel --baseline-save
veyra-sentinel --baseline-save ./baseline.json
veyra-sentinel --baseline-check
veyra-sentinel --baseline-check ./baseline.json
veyra-sentinel --watch-ports --interval 5
```

When installed, the launcher is `veyra-sentinel`. The module form (`python3 -m veyra_sentinel`) is also supported from the project directory.

### Exit codes

- `0`: command completed; for baseline comparison, no changes were detected.
- `1`: baseline comparison found changes.
- `2`: invalid arguments or an operational error.

## Account and brute-force protection audits

Run the local account metadata audit:

```bash
veyra-sentinel --account-audit
```

It checks for additional UID 0 entries and counts regular-UID accounts with interactive shells. It does not print account names, read password hashes, or modify accounts. Treat the interactive-account count as a review prompt, not proof of compromise.

Check Fail2ban if `fail2ban-client` is installed:

```bash
veyra-sentinel --fail2ban-audit
```

This only runs `fail2ban-client ping` and `fail2ban-client status`. It does not add, remove, or change jails. A responding service with active jails does not guarantee every relevant service is protected.

## File integrity baseline

Create a baseline:

```bash
veyra-sentinel --baseline-save
```

Compare against it later:

```bash
veyra-sentinel --baseline-check
```

By default, the baseline tracks metadata and SHA-256 digests for these paths when present and readable:

- `/etc/passwd`
- `/etc/group`
- `/etc/hosts`
- `/etc/fstab`
- `/etc/ssh/sshd_config`
- `/etc/sudoers`

It does **not** read or hash `/etc/shadow`. It does not store file contents. Baselines are saved locally under `~/.local/share/veyra-sentinel/` with owner-only permissions (`0600` files, `0700` directories). Protect your home directory and backup files appropriately.

A baseline is a local comparison aid, not a cryptographically signed or remotely attested system measurement. A user who can modify the baseline can also alter its contents.

## Privacy model

- No telemetry or automatic network uploads.
- No usernames, raw authentication log lines, process command lines, or local IP addresses in generated summaries.
- Listening ports are represented by port number and bind scope, not the bound IP address.
- Report and baseline files are written with restrictive permissions when supported by the OS.
- HTML reports escape check text before rendering.

Reports still reveal security posture, software/platform information, and listening port numbers. Review them before sharing.

## Safety and limitations

- All v1 checks are observational. The program does not change system state.
- A wildcard-bound socket does not prove that a service is reachable from the Internet; firewall, routing, and upstream network policy also matter.
- SSH checks inspect effective settings only when `sshd -T` is available and successful.
- Authentication summaries depend on available logs and permissions. Missing logs are reported as unavailable, not as zero attacks.
- Account auditing reads `/etc/passwd` metadata only and emits aggregate counts, not usernames. It does not inspect password hashes.
- Fail2ban status checks depend on the installed `fail2ban-client` and its permissions; a positive status is not a guarantee of complete brute-force protection.
- Kernel sysctl recommendations are general checks, not a complete hardening standard.
- Veyra Sentinel is not a full SIEM, EDR, IDS, vulnerability scanner, or compliance certification tool.
- Run on systems you own or are authorized to administer.

## Development

```bash
python3 -m py_compile veyra_sentinel/*.py veyra-sentinel
python3 -m unittest discover -s tests -v
bash -n install.sh uninstall.sh
```

CI runs the standard-library unit test suite on supported Python versions.

## Project

Veyra Sentinel is an independent project by Abduali.

Repository: https://github.com/abduali-dev/Veyra-Sentinel
