# Security Policy

## Scope

Veyra Sentinel 1.1.0 is a local, read-only defensive monitoring tool. It is not designed to provide autonomous blocking, remote scanning, or automated remediation.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the repository owner through GitHub's private vulnerability reporting feature when available. Include the affected version, reproduction steps, and potential impact. Do not include real secrets, private keys, raw authentication logs, or other people's personal data in reports.

## Safe operation

- Run as an unprivileged user where possible.
- Review JSON/HTML reports before sharing.
- Protect baseline files; they are comparison data, not signed evidence.
- Account audits return aggregate counts and do not include usernames.
- Fail2ban checks are read-only and do not add, remove, or change jails.
- Only use the tool on systems you own or are authorized to administer.
