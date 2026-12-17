"""Read-only Linux security checks for Veyra Sentinel.

The module never changes system configuration, starts/stops services, or
sends collected data over the network. Network access is limited to optional
local TLS checks only in future versions; v1 performs local inspection.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Iterable

APP_DIR = Path.home() / ".local" / "share" / "veyra-sentinel"
DEFAULT_BASELINE = APP_DIR / "baseline.json"
REPORT_DIR = APP_DIR / "reports"
BASELINE_SCHEMA = 1
DEFAULT_TRACKED_FILES = (
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/fstab",
    "/etc/ssh/sshd_config",
    "/etc/sudoers",
)


class SentinelError(RuntimeError):
    """Expected application error suitable for displaying to a user."""


def run_command(argv: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess[str] | None:
    """Run a fixed argument vector without a shell; return None if unavailable."""
    executable = shutil.which(argv[0])
    if not executable:
        return None
    try:
        return subprocess.run(
            [executable, *argv[1:]],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def read_os_release() -> dict[str, str]:
    """Read /etc/os-release without executing shell code."""
    result: dict[str, str] = {}
    path = Path("/etc/os-release")
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            result[key] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return result


def collect_system_info() -> dict[str, str]:
    release = read_os_release()
    return {
        "os": release.get("PRETTY_NAME", platform.system()),
        "os_id": release.get("ID", "unknown"),
        "architecture": platform.machine() or "unknown",
        "kernel": platform.release(),
        "python": platform.python_version(),
    }


def make_check(check_id: str, title: str, status: str, details: str) -> dict[str, str]:
    return {"id": check_id, "title": title, "status": status, "details": details}


def check_sysctl(name: str, expected: set[str], pass_detail: str, warn_detail: str) -> dict[str, str]:
    path = Path("/proc/sys") / Path(name.replace(".", "/"))
    try:
        value = path.read_text(encoding="ascii").strip()
    except OSError:
        return make_check(name, name, "INFO", "Setting is unavailable on this system.")
    if value in expected:
        return make_check(name, name, "OK", pass_detail)
    return make_check(name, name, "WARN", f"Current value is {value!r}. {warn_detail}")


def audit_sensitive_file(path: str | Path) -> dict[str, str]:
    """Check ownership and write permissions without reading file contents."""
    target = Path(path)
    try:
        info = target.stat()
    except FileNotFoundError:
        return make_check(f"file:{target}", str(target), "INFO", "File is not present.")
    except PermissionError:
        return make_check(f"file:{target}", str(target), "INFO", "Permission denied; file was not inspected.")
    except OSError as exc:
        return make_check(f"file:{target}", str(target), "WARN", f"Could not inspect file ({type(exc).__name__}).")

    mode = stat.S_IMODE(info.st_mode)
    problems: list[str] = []
    if info.st_uid != 0:
        problems.append("not owned by root")
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        problems.append("group/other write permission is enabled")
    if problems:
        return make_check(f"file:{target}", str(target), "WARN", "; ".join(problems) + f" (mode {mode:04o}).")
    return make_check(f"file:{target}", str(target), "OK", f"Root-owned; no group/other write permission (mode {mode:04o}).")


def audit_ssh_config() -> list[dict[str, str]]:
    """Inspect effective sshd settings using sshd -T; never edit sshd config."""
    result = run_command(["sshd", "-T"], timeout=8.0)
    if result is None:
        return [make_check("ssh.available", "OpenSSH server", "INFO", "sshd is not installed or could not be executed.")]
    if result.returncode != 0:
        return [make_check("ssh.config", "OpenSSH configuration", "WARN", "sshd -T failed; check the SSH configuration manually.")]

    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            values[parts[0].lower()] = parts[1].strip().lower()

    checks: list[dict[str, str]] = []
    root_login = values.get("permitrootlogin")
    if root_login is None:
        checks.append(make_check("ssh.root_login", "SSH root login", "INFO", "Effective setting was not reported."))
    elif root_login == "no":
        checks.append(make_check("ssh.root_login", "SSH root login", "OK", "Direct root login is disabled."))
    elif root_login == "prohibit-password":
        checks.append(make_check("ssh.root_login", "SSH root login", "WARN", "Root login is allowed with key authentication only."))
    else:
        checks.append(make_check("ssh.root_login", "SSH root login", "WARN", f"permitrootlogin is {root_login}."))

    password = values.get("passwordauthentication")
    if password == "no":
        checks.append(make_check("ssh.password_auth", "SSH password authentication", "OK", "Password authentication is disabled."))
    elif password == "yes":
        checks.append(make_check("ssh.password_auth", "SSH password authentication", "WARN", "Password authentication is enabled; use strong authentication and rate limiting."))
    else:
        checks.append(make_check("ssh.password_auth", "SSH password authentication", "INFO", "Effective setting was not reported."))

    empty = values.get("permitemptypasswords")
    if empty == "no":
        checks.append(make_check("ssh.empty_passwords", "SSH empty passwords", "OK", "Empty-password logins are disabled."))
    elif empty == "yes":
        checks.append(make_check("ssh.empty_passwords", "SSH empty passwords", "FAIL", "Empty-password logins are enabled."))
    else:
        checks.append(make_check("ssh.empty_passwords", "SSH empty passwords", "INFO", "Effective setting was not reported."))

    try:
        attempts = int(values.get("maxauthtries", ""))
    except ValueError:
        attempts = 0
    if attempts and attempts <= 5:
        checks.append(make_check("ssh.max_auth_tries", "SSH authentication attempts", "OK", f"MaxAuthTries is {attempts}."))
    elif attempts:
        checks.append(make_check("ssh.max_auth_tries", "SSH authentication attempts", "WARN", f"MaxAuthTries is {attempts}; consider a lower limit."))
    else:
        checks.append(make_check("ssh.max_auth_tries", "SSH authentication attempts", "INFO", "Effective setting was not reported."))
    return checks


def parse_auth_log(text: str) -> dict[str, int]:
    """Count common authentication events; never return usernames or addresses."""
    patterns = {
        "failed_password": re.compile(r"failed password", re.IGNORECASE),
        "invalid_user": re.compile(r"invalid user", re.IGNORECASE),
        "failed_publickey": re.compile(r"failed publickey", re.IGNORECASE),
        "authentication_failure": re.compile(r"authentication failure", re.IGNORECASE),
        "sudo_auth_failure": re.compile(r"sudo.*authentication failure", re.IGNORECASE),
    }
    lines = text.splitlines()
    counts = {name: sum(1 for line in lines if pattern.search(line)) for name, pattern in patterns.items()}
    # A single log line can match more than one category (for example, a failed
    # password for an invalid user). Count unique lines for the overall total.
    counts["total_auth_failures"] = sum(1 for line in lines if any(pattern.search(line) for pattern in patterns.values()))
    return counts


def collect_auth_events() -> dict[str, int | str]:
    """Read recent auth events from journalctl or conventional auth logs."""
    result = run_command(
        ["journalctl", "--since", "24 hours ago", "--no-pager", "-o", "cat", "-u", "sshd", "-u", "ssh"],
        timeout=8.0,
    )
    source = "journalctl"
    if result is not None and result.returncode == 0:
        text = result.stdout[-2_000_000:]
    else:
        source = "auth log"
        text_parts: list[str] = []
        for candidate in (Path("/var/log/auth.log"), Path("/var/log/secure")):
            try:
                with candidate.open("rb") as stream:
                    stream.seek(max(0, candidate.stat().st_size - 2_000_000))
                    text_parts.append(stream.read().decode("utf-8", errors="replace"))
            except OSError:
                continue
        if not text_parts:
            return {"source": "unavailable", **parse_auth_log("")}
        text = "\n".join(text_parts)
    return {"source": source, **parse_auth_log(text)}


def auth_event_check(events: dict[str, int | str]) -> dict[str, str]:
    total = int(events.get("total_auth_failures", 0))
    if events.get("source") == "unavailable":
        return make_check("logs.auth", "Authentication events", "INFO", "No readable journal or authentication log source was found.")
    if total >= 20:
        return make_check("logs.auth", "Authentication events", "WARN", f"{total} failed authentication indicators were found in the available recent logs.")
    return make_check("logs.auth", "Authentication events", "OK", f"{total} failed authentication indicators were found in the available recent logs.")


def _split_endpoint(endpoint: str) -> tuple[str, str]:
    endpoint = endpoint.strip()
    if endpoint.startswith("[") and "]" in endpoint:
        host, _, rest = endpoint[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        return host, port
    if ":" in endpoint:
        host, port = endpoint.rsplit(":", 1)
        return host, port
    return endpoint, ""


def _bind_scope(host: str) -> str:
    normalized = host.split("%", 1)[0].lower()
    if normalized in {"*", "0.0.0.0", "::"}:
        return "wildcard"
    if normalized == "localhost":
        return "loopback"
    try:
        if ipaddress_is_loopback(normalized):
            return "loopback"
    except ValueError:
        pass
    return "interface"


def ipaddress_is_loopback(value: str) -> bool:
    import ipaddress
    return ipaddress.ip_address(value).is_loopback


def parse_listeners(text: str) -> list[dict[str, str]]:
    """Parse `ss -H -lntu` output into privacy-minimized listener records."""
    listeners: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        state = parts[1].upper()
        if proto not in {"tcp", "tcp6", "udp", "udp6"}:
            continue
        host, port = _split_endpoint(parts[4])
        if not port.isdigit():
            continue
        scope = _bind_scope(host)
        key = (proto, state, port, scope)
        if key in seen:
            continue
        seen.add(key)
        listeners.append({"protocol": proto, "state": state, "port": port, "scope": scope})
    return sorted(listeners, key=lambda item: (item["protocol"], int(item["port"]), item["scope"]))


def collect_listeners() -> tuple[list[dict[str, str]], str | None]:
    result = run_command(["ss", "-H", "-lntu"], timeout=5.0)
    if result is None:
        return [], "The `ss` utility is unavailable; install iproute2."
    if result.returncode != 0:
        return [], "Could not read listening sockets; check local permissions."
    return parse_listeners(result.stdout), None



def audit_local_accounts(passwd_path: str | Path = "/etc/passwd") -> list[dict[str, str]]:
    """Audit local account metadata without exposing account names.

    Only aggregate counts are returned. The password field in /etc/passwd is
    never read into report output and no account names are included.
    """
    target = Path(passwd_path)
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return [make_check("accounts.passwd", "Local account database", "INFO",
                           f"Could not inspect the local account database ({type(exc).__name__}).")]

    uid_zero = 0
    root_present = False
    interactive_regular = 0
    malformed = 0
    non_interactive = {"", "/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false"}

    for line in lines:
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7:
            malformed += 1
            continue
        account_name, _password_marker, uid_text, _gid_text, _gecos, _home, shell = fields
        try:
            uid = int(uid_text)
        except ValueError:
            malformed += 1
            continue
        if account_name == "root":
            root_present = True
        if uid == 0:
            uid_zero += 1
        if uid >= 1000 and shell not in non_interactive:
            interactive_regular += 1

    checks: list[dict[str, str]] = []
    if not root_present:
        checks.append(make_check("accounts.root_present", "Root account", "WARN",
                                 "No root entry was found in the inspected account database."))
    else:
        checks.append(make_check("accounts.root_present", "Root account", "OK",
                                 "A root account entry is present."))

    if uid_zero > 1:
        checks.append(make_check("accounts.uid_zero", "UID 0 accounts", "FAIL",
                                 f"Found {uid_zero} accounts with UID 0. Review root-equivalent accounts."))
    elif uid_zero == 1:
        checks.append(make_check("accounts.uid_zero", "UID 0 accounts", "OK",
                                 "Exactly one account has UID 0."))
    else:
        checks.append(make_check("accounts.uid_zero", "UID 0 accounts", "WARN",
                                 "No account with UID 0 was found."))

    checks.append(make_check(
        "accounts.interactive", "Interactive local accounts", "INFO",
        f"Found {interactive_regular} regular-UID accounts with interactive shells; verify that each is expected."
    ))
    if malformed:
        checks.append(make_check("accounts.passwd_format", "Account database format", "WARN",
                                 f"Skipped {malformed} malformed account database entr(y/ies)."))
    else:
        checks.append(make_check("accounts.passwd_format", "Account database format", "OK",
                                 "All non-comment account database entries had the expected field count and numeric UID."))
    return checks


def audit_fail2ban() -> list[dict[str, str]]:
    """Check whether Fail2ban responds and reports active jails; do not modify it."""
    ping = run_command(["fail2ban-client", "ping"], timeout=4.0)
    if ping is None:
        return [make_check("protection.fail2ban", "Fail2ban", "INFO",
                           "fail2ban-client is unavailable; brute-force protection was not verified.")]
    if ping.returncode != 0:
        return [make_check("protection.fail2ban", "Fail2ban", "WARN",
                           "fail2ban-client is installed but the service did not respond successfully.")]

    status = run_command(["fail2ban-client", "status"], timeout=4.0)
    if status is None or status.returncode != 0:
        return [make_check("protection.fail2ban", "Fail2ban", "WARN",
                           "Fail2ban responded to ping, but its status could not be read.")]

    match = re.search(r"number\s+of\s+jail\s*:\s*(\d+)", status.stdout, re.IGNORECASE)
    if not match:
        return [make_check("protection.fail2ban", "Fail2ban", "INFO",
                           "Fail2ban is responding, but the active jail count could not be parsed.")]
    jail_count = int(match.group(1))
    if jail_count > 0:
        detail = f"Fail2ban is responding with {jail_count} active jail(s). This does not guarantee all relevant services are protected."
        state = "OK"
    else:
        detail = "Fail2ban is responding but reports no active jails."
        state = "WARN"
    return [make_check("protection.fail2ban", "Fail2ban", state, detail)]

def system_checks() -> list[dict[str, str]]:
    checks = [
        check_sysctl("kernel.randomize_va_space", {"2"}, "Address-space randomization is fully enabled.", "A value of 2 is recommended."),
        check_sysctl("kernel.dmesg_restrict", {"1"}, "Unprivileged kernel log access is restricted.", "Consider setting dmesg_restrict to 1."),
        check_sysctl("kernel.kptr_restrict", {"1", "2"}, "Kernel pointer exposure is restricted.", "Consider restricting kernel pointer exposure."),
    ]
    checks.extend(audit_sensitive_file(path) for path in ("/etc/ssh/sshd_config", "/etc/sudoers"))
    return checks


def summarize_checks(checks: Iterable[dict[str, str]]) -> dict[str, int | str]:
    counts = {status: 0 for status in ("OK", "WARN", "FAIL", "INFO")}
    for check in checks:
        status = check.get("status", "INFO")
        counts[status] = counts.get(status, 0) + 1
    if counts["FAIL"]:
        overall = "FAIL"
    elif counts["WARN"]:
        overall = "WARN"
    elif counts["INFO"]:
        overall = "INFO"
    else:
        overall = "OK"
    return {"overall": overall, **counts, "total": sum(counts.values())}


def build_report() -> dict[str, Any]:
    system = collect_system_info()
    checks = system_checks() + audit_ssh_config() + audit_local_accounts() + audit_fail2ban()
    auth_events = collect_auth_events()
    checks.append(auth_event_check(auth_events))
    listeners, listener_error = collect_listeners()
    if listener_error:
        checks.append(make_check("network.listeners", "Listening ports", "INFO", listener_error))
    else:
        wildcard_count = sum(1 for row in listeners if row["scope"] == "wildcard")
        checks.append(make_check(
            "network.listeners", "Listening ports", "WARN" if wildcard_count else "OK",
            f"{len(listeners)} listeners found; {wildcard_count} use wildcard bindings. Wildcard binding does not prove Internet reachability.",
        ))
    return {
        "schema_version": 1,
        "application": {"name": "Veyra Sentinel", "version": "1.1.0"},
        "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "system": system,
        "summary": summarize_checks(checks),
        "checks": checks,
        "authentication_events": auth_events,
        "listening_ports": listeners,
        "privacy": "No usernames, raw log lines, process command lines, or local IP addresses are included.",
    }


def default_report_path(extension: str) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        REPORT_DIR.chmod(0o700)
    except OSError:
        pass
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    return REPORT_DIR / f"veyra-sentinel-{stamp}.{extension}"


def save_private_text(path: Path, content: str) -> Path:
    """Atomically save a private file without changing user-selected directory modes.

    Files are always created as owner-only. The application's own data tree is
    also kept owner-only, but exporting into an existing user directory (for
    example ~/Desktop) must not silently change that directory's permissions.
    """
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        app_root = APP_DIR.resolve()
        target_parent = path.parent.resolve()
        if target_parent == app_root or app_root in target_parent.parents:
            APP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            APP_DIR.chmod(0o700)
            path.parent.chmod(0o700)
    except OSError:
        pass
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return path


def export_json_report(path: str | Path | None = None) -> Path:
    target = Path(path).expanduser() if path else default_report_path("json")
    report = build_report()
    save_private_text(target, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return target


def export_html_report(path: str | Path | None = None) -> Path:
    target = Path(path).expanduser() if path else default_report_path("html")
    report = build_report()
    rows = []
    for check in report["checks"]:
        rows.append(
            "<tr><td>" + html.escape(check["status"]) + "</td><td>" +
            html.escape(check["title"]) + "</td><td>" +
            html.escape(check["details"]) + "</td></tr>"
        )
    summary = report["summary"]
    page = f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Veyra Sentinel Report</title>
<style>body{{font:15px system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;background:#101318;color:#e8edf2}}h1{{letter-spacing:.04em}}.meta{{color:#9da9b5}}table{{width:100%;border-collapse:collapse}}th,td{{padding:.7rem;border-bottom:1px solid #303945;text-align:left;vertical-align:top}}th{{color:#aebcca}}code{{color:#b9d5ff}}</style>
<h1>VEYRA SENTINEL</h1><p class="meta">Local security report · {html.escape(report['collected_at'])}</p>
<h2>Overall: {html.escape(str(summary['overall']))}</h2>
<p>OK: {summary['OK']} · WARN: {summary['WARN']} · FAIL: {summary['FAIL']} · INFO: {summary['INFO']}</p>
<h2>System</h2><p>{html.escape(report['system']['os'])} · {html.escape(report['system']['architecture'])} · Kernel {html.escape(report['system']['kernel'])}</p>
<h2>Checks</h2><table><thead><tr><th>Status</th><th>Check</th><th>Details</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
<p class="meta">{html.escape(report['privacy'])}</p></html>"""
    save_private_text(target, page)
    return target


def _file_record(path: str | Path) -> dict[str, Any] | None:
    target = Path(path)
    try:
        if target.is_symlink() or not target.is_file():
            return None
        digest = hashlib.sha256()
        with target.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        info = target.stat()
        return {
            "sha256": digest.hexdigest(),
            "size": info.st_size,
            "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid,
            "gid": info.st_gid,
        }
    except OSError:
        return None


def create_baseline_data(paths: Iterable[str | Path] = DEFAULT_TRACKED_FILES) -> dict[str, Any]:
    files: dict[str, Any] = {}
    for item in paths:
        path = str(Path(item))
        record = _file_record(path)
        if record is not None:
            files[path] = record
    return {
        "schema_version": BASELINE_SCHEMA,
        "application": "Veyra Sentinel",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "system": collect_system_info(),
        "files": files,
        "privacy": "Contains hashes and metadata only; file contents are not stored.",
    }


def save_baseline(path: str | Path | None = None) -> Path:
    target = Path(path).expanduser() if path else DEFAULT_BASELINE
    data = create_baseline_data()
    save_private_text(target, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return target


def compare_baseline(path: str | Path | None = None) -> dict[str, Any]:
    target = Path(path).expanduser() if path else DEFAULT_BASELINE
    try:
        saved = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SentinelError(f"Baseline not found: {target}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise SentinelError(f"Could not read baseline: {type(exc).__name__}") from exc
    if (
        not isinstance(saved, dict)
        or saved.get("schema_version") != BASELINE_SCHEMA
        or not isinstance(saved.get("system"), dict)
        or not isinstance(saved.get("files"), dict)
        or any(not isinstance(record, dict) for record in saved.get("files", {}).values())
    ):
        raise SentinelError("Unsupported or invalid baseline format.")

    current = create_baseline_data()
    old_files = saved["files"]
    new_files = current["files"]
    changes: list[dict[str, str]] = []
    for file_path in sorted(set(old_files) | set(new_files)):
        if file_path not in old_files:
            changes.append({"path": file_path, "change": "ADDED"})
        elif file_path not in new_files:
            changes.append({"path": file_path, "change": "MISSING_OR_UNREADABLE"})
        elif old_files[file_path] != new_files[file_path]:
            changes.append({"path": file_path, "change": "MODIFIED"})
    system_changed = saved.get("system", {}) != current.get("system", {})
    return {
        "baseline": str(target),
        "system_changed": system_changed,
        "changed_files": changes,
        "unchanged_files": max(0, len(set(old_files) & set(new_files)) - sum(1 for item in changes if item["change"] == "MODIFIED")),
        "total_changes": len(changes) + int(system_changed),
    }
