"""Command-line and lightweight interactive interface for Veyra Sentinel."""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from . import PROJECT_STATUS, __version__
from .core import (
    SentinelError,
    audit_ssh_config,
    audit_local_accounts,
    audit_fail2ban,
    auth_event_check,
    collect_auth_events,
    collect_listeners,
    compare_baseline,
    export_html_report,
    export_json_report,
    save_baseline,
    summarize_checks,
    system_checks,
)


def _print_checks(checks: list[dict[str, str]]) -> None:
    for check in checks:
        print(f"[{check['status']:<4}] {check['title']}: {check['details']}")
    summary = summarize_checks(checks)
    print(
        "\nOverall: {overall} | OK: {OK} | WARN: {WARN} | FAIL: {FAIL} | INFO: {INFO}".format(**summary)
    )


def _print_ports() -> int:
    listeners, error = collect_listeners()
    if error:
        print(f"[INFO] {error}")
        return 0
    if not listeners:
        print("No listening TCP/UDP sockets were reported.")
        return 0
    print(f"{'PROTO':<7} {'STATE':<9} {'PORT':<7} SCOPE")
    for item in listeners:
        print(f"{item['protocol']:<7} {item['state']:<9} {item['port']:<7} {item['scope']}")
    print("\nNote: wildcard binding does not by itself prove Internet reachability.")
    return 0


def _run_doctor(as_json: bool = False) -> int:
    checks = system_checks() + audit_ssh_config() + audit_local_accounts() + audit_fail2ban()
    events = collect_auth_events()
    checks.append(auth_event_check(events))
    listeners, error = collect_listeners()
    if error:
        checks.append({"id": "network.listeners", "title": "Listening ports", "status": "INFO", "details": error})
    else:
        wildcard = sum(1 for item in listeners if item["scope"] == "wildcard")
        checks.append({
            "id": "network.listeners",
            "title": "Listening ports",
            "status": "WARN" if wildcard else "OK",
            "details": f"{len(listeners)} listeners found; {wildcard} use wildcard bindings. Wildcard binding does not prove Internet reachability.",
        })
    if as_json:
        print(json.dumps({"application": "Veyra Sentinel", "version": __version__, "summary": summarize_checks(checks), "checks": checks}, indent=2))
    else:
        print("VEYRA SENTINEL — LOCAL SECURITY DOCTOR")
        _print_checks(checks)
    return 0


def _run_log_audit(as_json: bool = False) -> int:
    events = collect_auth_events()
    check = auth_event_check(events)
    payload = {"source": events.get("source"), "counts": events, "check": check}
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print("VEYRA SENTINEL — AUTHENTICATION LOG AUDIT")
        print(f"Source: {events.get('source', 'unknown')}")
        for key in ("failed_password", "invalid_user", "failed_publickey", "authentication_failure", "sudo_auth_failure", "total_auth_failures"):
            print(f"{key.replace('_', ' ').title():<28} {events.get(key, 0)}")
        _print_checks([check])
    return 0


def _run_watch(interval: float) -> int:
    if interval < 1 or interval > 3600:
        print("Interval must be between 1 and 3600 seconds.", file=sys.stderr)
        return 2
    print("Watching local listening sockets. Press Ctrl-C to stop.")
    try:
        while True:
            listeners, error = collect_listeners()
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            if error:
                print(f"[{stamp}] INFO: {error}")
            else:
                print(f"[{stamp}] {len(listeners)} listening sockets")
                for item in listeners:
                    print(f"  {item['protocol']} {item['port']} {item['scope']} {item['state']}")
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


def interactive_menu() -> int:
    actions: dict[str, tuple[str, Any]] = {
        "1": ("System security checks", lambda: _run_doctor(False)),
        "2": ("Listening ports", _print_ports),
        "3": ("SSH configuration audit", lambda: _print_checks(audit_ssh_config()) or 0),
        "4": ("Authentication log summary", lambda: _run_log_audit(False)),
        "5": ("Local account audit", lambda: _print_checks(audit_local_accounts()) or 0),
        "6": ("Fail2ban status audit", lambda: _print_checks(audit_fail2ban()) or 0),
        "7": ("Save file-integrity baseline", lambda: print(f"Saved: {save_baseline()}") or 0),
        "8": ("Compare file-integrity baseline", lambda: _show_baseline()),
        "9": ("Export JSON report", lambda: print(f"Saved: {export_json_report()}") or 0),
        "10": ("Export HTML report", lambda: print(f"Saved: {export_html_report()}") or 0),
    }
    while True:
        print("\n=== VEYRA SENTINEL ===")
        print(f"Version {__version__} · {PROJECT_STATUS}")
        for key, (label, _) in actions.items():
            print(f"{key}. {label}")
        print("0. Exit")
        try:
            choice = input("Select: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice == "0":
            return 0
        action = actions.get(choice)
        if not action:
            print("Unknown selection.")
            continue
        try:
            action[1]()
        except SentinelError as exc:
            print(f"ERROR: {exc}")
        input("\nPress Enter to continue...")


def _show_baseline() -> int:
    result = compare_baseline()
    print(json.dumps(result, indent=2))
    return 1 if result["total_changes"] else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veyra-sentinel",
        description="Local-first Linux security monitoring and host integrity checks.",
    )
    parser.add_argument("--version", action="version", version=f"Veyra Sentinel {__version__}")
    parser.add_argument("--about", action="store_true", help="Show project and safety information.")
    parser.add_argument("--doctor", action="store_true", help="Run local security baseline checks.")
    parser.add_argument("--doctor-json", action="store_true", help="Print security checks as JSON.")
    parser.add_argument("--ports", action="store_true", help="List local listening TCP/UDP sockets.")
    parser.add_argument("--ssh-audit", action="store_true", help="Audit effective OpenSSH server settings.")
    parser.add_argument("--account-audit", action="store_true", help="Audit local account metadata without printing usernames.")
    parser.add_argument("--fail2ban-audit", action="store_true", help="Check whether Fail2ban responds and has active jails.")
    parser.add_argument("--log-audit", action="store_true", help="Summarize recent authentication failure events.")
    parser.add_argument("--log-audit-json", action="store_true", help="Print authentication event summary as JSON.")
    parser.add_argument("--export-json", nargs="?", const="", metavar="PATH", help="Export a privacy-minimized JSON report.")
    parser.add_argument("--export-html", nargs="?", const="", metavar="PATH", help="Export a local HTML report.")
    parser.add_argument("--baseline-save", nargs="?", const="", metavar="PATH", help="Save hashes/metadata of selected system files.")
    parser.add_argument("--baseline-check", nargs="?", const="", metavar="PATH", help="Compare selected files against a saved baseline.")
    parser.add_argument("--watch-ports", action="store_true", help="Watch local listening sockets until Ctrl-C.")
    parser.add_argument("--interval", type=float, default=5.0, help="Watch interval in seconds (default: 5).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.about:
            print(f"Veyra Sentinel {__version__} — {PROJECT_STATUS}")
            print("Local-first defensive Linux host monitoring.")
            print("Read-only checks; no automatic blocking, service changes, or remote uploads.")
            return 0
        if args.doctor:
            return _run_doctor(False)
        if args.doctor_json:
            return _run_doctor(True)
        if args.ports:
            return _print_ports()
        if args.ssh_audit:
            _print_checks(audit_ssh_config())
            return 0
        if args.account_audit:
            _print_checks(audit_local_accounts())
            return 0
        if args.fail2ban_audit:
            _print_checks(audit_fail2ban())
            return 0
        if args.log_audit:
            return _run_log_audit(False)
        if args.log_audit_json:
            return _run_log_audit(True)
        if args.export_json is not None:
            target = args.export_json or None
            print(f"JSON report saved: {export_json_report(target)}")
            return 0
        if args.export_html is not None:
            target = args.export_html or None
            print(f"HTML report saved: {export_html_report(target)}")
            return 0
        if args.baseline_save is not None:
            target = args.baseline_save or None
            print(f"Baseline saved: {save_baseline(target)}")
            return 0
        if args.baseline_check is not None:
            target = args.baseline_check or None
            return _show_baseline() if target is None else _show_specific_baseline(target)
        if args.watch_ports:
            return _run_watch(args.interval)
        if sys.stdin.isatty():
            return interactive_menu()
        parser.print_help()
        return 0
    except SentinelError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def _show_specific_baseline(path: str) -> int:
    result = compare_baseline(path)
    print(json.dumps(result, indent=2))
    return 1 if result["total_changes"] else 0
