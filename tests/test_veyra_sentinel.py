import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from veyra_sentinel.core import (
    SentinelError,
    _bind_scope,
    _split_endpoint,
    audit_ssh_config,
    audit_local_accounts,
    audit_fail2ban,
    audit_sensitive_file,
    auth_event_check,
    compare_baseline,
    create_baseline_data,
    build_report,
    export_html_report,
    export_json_report,
    parse_auth_log,
    parse_listeners,
    save_baseline,
    save_private_text,
    summarize_checks,
)
from veyra_sentinel.cli import main


class ParseTests(unittest.TestCase):
    def test_failed_password_count(self):
        result = parse_auth_log("Failed password for test from 203.0.113.5\nFailed password for invalid user admin")
        self.assertEqual(result["failed_password"], 2)
        self.assertEqual(result["total_auth_failures"], 2)
        self.assertNotIn("203.0.113.5", json.dumps(result))

    def test_auth_patterns_are_counted(self):
        text = "Invalid user guest\nFailed publickey for test\nauthentication failure; logname= uid=1000"
        result = parse_auth_log(text)
        self.assertEqual(result["invalid_user"], 1)
        self.assertEqual(result["failed_publickey"], 1)
        self.assertEqual(result["authentication_failure"], 1)

    def test_auth_event_threshold_warns(self):
        self.assertEqual(auth_event_check({"source": "journalctl", "total_auth_failures": 21})["status"], "WARN")

    def test_auth_event_unavailable_is_info(self):
        self.assertEqual(auth_event_check({"source": "unavailable", "total_auth_failures": 0})["status"], "INFO")

    def test_split_ipv4_endpoint(self):
        self.assertEqual(_split_endpoint("127.0.0.1:443"), ("127.0.0.1", "443"))

    def test_split_ipv6_endpoint(self):
        self.assertEqual(_split_endpoint("[::1]:22"), ("::1", "22"))

    def test_bind_scope(self):
        self.assertEqual(_bind_scope("0.0.0.0"), "wildcard")
        self.assertEqual(_bind_scope("::"), "wildcard")
        self.assertEqual(_bind_scope("127.0.0.1"), "loopback")
        self.assertEqual(_bind_scope("::1"), "loopback")
        self.assertEqual(_bind_scope("192.0.2.10"), "interface")

    def test_parse_listeners(self):
        sample = """tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:*
tcp LISTEN 0 128 [::]:443 [::]:*
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*
"""
        rows = parse_listeners(sample)
        self.assertEqual(len(rows), 4)
        scopes = {(row["port"], row["scope"]) for row in rows}
        self.assertIn(("22", "wildcard"), scopes)
        self.assertIn(("631", "loopback"), scopes)
        self.assertIn(("443", "wildcard"), scopes)
        self.assertIn(("53", "loopback"), scopes)

    def test_parse_listeners_ignores_malformed(self):
        self.assertEqual(parse_listeners("nonsense\ntcp LISTEN only"), [])


class AuditTests(unittest.TestCase):
    @patch("veyra_sentinel.core.run_command")
    def test_ssh_hardened_values(self, mocked):
        mocked.return_value = CompletedProcess([], 0, "permitrootlogin no\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 4\n", "")
        checks = audit_ssh_config()
        self.assertTrue(all(item["status"] == "OK" for item in checks))

    @patch("veyra_sentinel.core.run_command")
    def test_ssh_weak_values_warn_or_fail(self, mocked):
        mocked.return_value = CompletedProcess([], 0, "permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords yes\nmaxauthtries 12\n", "")
        statuses = [item["status"] for item in audit_ssh_config()]
        self.assertIn("WARN", statuses)
        self.assertIn("FAIL", statuses)

    @patch("veyra_sentinel.core.run_command", return_value=None)
    def test_ssh_missing(self, _mocked):
        checks = audit_ssh_config()
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]["status"], "INFO")

    def test_sensitive_file_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "config"
            target.write_text("example")
            target.chmod(0o600)
            result = audit_sensitive_file(target)
            # The current test runner may be root or a regular user; 0600 is never group/other writable.
            self.assertNotIn("group/other write permission is enabled", result["details"])

    def test_summary_precedence(self):
        checks = [
            {"status": "OK"}, {"status": "WARN"}, {"status": "INFO"},
        ]
        summary = summarize_checks(checks)
        self.assertEqual(summary["overall"], "WARN")
        self.assertEqual(summary["total"], 3)

    def test_fail_precedes_warn(self):
        summary = summarize_checks([{"status": "WARN"}, {"status": "FAIL"}])
        self.assertEqual(summary["overall"], "FAIL")


class AccountAuditTests(unittest.TestCase):
    def test_single_root_account_is_ok_and_names_are_not_disclosed(self):
        with tempfile.TemporaryDirectory() as temp:
            passwd = Path(temp) / "passwd"
            passwd.write_text(
                "root:x:0:0:root:/root:/bin/bash\n"
                "operator:x:1000:1000:Operator:/home/operator:/bin/bash\n"
                "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
            )
            checks = audit_local_accounts(passwd)
            rendered = json.dumps(checks)
            self.assertNotIn("operator", rendered)
            self.assertNotIn("root:x", rendered)
            uid_check = next(item for item in checks if item["id"] == "accounts.uid_zero")
            self.assertEqual(uid_check["status"], "OK")
            interactive = next(item for item in checks if item["id"] == "accounts.interactive")
            self.assertIn("Found 1", interactive["details"])

    def test_duplicate_uid_zero_is_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            passwd = Path(temp) / "passwd"
            passwd.write_text(
                "root:x:0:0:root:/root:/bin/bash\n"
                "backup:x:0:0:backup:/root:/bin/sh\n"
            )
            checks = audit_local_accounts(passwd)
            uid_check = next(item for item in checks if item["id"] == "accounts.uid_zero")
            self.assertEqual(uid_check["status"], "FAIL")
            self.assertNotIn("backup", json.dumps(checks))

    def test_only_nonzero_uid_without_root_warns(self):
        with tempfile.TemporaryDirectory() as temp:
            passwd = Path(temp) / "passwd"
            passwd.write_text("service:x:100:100:Service:/srv/service:/usr/sbin/nologin\n")
            checks = audit_local_accounts(passwd)
            self.assertEqual(next(x for x in checks if x["id"] == "accounts.root_present")["status"], "WARN")
            self.assertEqual(next(x for x in checks if x["id"] == "accounts.uid_zero")["status"], "WARN")

    def test_noninteractive_accounts_are_not_counted(self):
        with tempfile.TemporaryDirectory() as temp:
            passwd = Path(temp) / "passwd"
            passwd.write_text(
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1001:1001:Daemon:/nonexistent:/usr/sbin/nologin\n"
                "falseuser:x:1002:1002:False:/nonexistent:/bin/false\n"
            )
            checks = audit_local_accounts(passwd)
            interactive = next(x for x in checks if x["id"] == "accounts.interactive")
            self.assertIn("Found 0", interactive["details"])

    def test_missing_passwd_is_info(self):
        with tempfile.TemporaryDirectory() as temp:
            checks = audit_local_accounts(Path(temp) / "missing")
            self.assertEqual(checks[0]["status"], "INFO")

    def test_malformed_passwd_entry_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            passwd = Path(temp) / "passwd"
            passwd.write_text("root:x:0:0:root:/root:/bin/bash\nbad:entry\n")
            checks = audit_local_accounts(passwd)
            format_check = next(item for item in checks if item["id"] == "accounts.passwd_format")
            self.assertEqual(format_check["status"], "WARN")


class Fail2banAuditTests(unittest.TestCase):
    @patch("veyra_sentinel.core.run_command", return_value=None)
    def test_fail2ban_missing_is_info(self, _mocked):
        checks = audit_fail2ban()
        self.assertEqual(checks[0]["status"], "INFO")

    @patch("veyra_sentinel.core.run_command")
    def test_fail2ban_ping_failure_is_warn(self, mocked):
        mocked.return_value = CompletedProcess([], 1, "", "connection failed")
        checks = audit_fail2ban()
        self.assertEqual(checks[0]["status"], "WARN")
        self.assertEqual(mocked.call_count, 1)

    @patch("veyra_sentinel.core.run_command")
    def test_fail2ban_active_jails_is_ok(self, mocked):
        mocked.side_effect = [
            CompletedProcess([], 0, "Server replied: pong", ""),
            CompletedProcess([], 0, "Status\n|- Number of jail: 2\n`- Jail list: sshd, recidive", ""),
        ]
        checks = audit_fail2ban()
        self.assertEqual(checks[0]["status"], "OK")
        self.assertIn("2 active jail", checks[0]["details"])

    @patch("veyra_sentinel.core.run_command")
    def test_fail2ban_zero_jails_is_warn(self, mocked):
        mocked.side_effect = [
            CompletedProcess([], 0, "Server replied: pong", ""),
            CompletedProcess([], 0, "Status\n|- Number of jail: 0", ""),
        ]
        self.assertEqual(audit_fail2ban()[0]["status"], "WARN")

    @patch("veyra_sentinel.core.run_command")
    def test_fail2ban_status_command_failure_is_warn(self, mocked):
        mocked.side_effect = [
            CompletedProcess([], 0, "Server replied: pong", ""),
            CompletedProcess([], 1, "", "permission denied"),
        ]
        self.assertEqual(audit_fail2ban()[0]["status"], "WARN")

    @patch("veyra_sentinel.core.run_command")
    def test_fail2ban_unparseable_status_is_info(self, mocked):
        mocked.side_effect = [
            CompletedProcess([], 0, "Server replied: pong", ""),
            CompletedProcess([], 0, "Unknown status output", ""),
        ]
        self.assertEqual(audit_fail2ban()[0]["status"], "INFO")


class StorageTests(unittest.TestCase):
    def test_private_text_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "nested" / "private.json"
            save_private_text(target, "{}\n")
            self.assertEqual(target.read_text(), "{}\n")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_private_export_does_not_change_existing_parent_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp) / "user-selected-folder"
            parent.mkdir(mode=0o755)
            parent.chmod(0o755)
            target = parent / "report.json"
            save_private_text(target, "{}\n")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o755)

    def test_baseline_has_no_file_contents(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "sample.conf"
            source.write_text("secret=not-included")
            data = create_baseline_data([source])
            rendered = json.dumps(data)
            self.assertNotIn("secret=not-included", rendered)
            self.assertIn("sha256", rendered)

    def test_baseline_save_and_compare(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "baseline.json"
            source = Path(temp) / "tracked.conf"
            source.write_text("before")
            data = create_baseline_data([source])
            save_private_text(path, json.dumps(data))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            loaded = json.loads(path.read_text())
            self.assertEqual(loaded["schema_version"], 1)

    def test_invalid_baseline_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.json"
            path.write_text('{"schema_version":999,"files":{}}')
            with self.assertRaises(SentinelError):
                compare_baseline(path)

    def test_non_object_baseline_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.json"
            path.write_text('["not", "an", "object"]')
            with self.assertRaises(SentinelError):
                compare_baseline(path)

    def test_baseline_with_invalid_file_record_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.json"
            path.write_text('{"schema_version":1,"system":{},"files":{"/etc/example":"invalid"}}')
            with self.assertRaises(SentinelError):
                compare_baseline(path)

    def test_missing_baseline_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(SentinelError):
                compare_baseline(Path(temp) / "missing.json")

    @patch("veyra_sentinel.core.collect_system_info", return_value={"os": "Test Linux", "architecture": "x86_64", "kernel": "test"})
    @patch("veyra_sentinel.core.system_checks", return_value=[])
    @patch("veyra_sentinel.core.audit_ssh_config", return_value=[])
    @patch("veyra_sentinel.core.audit_local_accounts", return_value=[{"id": "accounts.uid_zero", "title": "UID 0 accounts", "status": "OK", "details": "Exactly one account has UID 0."}])
    @patch("veyra_sentinel.core.audit_fail2ban", return_value=[{"id": "protection.fail2ban", "title": "Fail2ban", "status": "INFO", "details": "Not installed."}])
    @patch("veyra_sentinel.core.collect_auth_events", return_value={"source": "unavailable", "total_auth_failures": 0})
    @patch("veyra_sentinel.core.collect_listeners", return_value=([], None))
    def test_report_includes_account_and_fail2ban_checks(self, *_mocks):
        report = build_report()
        check_ids = {item["id"] for item in report["checks"]}
        self.assertIn("accounts.uid_zero", check_ids)
        self.assertIn("protection.fail2ban", check_ids)
        self.assertEqual(report["application"]["version"], "1.1.0")

    @patch("veyra_sentinel.core.build_report")
    def test_json_export(self, mocked):
        mocked.return_value = {"schema_version": 1, "summary": {"overall": "OK"}, "checks": []}
        with tempfile.TemporaryDirectory() as temp:
            path = export_json_report(Path(temp) / "report.json")
            data = json.loads(path.read_text())
            self.assertEqual(data["summary"]["overall"], "OK")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    @patch("veyra_sentinel.core.build_report")
    def test_html_export_escapes_details(self, mocked):
        mocked.return_value = {
            "collected_at": "now", "system": {"os": "Linux", "architecture": "x86_64", "kernel": "1"},
            "summary": {"overall": "OK", "OK": 1, "WARN": 0, "FAIL": 0, "INFO": 0},
            "checks": [{"status": "OK", "title": "<script>", "details": "<script>alert(1)</script>"}],
            "privacy": "private",
        }
        with tempfile.TemporaryDirectory() as temp:
            path = export_html_report(Path(temp) / "report.html")
            content = path.read_text()
            self.assertIn("&lt;script&gt;", content)
            self.assertNotIn("<script>alert(1)</script>", content)


class CliTests(unittest.TestCase):
    def test_package_version(self):
        from veyra_sentinel import __version__
        self.assertEqual(__version__, "1.1.0")

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_about(self):
        self.assertEqual(main(["--about"]), 0)

    @patch("veyra_sentinel.cli._run_doctor")
    def test_doctor_json_dispatch(self, mocked):
        mocked.return_value = 0
        self.assertEqual(main(["--doctor-json"]), 0)
        mocked.assert_called_once_with(True)

    @patch("veyra_sentinel.cli._print_ports", return_value=0)
    def test_ports_dispatch(self, mocked):
        self.assertEqual(main(["--ports"]), 0)
        mocked.assert_called_once()

    @patch("veyra_sentinel.cli._print_checks")
    def test_account_audit_dispatch(self, mocked):
        self.assertEqual(main(["--account-audit"]), 0)
        mocked.assert_called_once()

    @patch("veyra_sentinel.cli._print_checks")
    def test_fail2ban_audit_dispatch(self, mocked):
        self.assertEqual(main(["--fail2ban-audit"]), 0)
        mocked.assert_called_once()

    @patch("veyra_sentinel.cli._run_log_audit", return_value=0)
    def test_log_json_dispatch(self, mocked):
        self.assertEqual(main(["--log-audit-json"]), 0)
        mocked.assert_called_once_with(True)


    def test_total_counts_unique_lines_not_matching_categories(self):
        result = parse_auth_log("Failed password for invalid user admin\nFailed password for abdu")
        self.assertEqual(result["failed_password"], 2)
        self.assertEqual(result["invalid_user"], 1)
        self.assertEqual(result["total_auth_failures"], 2)

    def test_compare_baseline_reports_modified_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "baseline.json"
            old = {
                "schema_version": 1,
                "system": {"kernel": "old"},
                "files": {"/etc/example": {"sha256": "old", "size": 3, "mode": 0o600, "uid": 0, "gid": 0}},
            }
            path.write_text(json.dumps(old))
            new = {
                "schema_version": 1,
                "system": {"kernel": "new"},
                "files": {"/etc/example": {"sha256": "new", "size": 3, "mode": 0o600, "uid": 0, "gid": 0}},
            }
            with patch("veyra_sentinel.core.create_baseline_data", return_value=new):
                result = compare_baseline(path)
            self.assertTrue(result["system_changed"])
            self.assertEqual(result["total_changes"], 2)
            self.assertEqual(result["changed_files"][0]["change"], "MODIFIED")

    def test_compare_baseline_reports_new_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "baseline.json"
            path.write_text(json.dumps({"schema_version": 1, "system": {}, "files": {}}))
            current = {"schema_version": 1, "system": {}, "files": {"/etc/new": {"sha256": "x"}}}
            with patch("veyra_sentinel.core.create_baseline_data", return_value=current):
                result = compare_baseline(path)
            self.assertEqual(result["changed_files"][0]["change"], "ADDED")

    @patch("veyra_sentinel.core.run_command")
    def test_collect_auth_events_uses_journal_summary(self, mocked):
        mocked.return_value = CompletedProcess([], 0, "Failed password for user test", "")
        from veyra_sentinel.core import collect_auth_events
        result = collect_auth_events()
        self.assertEqual(result["source"], "journalctl")
        self.assertEqual(result["total_auth_failures"], 1)
        self.assertNotIn("test", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
