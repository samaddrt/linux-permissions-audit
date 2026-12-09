import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


COMPARE = Path(__file__).with_name("compare.py")
SENSITIVE = "sensitive_file_group_or_other_access"
WRITABLE_FILE = "world_writable_file"
WRITABLE_DIRECTORY = "world_writable_directory_without_sticky_bit"


def finding(path, rule, mode):
    return {"path": path, "rule": rule, "mode": mode}


class CompareTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.before = Path(scratch.name) / "before.json"
        self.after = Path(scratch.name) / "after.json"
        self.write_report(self.before, [])
        self.write_report(self.after, [])

    def write_report(self, destination, findings, **fields):
        report = {"complete": True, "errors": [], "findings": findings, "skipped_symlinks": 0}
        report.update(fields)
        destination.write_text(json.dumps(report), encoding="utf-8")

    def run_compare(self, status):
        run = subprocess.run(
            [sys.executable, "-B", str(COMPARE), str(self.before), str(self.after)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(run.returncode, status, run.stderr or run.stdout)
        if status:
            self.assertEqual(run.stdout, "")
        else:
            self.assertEqual(run.stderr, "")
        return run

    def test_compares_path_and_rule_and_preserves_mode_changes(self):
        self.write_report(self.before, [
            finding("shared.log", WRITABLE_FILE, "0666"),
            finding(".env", WRITABLE_FILE, "0666"),
            finding(".env", SENSITIVE, "0666"),
            finding(".", WRITABLE_DIRECTORY, "0777"),
        ])
        self.write_report(self.after, [
            finding("shared.log", WRITABLE_FILE, "0666"),
            finding("keys/id_rsa", SENSITIVE, "0640"),
            finding(".env", SENSITIVE, "0640"),
        ])
        self.assertEqual(json.loads(self.run_compare(0).stdout), {
            "new": [finding("keys/id_rsa", SENSITIVE, "0640")],
            "resolved": [
                finding(".", WRITABLE_DIRECTORY, "0777"),
                finding(".env", WRITABLE_FILE, "0666"),
            ],
            "still_present": [
                {"path": ".env", "rule": SENSITIVE, "before_mode": "0666", "after_mode": "0640"},
                {"path": "shared.log", "rule": WRITABLE_FILE, "before_mode": "0666", "after_mode": "0666"},
            ],
        })

    def test_accepts_same_effective_policy_regardless_of_name_order(self):
        self.write_report(self.before, [], extra_sensitive_names=["first.ini", "second.ini"])
        self.write_report(self.after, [finding("nested/first.ini", SENSITIVE, "0644")],
                          extra_sensitive_names=["second.ini", "first.ini"])
        self.assertEqual(json.loads(self.run_compare(0).stdout)["new"], [
            finding("nested/first.ini", SENSITIVE, "0644"),
        ])

    def test_refuses_different_policies_even_without_findings(self):
        self.write_report(self.after, [], extra_sensitive_names=["settings.ini"])
        self.assertIn("sensitive-name policies differ", self.run_compare(2).stderr)

    def test_refuses_malformed_policy_even_without_findings(self):
        for names in (
            "settings.ini",
            [False],
            [""],
            ["nested/settings.ini"],
            ["settings.ini", "settings.ini"],
            [".env"],
        ):
            with self.subTest(names=names):
                self.write_report(self.before, [], extra_sensitive_names=names)
                self.assertIn("extra_sensitive_names", self.run_compare(2).stderr)

    def test_refuses_incomplete_or_contradictory_report(self):
        self.write_report(self.before, [finding("shared.log", WRITABLE_FILE, "0666")])
        for fields in (
            {"complete": False},
            {"complete": 1},
            {"errors": [{"path": "blocked", "operation": "open", "errno": "EACCES"}]},
        ):
            with self.subTest(fields=fields):
                self.write_report(self.after, [], **fields)
                error = self.run_compare(2).stderr
                self.assertIn("after.json", error)
                self.assertIn("complete report", error)

    def test_refuses_ambiguous_or_malformed_findings(self):
        duplicate = finding("shared.log", WRITABLE_FILE, "0666")
        cases = {
            "duplicate finding": [duplicate, duplicate],
            "conflicting modes": [finding(".env", SENSITIVE, "0666"), finding(".env", WRITABLE_FILE, "0662")],
            "path": [finding("nested/../shared.log", WRITABLE_FILE, "0666")],
            "mode": [finding("shared.log", WRITABLE_FILE, "0686")],
            "rules do not match": [finding("shared.log", WRITABLE_FILE, "0644")],
            "rules do not match (unknown rule)": [finding("shared.log", "unknown", "0666")],
            "rules do not match (missing rule)": [finding(".env", SENSITIVE, "0666")],
        }
        for case, findings in cases.items():
            with self.subTest(case=case):
                self.write_report(self.before, findings)
                self.assertIn(case.split(" (")[0], self.run_compare(2).stderr)

    def test_refuses_invalid_schema_and_duplicate_json_fields(self):
        for contents, error in (
            ("{", "Expecting"),
            ('{"complete": false, "complete": true}', "duplicate JSON field"),
            (json.dumps({"complete": True}), "report fields"),
            (json.dumps({"complete": True, "findings": [], "errors": [], "skipped_symlinks": True}),
             "skipped_symlinks"),
        ):
            with self.subTest(contents=contents):
                self.before.write_text(contents, encoding="utf-8")
                message = self.run_compare(2).stderr
                self.assertIn("before.json", message)
                self.assertIn(error, message)


if __name__ == "__main__":
    unittest.main()
