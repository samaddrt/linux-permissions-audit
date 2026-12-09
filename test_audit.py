import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parent


@unittest.skipUnless(sys.platform == "linux", "Linux permissions are required")
class AuditTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.root = self.scratch / "selected root"
        self.root.mkdir(mode=0o700)

    def run_script(self, script, *args, status=0):
        run = subprocess.run(
            [sys.executable, str(REPO / script), *args],
            cwd=self.scratch,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(run.returncode, status, run.stderr or run.stdout)
        return run

    def read_report(self, *args, status=0):
        run = self.run_script("audit.py", *args, status=status)
        self.assertEqual(run.stderr, "")
        self.assertTrue(run.stdout)
        return json.loads(run.stdout)

    def test_demo_matches_fixture_and_output_is_relative_and_stable(self):
        fixture = json.loads((REPO / "examples" / "demo-layout.json").read_text())
        demo = self.scratch / "demo"
        self.run_script("demo.py", str(demo))
        first = self.run_script("audit.py", str(demo)).stdout
        second = self.run_script("audit.py", "demo/").stdout
        self.assertEqual(first, second)
        self.assertEqual(json.loads(first), {
            "complete": True,
            "errors": [],
            "findings": fixture["expected_findings"],
            "skipped_symlinks": 1,
        })

    def test_demo_refuses_existing_destination(self):
        original = self.root / "existing.txt"
        original.write_text("fixture guard")
        run = self.run_script("demo.py", str(self.root), status=2)
        self.assertIn("already exists", run.stderr)
        self.assertEqual(original.read_text(), "fixture guard")
        self.assertEqual(list(self.root.iterdir()), [original])

    def test_skips_links_to_files_and_directories_outside_root(self):
        outside = self.scratch / "outside"
        outside.mkdir()
        exposed = outside / ".env"
        exposed.touch()
        exposed.chmod(0o666)
        (self.root / "external-dir").symlink_to(outside)
        (self.root / "id_rsa").symlink_to(exposed)
        result = self.read_report(str(self.root))
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["errors"], [])
        self.assertTrue(result["complete"])
        self.assertEqual(result["skipped_symlinks"], 2)

    def test_rejects_links_in_requested_root(self):
        (self.root / "child").mkdir()
        link = self.scratch / "link"
        link.symlink_to(self.root)
        for root in (f"{link}/", str(link / "child")):
            with self.subTest(root=root):
                result = self.read_report(root, status=2)
                self.assertFalse(result["complete"])
                self.assertEqual(result["findings"], [])
                self.assertEqual(result["errors"][0]["path"], ".")

    def test_empty_root_does_not_fall_back_to_current_directory(self):
        run = self.run_script("audit.py", "", status=2)
        self.assertEqual(run.stdout, "")
        self.assertIn("directory must be specified", run.stderr)

    def test_reports_root_and_every_matching_rule(self):
        self.root.chmod(0o777)
        private_key = self.root / "id_rsa"
        private_key.touch()
        private_key.chmod(0o002)
        result = self.read_report(self.root.name)
        self.assertEqual(result["findings"], [
            {"mode": "0777", "path": ".", "rule": "world_writable_directory_without_sticky_bit"},
            {"mode": "0002", "path": "id_rsa", "rule": "sensitive_file_group_or_other_access"},
            {"mode": "0002", "path": "id_rsa", "rule": "world_writable_file"},
        ])
        self.assertEqual(stat.S_IMODE(private_key.stat().st_mode), 0o002)

    def test_fail_on_findings_is_opt_in_for_complete_audits(self):
        clean = self.read_report("--fail-on-findings", str(self.root))
        self.assertEqual(clean["findings"], [])
        exposed = self.root / "shared.log"
        exposed.touch()
        exposed.chmod(0o666)
        default = self.read_report(str(self.root))
        gated = self.read_report("--fail-on-findings", str(self.root), status=1)
        self.assertTrue(default["complete"])
        self.assertEqual(gated, default)

    def test_sensitive_name_adds_exact_basenames_to_the_default_policy(self):
        nested = self.root / "nested"
        nested.mkdir()
        for path, mode in {
            ".env": 0o0640,
            "settings.ini": 0o0640,
            "nested/client config.json": 0o0660,
            "nested/settings.ini": 0o0600,
            "nested/Settings.ini": 0o0644,
            "nested/settings.ini.bak": 0o0644,
        }.items():
            file = self.root / path
            file.touch()
            file.chmod(mode)

        default = self.read_report(str(self.root))
        self.assertEqual(self.read_report("--sensitive-name", ".env", str(self.root)), default)
        self.assertEqual([finding["path"] for finding in default["findings"]], [".env"])

        configured = self.read_report(
            "--sensitive-name", "settings.ini",
            "--sensitive-name", "client config.json",
            "--sensitive-name", "settings.ini",
            str(self.root),
        )
        self.assertEqual(configured["extra_sensitive_names"], ["client config.json", "settings.ini"])
        self.assertEqual(configured["findings"], [
            {"mode": "0640", "path": ".env", "rule": "sensitive_file_group_or_other_access"},
            {"mode": "0660", "path": "nested/client config.json", "rule": "sensitive_file_group_or_other_access"},
            {"mode": "0640", "path": "settings.ini", "rule": "sensitive_file_group_or_other_access"},
        ])

    def test_sensitive_name_rejects_empty_names_and_paths(self):
        for name in ("", ".", "..", "nested/settings.ini", "/etc/settings.ini", "settings.ini/"):
            with self.subTest(name=name):
                run = self.run_script("audit.py", "--sensitive-name", name, str(self.root), status=2)
                self.assertEqual(run.stdout, "")
                self.assertIn("single Linux basename", run.stderr)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read the denied directory")
    def test_permission_denial_reports_incomplete_without_losing_other_findings(self):
        blocked = self.root / "blocked"
        blocked.mkdir()
        blocked.chmod(0o000)
        self.addCleanup(blocked.chmod, 0o700)
        visible = self.root / "visible.txt"
        visible.touch()
        visible.chmod(0o666)
        result = self.read_report(str(self.root), status=2)
        self.assertFalse(result["complete"])
        self.assertEqual(result["errors"], [{"errno": "EACCES", "operation": "open", "path": "blocked"}])
        self.assertEqual(result["findings"], [
            {"mode": "0666", "path": "visible.txt", "rule": "world_writable_file"},
        ])
        gated = self.read_report("--fail-on-findings", str(self.root), status=2)
        self.assertEqual(gated, result)


if __name__ == "__main__":
    unittest.main()
