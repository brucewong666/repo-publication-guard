from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import shutil
import unittest
import uuid

from repo_publication_guard.cli import main
from repo_publication_guard.scanner import scan_repository, to_sarif


TEMP_ROOT = Path(__file__).parent / ".tmp"


def healthy_files() -> dict[str, str]:
    return {
        "README.md": "# Example\n",
        "LICENSE": "MIT\n",
        "SECURITY.md": "Report privately.\n",
        "CONTRIBUTING.md": "Tests are required.\n",
        ".github/workflows/ci.yml": "name: ci\n",
        "src/main.py": "print('hello')\n",
    }


class Fixture:
    def __init__(self, files: dict[str, str | bytes] | None = None) -> None:
        TEMP_ROOT.mkdir(parents=True, exist_ok=True)
        self.root = TEMP_ROOT / f"fixture-{uuid.uuid4().hex}"
        self.root.mkdir()
        for relative, content in (files or {}).items():
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content, encoding="utf-8")

    def close(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


def rules(report) -> set[str]:
    return {finding.rule for finding in report.findings}


class ScannerTests(unittest.TestCase):
    def tearDown(self) -> None:
        if TEMP_ROOT.exists() and not any(TEMP_ROOT.iterdir()):
            TEMP_ROOT.rmdir()

    def test_ready_repository_is_clean(self) -> None:
        fixture = Fixture(healthy_files())
        self.addCleanup(fixture.close)
        report = scan_repository(fixture.root)
        self.assertEqual(report.summary, {"error": 0, "warning": 0, "info": 0})

    def test_missing_community_files_and_ci_are_reported(self) -> None:
        fixture = Fixture({"app.py": "pass\n"})
        self.addCleanup(fixture.close)
        report_rules = rules(scan_repository(fixture.root))
        self.assertTrue({"missing-readme", "missing-license", "missing-security", "missing-contributing", "missing-ci"} <= report_rules)

    def test_nested_git_directory_and_file_are_errors(self) -> None:
        fixture = Fixture({**healthy_files(), ".git": "gitdir: root-worktree", "one/.git/config": "x", "two/.git": "gitdir: elsewhere"})
        self.addCleanup(fixture.close)
        findings = [item for item in scan_repository(fixture.root).findings if item.rule == "nested-git"]
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(item.severity == "error" for item in findings))

    def test_generated_binary_and_large_artifacts_are_separate(self) -> None:
        files = {**healthy_files(), "build/output.txt": "generated", "artifact.exe": b"MZ", "large.dat": "x" * 100}
        fixture = Fixture(files)
        self.addCleanup(fixture.close)
        config = fixture.root / "guard.json"
        config.write_text(json.dumps({"large_file_bytes": 64}), encoding="utf-8")
        report_rules = rules(scan_repository(fixture.root, config))
        self.assertTrue({"generated-artifact", "binary-artifact", "large-file"} <= report_rules)

    def test_secret_is_detected_but_value_is_never_reported(self) -> None:
        marker = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
        fixture = Fixture({**healthy_files(), "config.txt": f"token={marker}\n"})
        self.addCleanup(fixture.close)
        report = scan_repository(fixture.root)
        serialized = json.dumps(report.to_dict())
        self.assertIn("hardcoded-credential", rules(report))
        self.assertNotIn(marker, serialized)
        self.assertNotIn(str(fixture.root), serialized)

    def test_private_domain_and_absolute_user_path_are_redacted(self) -> None:
        private_text = "endpoint=https://service.example.internal\npath=C:\\Users\\PrivateName\\work\n"
        fixture = Fixture({**healthy_files(), "settings.txt": private_text})
        self.addCleanup(fixture.close)
        report = scan_repository(fixture.root)
        serialized = json.dumps(report.to_dict())
        self.assertTrue({"enterprise-domain", "absolute-user-path"} <= rules(report))
        self.assertNotIn("example.internal", serialized)
        self.assertNotIn("PrivateName", serialized)

    def test_custom_enterprise_domain_is_supported(self) -> None:
        fixture = Fixture({**healthy_files(), "settings.txt": "https://portal.example.test\n"})
        self.addCleanup(fixture.close)
        config = fixture.root / "guard.json"
        config.write_text(json.dumps({"enterprise_domains": ["example.test"]}), encoding="utf-8")
        self.assertIn("enterprise-domain", rules(scan_repository(fixture.root, config)))

    def test_third_party_directory_requires_license_notice(self) -> None:
        missing = Fixture({**healthy_files(), "vendor/library/code.c": "int main(){}"})
        present = Fixture({**healthy_files(), "vendor/LICENSE": "third-party terms", "vendor/code.c": "int main(){}"})
        self.addCleanup(missing.close)
        self.addCleanup(present.close)
        self.assertIn("third-party-license", rules(scan_repository(missing.root)))
        self.assertNotIn("third-party-license", rules(scan_repository(present.root)))

    def test_allowlist_can_target_a_rule_and_path_without_echoing_config(self) -> None:
        fixture = Fixture({**healthy_files(), "artifact.exe": b"MZ", "keep.exe": b"MZ"})
        self.addCleanup(fixture.close)
        config = fixture.root / "guard.json"
        config.write_text(json.dumps({"ignore": [{"rule": "binary-artifact", "path": "artifact.exe"}]}), encoding="utf-8")
        findings = [item for item in scan_repository(fixture.root, config).findings if item.rule == "binary-artifact"]
        self.assertEqual([item.path for item in findings], ["keep.exe"])

    def test_invalid_allowlist_has_generic_error(self) -> None:
        fixture = Fixture(healthy_files())
        self.addCleanup(fixture.close)
        config = fixture.root / "guard.json"
        config.write_text('{"ignore": "secret-value"}', encoding="utf-8")
        report = scan_repository(fixture.root, config)
        self.assertEqual(rules(report), {"allowlist-invalid"})
        self.assertNotIn("secret-value", json.dumps(report.to_dict()))

    def test_sarif_contains_relative_redacted_locations(self) -> None:
        fixture = Fixture({**healthy_files(), "secret.txt": "password=super-secret-value\n"})
        self.addCleanup(fixture.close)
        sarif = to_sarif(scan_repository(fixture.root))
        serialized = json.dumps(sarif)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("secret.txt", serialized)
        self.assertNotIn("super-secret-value", serialized)
        self.assertNotIn(str(fixture.root), serialized)

    def test_cli_json_strict_help_and_version(self) -> None:
        fixture = Fixture(healthy_files())
        self.addCleanup(fixture.close)
        (fixture.root / "SECURITY.md").unlink()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = main([str(fixture.root), "--json", "--strict"])
        report = json.loads(output.getvalue())
        self.assertEqual(exit_code, 1)
        self.assertEqual(report["root"], ".")
        with self.assertRaises(SystemExit) as help_exit, contextlib.redirect_stdout(io.StringIO()):
            main(["--help"])
        self.assertEqual(help_exit.exception.code, 0)
        with self.assertRaises(SystemExit) as version_exit, contextlib.redirect_stdout(io.StringIO()):
            main(["--version"])
        self.assertEqual(version_exit.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
