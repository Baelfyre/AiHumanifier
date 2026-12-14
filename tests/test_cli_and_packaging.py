# @codebase_provenance_JEO

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from tests.helpers import git_status, make_repository, make_request

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "aihumanifier", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class CliAndPackagingTests(unittest.TestCase):
    def test_cli_end_to_end_read_only_and_asbe(self) -> None:
        for help_args in (
            ("--help",),
            ("audit", "--help"),
            ("analyze", "--help"),
            ("critique", "--help"),
            ("refine", "--help"),
            ("validate", "--help"),
            ("compare", "--help"),
            ("report", "--help"),
        ):
            proc = _run_cli(*help_args)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

        temporary, root, commit = make_repository({
            "src/sample.js": "function samplePrivateMarker(x) { return x ? x : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        out_dir = tempfile.TemporaryDirectory(prefix="aihumanifier-cli-out-")
        self.addCleanup(out_dir.cleanup)
        before = git_status(root)

        audit_request = Path(out_dir.name) / "request.json"
        out_json = Path(out_dir.name) / "audit-asbe.json"
        audit_request.write_text(json.dumps(make_request(root, commit, report=out_json)), encoding="utf-8")
        # Reject output inside analyzed repository despite valid request
        inside_proc = _run_cli(
            "audit",
            "--root",
            os.fspath(root),
            "--commit",
            commit,
            "--request",
            os.fspath(audit_request),
            "--allowed-root",
            os.fspath(root),
            "--output",
            os.fspath(root / "report.json"),
        )
        self.assertNotEqual(inside_proc.returncode, 0)

        # Audit + ASBE written outside repository
        audit_proc = _run_cli(
            "audit",
            "--root",
            os.fspath(root),
            "--commit",
            commit,
            "--allowed-root",
            os.fspath(root),
            "--request",
            os.fspath(audit_request),
            "--asbe",
            "--output",
            os.fspath(out_json),
        )
        self.assertEqual(audit_proc.returncode, 0, msg=audit_proc.stderr)
        payload = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(payload["source"]["commit"], commit)
        self.assertTrue(payload["asbe"]["enabled"])
        self.assertTrue(payload["asbe"]["coverage_verified_all"])
        self.assertEqual(payload["asbe"]["token_count_summary"]["count_kind"], "estimated")
        self.assertNotIn("samplePrivateMarker", out_json.read_text(encoding="utf-8"))

        # Render markdown from saved report
        report_proc = _run_cli("report", os.fspath(out_json), "--format", "markdown")
        self.assertEqual(report_proc.returncode, 0, msg=report_proc.stderr)
        self.assertIn("## ASBE summary", report_proc.stdout)

        # Refine command produces detector-independent proposals and leaves repo untouched
        refine_out = Path(out_dir.name) / "refine.json"
        audit_request.write_text(json.dumps(make_request(root, commit, report=refine_out)), encoding="utf-8")
        refine_proc = _run_cli("refine", "--root", os.fspath(root), "--commit", commit, "--request", os.fspath(audit_request), "--allowed-root", os.fspath(root))
        self.assertEqual(refine_proc.returncode, 0, msg=refine_proc.stderr)
        plan = json.loads(refine_out.read_text(encoding="utf-8"))
        self.assertNotIn("detector_feedback_used", refine_proc.stdout)
        self.assertFalse(plan["detector_feedback_used"])
        self.assertFalse(plan["automatic_source_mutation"])
        self.assertEqual(before, git_status(root))

    def test_plugin_packaging_license_and_notices(self) -> None:
        plugin_path = REPO_ROOT / ".codex-plugin" / "plugin.json"
        self.assertTrue(plugin_path.is_file())
        manifest = json.loads(plugin_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "aihumanifier")
        self.assertEqual(manifest["license"], "MIT")
        skills_rel = manifest["skills"].lstrip("./")
        skills_dir = REPO_ROOT / skills_rel
        self.assertTrue(skills_dir.is_dir())
        skill_md = skills_dir / "aihumanifier" / "SKILL.md"
        self.assertTrue(skill_md.is_file())
        skill_text = skill_md.read_text(encoding="utf-8")
        self.assertTrue(skill_text.startswith("---\nname: aihumanifier\n"))

        root_skill = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("skills/aihumanifier/SKILL.md", root_skill)

        license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", license_text)

        notices_text = (REPO_ROOT / "docs" / "third-party-notices.md").read_text(encoding="utf-8")
        self.assertIn("tree-sitter", notices_text)
        self.assertIn("pathspec", notices_text)
        self.assertIn("MIT License", notices_text)

        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["license"]["file"], "LICENSE")
        sdist_include = pyproject["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
        for expected in (".codex-plugin", "skills", "LICENSE"):
            self.assertIn(expected, sdist_include)


if __name__ == "__main__":
    unittest.main()
