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

from tests.helpers import git_status, make_repository

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src")
    return subprocess.run(
        [sys.executable, "-B", "-m", "aihumanifier", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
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
            ("recover", "--help"),
        ):
            proc = _run_cli(*help_args)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

        temporary, root, commit = make_repository(
            {"src/sample.js": "function samplePrivateMarker(x) { return x ? x : 0; }\n"}
        )
        self.addCleanup(temporary.cleanup)
        out_dir = tempfile.TemporaryDirectory(prefix="aihumanifier-cli-out-")
        self.addCleanup(out_dir.cleanup)
        before = git_status(root)

        # Reject moving refs passed to --commit
        for bad_ref in ("main", "HEAD"):
            bad_ref_proc = _run_cli("audit", "--root", os.fspath(root), "--commit", bad_ref)
            self.assertNotEqual(bad_ref_proc.returncode, 0)
            self.assertEqual(bad_ref_proc.stdout, "")

        # Reject output inside analyzed repository
        inside_proc = _run_cli(
            "audit",
            "--root",
            os.fspath(root),
            "--commit",
            commit,
            "--output",
            os.fspath(root / "report.json"),
        )
        self.assertNotEqual(inside_proc.returncode, 0)

        # Default stdout mode omits filesystem writes and resolves HEAD when --commit omitted
        stdout_proc = _run_cli("audit", "--root", os.fspath(root), "--asbe")
        self.assertEqual(stdout_proc.returncode, 0, msg=stdout_proc.stderr)
        stdout_payload = json.loads(stdout_proc.stdout)
        self.assertEqual(stdout_payload["source"]["commit"], commit)
        self.assertNotIn("samplePrivateMarker", stdout_proc.stdout)

        # Audit + ASBE written outside repository
        out_json = Path(out_dir.name) / "audit-asbe.json"
        audit_proc = _run_cli(
            "audit",
            "--root",
            os.fspath(root),
            "--commit",
            commit,
            "--allowed-root",
            os.fspath(root),
            "--asbe",
            "--output",
            os.fspath(out_json),
        )
        self.assertEqual(audit_proc.returncode, 0, msg=audit_proc.stderr)
        receipt = json.loads(audit_proc.stdout)
        self.assertEqual(receipt["status"], "ok")
        self.assertEqual(receipt["source_commit"], commit)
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

        # Critique command produces Markdown directly without writes
        critique_proc = _run_cli("critique", "--root", os.fspath(root))
        self.assertEqual(critique_proc.returncode, 0, msg=critique_proc.stderr)
        self.assertIn("# AiHumanifier analysis report", critique_proc.stdout)

        # Refine command produces detector-independent proposals and leaves repo untouched
        refine_out = Path(out_dir.name) / "refine.json"
        refine_proc = _run_cli(
            "refine",
            "--root",
            os.fspath(root),
            "--commit",
            commit,
            "--allowed-root",
            os.fspath(root),
            "--output",
            os.fspath(refine_out),
        )
        self.assertEqual(refine_proc.returncode, 0, msg=refine_proc.stderr)
        plan = json.loads(refine_out.read_text(encoding="utf-8"))
        self.assertNotIn("detector_feedback_used", refine_proc.stdout)
        self.assertFalse(plan["detector_feedback_used"])
        self.assertFalse(plan["automatic_source_mutation"])
        self.assertEqual(before, git_status(root))

    def test_plugin_packaging_license_and_notices_without_mcp(self) -> None:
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
        self.assertNotIn("--request", skill_text)
        self.assertNotIn("aihumanifier-mcp", skill_text)

        root_skill = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("skills/aihumanifier/SKILL.md", root_skill)

        license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", license_text)

        notices_text = (REPO_ROOT / "docs" / "third-party-notices.md").read_text(encoding="utf-8")
        self.assertIn("tree-sitter", notices_text)
        self.assertIn("pathspec", notices_text)
        self.assertIn("MIT License", notices_text)

        self.assertFalse((REPO_ROOT / "src" / "aihumanifier" / "mcp_server.py").exists())
        self.assertFalse((REPO_ROOT / "examples" / "mcp-config.json").exists())
        self.assertFalse((REPO_ROOT / "tests" / "test_mcp.py").exists())

        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["license"]["file"], "LICENSE")
        self.assertNotIn("mcp", pyproject["project"].get("optional-dependencies", {}))
        self.assertNotIn("aihumanifier-mcp", pyproject["project"].get("scripts", {}))
        sdist_include = pyproject["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
        for expected in (".codex-plugin", "skills", "LICENSE"):
            self.assertIn(expected, sdist_include)


if __name__ == "__main__":
    unittest.main()
