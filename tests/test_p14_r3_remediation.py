"""Executable acceptance and regression tests for P14-R3 closure."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aihumanifier import security as sec_mod
from aihumanifier.contextual import load_contextual_packet_source
from aihumanifier.contracts import InventoryResult, SourceUnit
from aihumanifier.errors import InputError, ScopeError
from aihumanifier.reporting import MAX_REPORT_BYTES
from aihumanifier.reporting_v02 import render_v02_markdown, validate_v02_report
from aihumanifier.unified import run_unified_audit

REPO_ROOT = Path(__file__).resolve().parents[1]


def _inv() -> InventoryResult:
    code = b"export function ok(x) {\n  return x + 1;\n}\n"
    sha = hashlib.sha256(code).hexdigest()
    u = SourceUnit(
        path="src/ok.js",
        content=code,
        sha256=sha,
        byte_count=len(code),
        whitespace_tokens=len(code.split()),
    )
    return InventoryResult(
        repository_name="synth-p14-r3",
        source_commit="1" * 40,
        source_tree="2" * 40,
        mode="full",
        eligible_files=1,
        selected_files=1,
        total_bytes=len(code),
        whitespace_tokens=len(code.split()),
        skipped={},
        budget_limited=False,
        entries=(),
        working_tree_clean_before=True,
        working_tree_clean_after=True,
        working_tree_fingerprint_before="4" * 64,
        working_tree_fingerprint_after="4" * 64,
        units=(u,),
        source_read_bytes=len(code),
        authorization_scope_id="3" * 64,
    )


def _sample_attested_report() -> dict:
    inv = _inv()
    base = run_unified_audit(inv)
    opp_id = base["coverage"]["rules"]["CTX-ARC-001"]["opportunity_ids"][0]
    pkt = {
        "schema_version": "0.2",
        "source_commit": inv.source_commit,
        "snapshot_id": base["snapshot_id"],
        "deterministic_result_id": base["deterministic_result_id"],
        "catalog_version": base["catalog_version"],
        "rubric_version": base["rubric_version"],
        "profile_id": base["profile_id"],
        "reviewer": {"review_mode": "host_agent", "reviewer_id": "rev-r3", "model_id": "test-model"},
        "observations": [],
        "coverage_claims": [
            {
                "opportunity_id": opp_id,
                "status": "assessed",
                "reason_code": "CONTEXTUAL_ADVISORY_ONLY",
                "observation_refs": [],
            }
        ],
    }
    return run_unified_audit(inv, contextual_packet=pkt, trust_policy="attested_review")


class _FakeStdin:
    def __init__(self, payload: bytes) -> None:
        self.buffer = io.BytesIO(payload)


class P14R3RemediationTests(unittest.TestCase):
    def test_custom_contextual_filesystem_reader_removed(self) -> None:
        for attr in (
            "read_regular_file_bounded_no_follow",
            "_read_regular_file_windows_no_follow",
            "_read_regular_file_posix_no_follow",
            "_strip_win32_extended_prefix",
        ):
            self.assertFalse(hasattr(sec_mod, attr), msg=f"unexpected legacy helper {attr}")

    def test_contextual_file_paths_rejected_before_filesystem_access(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkt_file = Path(td) / "packet.json"
            pkt_file.write_text('{"schema_version": "0.2"}', encoding="utf-8")

            def forbid(*_args, **_kwargs):
                raise AssertionError("filesystem access must not occur for contextual file paths")

            with patch.object(Path, "open", forbid), patch.object(Path, "lstat", forbid), patch.object(Path, "resolve", forbid):
                for bad_source in ("", "   ", str(pkt_file), "/tmp/nonexistent.fifo", r"\\.\pipe\fake"):
                    with self.assertRaises(InputError):
                        load_contextual_packet_source(bad_source)

    def test_cli_contextual_file_path_rejected_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkt_file = Path(td) / "packet.json"
            pkt_file.write_text('{"schema_version": "0.2"}', encoding="utf-8")
            env = os.environ.copy()
            env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src") + os.pathsep + os.fspath(REPO_ROOT)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "aihumanifier",
                    "audit",
                    "--root",
                    td,
                    "--schema-version",
                    "0.2",
                    "--contextual-input",
                    str(pkt_file),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertIn("stdin", proc.stderr.lower())

    def test_stdin_contextual_packet_valid_malformed_incomplete_and_oversized(self) -> None:
        valid_payload = json.dumps({"schema_version": "0.2", "observations": []}).encode("utf-8")
        with patch.object(sys, "stdin", _FakeStdin(valid_payload)):
            parsed = load_contextual_packet_source("-")
        self.assertEqual(parsed["schema_version"], "0.2")

        for bad_bytes in (b"", b"   \n\t ", b'{"schema_version": "0.2"', b"[]", b"\xff\xfe"):
            with patch.object(sys, "stdin", _FakeStdin(bad_bytes)):
                with self.assertRaises(InputError):
                    load_contextual_packet_source("-")

        oversized = b" " * (MAX_REPORT_BYTES + 1)
        with patch.object(sys, "stdin", _FakeStdin(oversized)):
            with self.assertRaises(ScopeError):
                load_contextual_packet_source("-")

        secret_payload = b'{"token": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"}'
        with patch.object(sys, "stdin", _FakeStdin(secret_payload)):
            with self.assertRaises(InputError):
                load_contextual_packet_source("-")

    def test_p14_r2_supp_003_rejects_forged_report_provenance_and_preserves_unverified_import(self) -> None:
        rep = _sample_attested_report()
        # Valid attested_review report imports with unverified_import provenance
        imported = validate_v02_report(rep, imported=True)
        self.assertEqual(imported["provenance"], "unverified_import")

        # 1. Copying attested_criteria into verified_criteria must be rejected
        forged_verified = copy.deepcopy(rep)
        forged_verified["coverage"]["contextual"]["verified_criteria"] = list(
            rep["coverage"]["contextual"]["attested_criteria"]
        )
        with self.assertRaises(InputError):
            validate_v02_report(forged_verified, imported=True)
        with self.assertRaises(InputError):
            render_v02_markdown(forged_verified, imported=True)

        # 2. Forging criteria_assessed to include unverified attested rules must be rejected
        forged_assessed = copy.deepcopy(rep)
        forged_assessed["coverage"]["contextual"]["criteria_assessed"] = ["CTX-ARC-001"]
        with self.assertRaises(InputError):
            validate_v02_report(forged_assessed, imported=True)

        # 3. Marking contextual rule assessed in coverage.rules without locally verified observations must be rejected
        forged_rule_status = copy.deepcopy(rep)
        forged_rule_status["coverage"]["rules"]["CTX-ARC-001"]["status"] = "assessed"
        forged_rule_status["coverage"]["rules"]["CTX-ARC-001"]["reason"] = "contextual_packet_supplied"
        forged_rule_status["coverage"]["contextual"]["verified_criteria"] = ["CTX-ARC-001"]
        forged_rule_status["coverage"]["contextual"]["criteria_assessed"] = ["CTX-ARC-001"]
        forged_rule_status["coverage"]["contextual"]["attested_criteria"] = []
        with self.assertRaises(InputError):
            validate_v02_report(forged_rule_status, imported=True)

        # 4. Dropping incomplete_dimensions while CTX-* rules are not_assessed must be rejected
        forged_inc = copy.deepcopy(rep)
        forged_inc["coverage"]["incomplete_dimensions"] = []
        with self.assertRaises(InputError):
            validate_v02_report(forged_inc, imported=True)

        # 5. Forging provided=False with non-empty attested_criteria must be rejected
        forged_provided = copy.deepcopy(rep)
        forged_provided["coverage"]["contextual"]["provided"] = False
        with self.assertRaises(InputError):
            validate_v02_report(forged_provided, imported=True)

    def test_doc_p14_r3_001_docs_match_stdin_only_and_host_timeout_contract(self) -> None:
        doc_paths = (
            REPO_ROOT / "README.md",
            REPO_ROOT / "SKILL.md",
            REPO_ROOT / "skills" / "aihumanifier" / "SKILL.md",
        )
        for doc_path in doc_paths:
            text = doc_path.read_text(encoding="utf-8")
            lower = text.lower()
            self.assertNotIn("--contextual-input packet.json", text, msg=str(doc_path))
            self.assertNotIn("--contextual-input <path|->", text, msg=str(doc_path))
            self.assertIn("--contextual-input -", text, msg=str(doc_path))
            self.assertIn("subprocess.run", text, msg=str(doc_path))
            self.assertIn("timeout=", text, msg=str(doc_path))
            self.assertIn("close stdin", lower, msg=str(doc_path))
            self.assertIn("windows", lower, msg=str(doc_path))
            self.assertIn("cooperative", lower, msg=str(doc_path))

    def test_avail_p14_r3_002_host_subprocess_finite_stdin_and_stalled_timeout(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src") + os.pathsep + os.fspath(REPO_ROOT)
        env["GIT_CONFIG_GLOBAL"] = "NUL" if os.name == "nt" else "/dev/null"
        env["GIT_CONFIG_SYSTEM"] = "NUL" if os.name == "nt" else "/dev/null"
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        with tempfile.TemporaryDirectory(prefix="aihumanifier-r3-closure-", ignore_cleanup_errors=True) as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-q"], env=env, check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], env=env, check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], env=env, check=True)
            (repo / "app.js").write_text("export function ok(x) { return x + 1; }\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "app.js"], env=env, check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], env=env, check=True)
            commit = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], env=env, text=True).strip()
            env["AIHUMANIFIER_ALLOWED_ROOTS"] = str(repo)

            base_proc = subprocess.run(
                [sys.executable, "-B", "-m", "aihumanifier", "audit", "--root", str(repo), "--commit", commit, "--schema-version", "0.2"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            base_rep = json.loads(base_proc.stdout)
            finite_pkt = json.dumps(
                {
                    "schema_version": "0.2",
                    "source_commit": commit,
                    "snapshot_id": base_rep["snapshot_id"],
                    "deterministic_result_id": base_rep["deterministic_result_id"],
                    "catalog_version": base_rep["catalog_version"],
                    "rubric_version": base_rep["rubric_version"],
                    "profile_id": base_rep["profile_id"],
                    "reviewer": {"review_mode": "host_agent", "reviewer_id": "host-test", "model_id": "test"},
                    "observations": [],
                    "coverage_claims": [],
                }
            )

            # 1. Finite input with closed stdin completes cleanly within caller timeout
            ok_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "aihumanifier",
                    "audit",
                    "--root",
                    str(repo),
                    "--commit",
                    commit,
                    "--schema-version",
                    "0.2",
                    "--contextual-input",
                    "-",
                ],
                cwd=REPO_ROOT,
                env=env,
                input=finite_pkt,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr)
            ok_rep = json.loads(ok_proc.stdout)
            self.assertTrue(ok_rep["coverage"]["contextual"]["provided"])

            # 2. Stalled open stdin is terminated cleanly by caller-enforced wall timeout
            stalled = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "aihumanifier",
                    "audit",
                    "--root",
                    str(repo),
                    "--commit",
                    commit,
                    "--schema-version",
                    "0.2",
                    "--contextual-input",
                    "-",
                ],
                cwd=REPO_ROOT,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    stalled.wait(timeout=1.0)
            finally:
                stalled.kill()
                if stalled.stdin is not None:
                    stalled.stdin.close()
                stalled.communicate(timeout=5)
            self.assertNotEqual(stalled.returncode, 0)
