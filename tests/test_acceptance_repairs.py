# @codebase_provenance_JEO
"""Synthetic negative acceptance checks for validation-31 defects."""
from __future__ import annotations
import copy
import hashlib
import os
import unittest
from unittest.mock import patch
from aihumanifier.asbe import extract_semantic_blocks, segment_blocks
from aihumanifier.contracts import SourceUnit
from aihumanifier.errors import ScopeError
from aihumanifier.inventory import inventory_git
from tests.helpers import make_repository, make_request


class AcceptanceRepairTests(unittest.TestCase):
    def test_missing_or_invalid_request_never_invokes_git(self):
        tmp, root, commit = make_repository({"safe.js": "const value = 1;"})
        self.addCleanup(tmp.cleanup)
        good = make_request(root, commit)
        variants = [None]
        for key, bad in (("can_access", False), ("can_review", False), ("can_modify", False), ("data_classification", "sensitive"), ("data_classification", "unknown"), ("accepted_terms_version", "0"), ("access_attestation", "no")):
            request = copy.deepcopy(good)
            request["authorization"][key] = bad
            variants.append(request)
        for request in variants:
            with patch("aihumanifier.inventory._git") as call:
                with self.assertRaises(ScopeError):
                    inventory_git(root, commit, allowed_roots=[root], authorization=request)
                call.assert_not_called()

    def test_exact_scope_and_allowlist_before_reads(self):
        tmp, root, commit = make_repository({"allowed/a.js": "const a=1;", "allowed/no.js": "const b=2;", "other.js": "const c=3;"})
        self.addCleanup(tmp.cleanup)
        request = make_request(root, commit, include=["allowed"], exclude=["allowed/no.js"])
        with patch.dict(os.environ, {}, clear=True), patch("aihumanifier.inventory._git") as call:
            for roots in (None, [root.parent]):
                with self.assertRaises(ScopeError):
                    inventory_git(root, commit, authorization=request, allowed_roots=roots)
            call.assert_not_called()
        result = inventory_git(root, commit, authorization=request, allowed_roots=[root])
        self.assertEqual([x.path for x in result.entries], ["allowed/a.js"])
        self.assertEqual(result.skipped["outside_authorized_path_scope"], 1)
        self.assertEqual(len(result.authorization_scope_id), 64)

    def test_skipped_blob_reads_charge_budget(self):
        import aihumanifier.inventory as module
        tmp, root, commit = make_repository({"a.js": b"\x00" + b"x"*15, "b.js": b"\x00" + b"y"*15, "c.js": "const x = 1;"})
        self.addCleanup(tmp.cleanup)
        request = make_request(root, commit)
        reads = []
        original = module._git
        def tracked(*args, **kwargs):
            value = original(*args, **kwargs)
            if args[1:3] == ("cat-file", "blob"):
                reads.append(len(value))
            return value
        with patch.object(module, "MAX_TOTAL_BYTES", 16), patch.object(module, "_git", tracked):
            result = inventory_git(root, commit, authorization=request, allowed_roots=[root])
        self.assertLessEqual(sum(reads), 16)
        self.assertEqual(result.source_read_bytes, sum(reads))
        self.assertEqual(result.total_bytes, 0)
        self.assertTrue(result.budget_limited)

    def test_oversize_is_nonrenderable_and_coverage_is_preserved(self):
        content = ('const longValue = "' + 'x'*70000 + '";\n').encode()
        unit = SourceUnit("oversized.js", content, hashlib.sha256(content).hexdigest(), len(content), 1)
        _, blocks, coverage = extract_semantic_blocks(unit, exact_tokenizer=len)
        self.assertTrue(coverage)
        segments = segment_blocks(blocks)
        oversized = [s for s in segments if s["exceeds_target_tokens"]]
        self.assertTrue(oversized)
        self.assertTrue(all(s["render_status"] == "degraded_oversize" and not s["renderable"] for s in oversized))
        self.assertEqual(sum(s["byte_count"] for s in segments), len(content))
