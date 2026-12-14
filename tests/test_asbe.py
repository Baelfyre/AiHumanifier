# @codebase_provenance_JEO

from __future__ import annotations

import hashlib
import json
import unittest

from aihumanifier.analyzer import analyze_inventory
from aihumanifier.asbe import (
    ASBE_CONTEXT_BYTES_PER_BLOCK,
    ASBE_DEPENDENCY_EDGES_PER_BLOCK,
    ASBE_DEPENDENCY_HOPS,
    ASBE_DEPENDENCY_NODES_PER_BLOCK,
    ASBE_TARGET_TOKENS,
    count_block_tokens,
    extract_inventory_asbe,
    extract_semantic_blocks,
)
from aihumanifier.contracts import InventoryEntry, InventoryResult, SourceUnit
from aihumanifier.inventory import inventory_git
from aihumanifier.reporting import render_markdown
from tests.helpers import authorized_inventory, make_repository


def _unit(path: str, text: str) -> SourceUnit:
    blob = text.encode("utf-8")
    return SourceUnit(
        path=path,
        content=blob,
        sha256=hashlib.sha256(blob).hexdigest(),
        byte_count=len(blob),
        whitespace_tokens=len(text.split()),
    )


class ASBETests(unittest.TestCase):
    def test_complete_utf8_coverage_and_privacy(self) -> None:
        source = (
            "// こんにちは comment\r\n"
            "function secretLocalName(α) {\r\n"
            "  const greeting = '世界 🚀';\r\n"
            "  return greeting + α;\r\n"
            "}\r\n"
            "export const exportedItem = secretLocalName('x');\r\n"
            "// trailing comment\r\n"
        )
        item = _unit("src/unicode.js", source)
        mode, blocks, coverage_ok = extract_semantic_blocks(item)
        self.assertIn(mode, {"tree_sitter_ast", "lexical_fallback"})
        self.assertTrue(coverage_ok)
        self.assertGreaterEqual(len(blocks), 2)
        self.assertEqual(blocks[0].start_byte, 0)
        self.assertEqual(blocks[-1].end_byte, item.byte_count)
        for prev, curr in zip(blocks, blocks[1:]):
            self.assertEqual(prev.end_byte, curr.start_byte)
        reconstructed = b"".join(item.content[b.start_byte : b.end_byte] for b in blocks)
        self.assertEqual(reconstructed, item.content)

        serialized = json.dumps([b.to_dict() for b in blocks])
        self.assertNotIn("secretLocalName", serialized)
        self.assertNotIn("exportedItem", serialized)
        self.assertNotIn("こんにちは", serialized)

        # Empty file invariant
        empty_unit = _unit("src/empty.js", "")
        _, empty_blocks, empty_ok = extract_semantic_blocks(empty_unit)
        self.assertEqual(empty_blocks, ())
        self.assertTrue(empty_ok)

    def test_estimated_vs_exact_token_distinction(self) -> None:
        chunk = b"export const alpha = 42;\n"
        est = count_block_tokens(chunk)
        self.assertEqual(est.count_kind, "estimated")
        self.assertIsNone(est.exact_tokens)
        self.assertGreater(est.estimated_tokens, 0)
        self.assertEqual(est.active_count, est.estimated_tokens)

        exact = count_block_tokens(chunk, exact_tokenizer=lambda b: len(b) // 2)
        self.assertEqual(exact.count_kind, "exact")
        self.assertEqual(exact.exact_tokens, len(chunk) // 2)
        self.assertEqual(exact.active_count, len(chunk) // 2)

    def test_bounded_dependency_context_limits_and_determinism(self) -> None:
        # Build a chain exceeding 3 hops and a fan-out exceeding 32 nodes / 65536 bytes.
        files: dict[str, str] = {}
        files["src/entry.js"] = "import { f0 } from './m0.js';\nexport function entry() { return f0(); }\n"
        for idx in range(40):
            nxt = f"import {{ f{idx + 1} }} from './m{idx + 1}.js';\n" if idx < 39 else ""
            call = f"f{idx + 1}()" if idx < 39 else "1"
            pad = "// " + ("p" * 2000) + "\n"
            files[f"src/m{idx}.js"] = f"{nxt}export function f{idx}() {{ {pad}return {call}; }}\n"

        # Also add intra-file many-sibling definitions to stress node/edge caps.
        big_defs = "\n".join(f"function helper{i}() {{ return {i}; }}" for i in range(45))
        big_calls = " + ".join(f"helper{i}()" for i in range(45))
        files["src/fanout.js"] = f"{big_defs}\nfunction caller() {{ return {big_calls}; }}\n"

        temporary, root, commit = make_repository(files)
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        first = extract_inventory_asbe(inv)
        second = extract_inventory_asbe(inv)
        self.assertEqual(first, second)
        self.assertTrue(first["coverage_verified_all"])
        self.assertEqual(first["limits"]["dependency_hops"], ASBE_DEPENDENCY_HOPS)
        self.assertEqual(first["limits"]["dependency_nodes_per_block"], ASBE_DEPENDENCY_NODES_PER_BLOCK)
        self.assertEqual(first["limits"]["dependency_edges_per_block"], ASBE_DEPENDENCY_EDGES_PER_BLOCK)
        self.assertEqual(first["limits"]["context_bytes_per_block"], ASBE_CONTEXT_BYTES_PER_BLOCK)
        self.assertEqual(first["limits"]["target_tokens"], ASBE_TARGET_TOKENS)

        any_truncated = False
        for file_rec in first["files"]:
            for block in file_rec["blocks"]:
                ctx = block["dependency_context"]
                self.assertLessEqual(ctx["node_count"], ASBE_DEPENDENCY_NODES_PER_BLOCK)
                self.assertLessEqual(ctx["edge_count"], ASBE_DEPENDENCY_EDGES_PER_BLOCK)
                self.assertLessEqual(ctx["context_bytes"], ASBE_CONTEXT_BYTES_PER_BLOCK)
                self.assertTrue(all(node["hop"] <= ASBE_DEPENDENCY_HOPS for node in ctx["nodes"]))
                if ctx["truncated"]:
                    any_truncated = True
        self.assertTrue(any_truncated)

    def test_deterministic_segmentation_and_legacy_parity(self) -> None:
        # Generate multiple functions to cross a small custom target_tokens and default target.
        code = "\n".join(
            f"function fn{i}(x) {{ return x + {i} + {i + 1}; }}" for i in range(20)
        ) + "\n"
        temporary, root, commit = make_repository({"src/seg.js": code})
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)

        legacy = analyze_inventory(inv, include_asbe=False)
        with_asbe = analyze_inventory(inv, include_asbe=True)
        self.assertIsNone(legacy.asbe)
        self.assertNotIn("asbe", legacy.to_dict())
        self.assertIsNotNone(with_asbe.asbe)
        self.assertEqual(legacy.findings, with_asbe.findings)
        self.assertEqual(legacy.files, with_asbe.files)
        self.assertEqual(legacy.parser_capability, with_asbe.parser_capability)

        asbe_small = extract_inventory_asbe(inv, target_tokens=30)
        segments = asbe_small["files"][0]["segments"]
        self.assertGreater(len(segments), 1)
        self.assertEqual(segments[0]["start_byte"], 0)
        self.assertEqual(segments[-1]["end_byte"], inv.units[0].byte_count)
        md = render_markdown(with_asbe)
        self.assertIn("## ASBE summary", md)


if __name__ == "__main__":
    unittest.main()
