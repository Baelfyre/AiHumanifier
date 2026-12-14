# @codebase_provenance_JEO
"""Optional local stdio MCP adapter; no network transport or target writes."""

from __future__ import annotations

import json
import os
import argparse
from pathlib import Path
from typing import Any

from . import __version__
from .analyzer import analyze_inventory
from .comparison import compare_prediction_reports
from .contracts import AnalysisReport
from .errors import InputError, ScopeError, ToolUnavailable
from .inventory import inventory_git
from .reporting import parse_strict_json_object, render_markdown
from .security import parse_allowed_roots, validate_authorized_root, validate_commit_id

MAX_MCP_OUTPUT_BYTES = 64 * 1_024
MAX_MCP_INPUT_BYTES = 64 * 1_024


def _allowed_roots() -> tuple[Path, ...]:
    return parse_allowed_roots()


def _authorized_root(raw: str) -> Path:
    try:
        return validate_authorized_root(raw, require_allowlist=True)
    except ScopeError as exc:
        raise InputError(str(exc)) from exc


def _json_size(value: Any) -> int:
    try:
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    except ValueError as exc:
        raise ScopeError("report serialization rejected invalid value") from exc


def _utf8_byte_len(text: str) -> int:
    if not isinstance(text, str):
        raise InputError("JSON input must be a UTF-8 string")
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise InputError("input is not valid UTF-8 JSON") from exc


def _report(root: str, commit_id: str, mode: str, sample_count: int) -> AnalysisReport:
    raise ScopeError("MCP target analysis is deferred pending mode-specific authorization and disclosure qualification")


def build_server():
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError as exc:
        raise ToolUnavailable("install the optional 'mcp' extra to run the stdio adapter") from exc

    server = MCPServer(
        "AiHumanifier",
        version=__version__,
        instructions="Local read-only source diagnostics. No network upload, target writes, or arbitrary shell tools.",
    )

    @server.tool()
    def audit(root: str, commit_id: str, mode: str = "full", sample_count: int = 100) -> dict[str, Any]:
        """Analyze committed JS/CJS/MJS files under a configured allowed root."""
        value = _report(root, commit_id, mode, sample_count).to_dict()
        if _json_size(value) > MAX_MCP_OUTPUT_BYTES:
            raise ValueError("report exceeds the MCP output budget")
        return value

    @server.tool()
    def analyze(root: str, commit_id: str, mode: str = "full", sample_count: int = 100) -> dict[str, Any]:
        """Return the same deterministic analysis report as the local CLI."""
        value = _report(root, commit_id, mode, sample_count).to_dict()
        if _json_size(value) > MAX_MCP_OUTPUT_BYTES:
            raise ValueError("report exceeds the MCP output budget")
        return value

    @server.tool()
    def compare(left_report_json: str, right_report_json: str) -> dict[str, Any]:
        """Compare two matched raw-label reports without computing accuracy."""
        if max(_utf8_byte_len(left_report_json), _utf8_byte_len(right_report_json)) > MAX_MCP_INPUT_BYTES:
            raise ValueError("input report exceeds the MCP input budget")
        left = parse_strict_json_object(left_report_json, max_bytes=MAX_MCP_INPUT_BYTES)
        right = parse_strict_json_object(right_report_json, max_bytes=MAX_MCP_INPUT_BYTES)
        value = compare_prediction_reports(left, right)
        if _json_size(value) > MAX_MCP_OUTPUT_BYTES:
            raise ValueError("comparison exceeds the MCP output budget")
        return value

    @server.tool()
    def report(report_json: str) -> str:
        """Render a saved analysis report as Markdown, bounded to the output budget."""
        if _utf8_byte_len(report_json) > MAX_MCP_INPUT_BYTES:
            raise ValueError("input report exceeds the MCP input budget")
        rendered = render_markdown(parse_strict_json_object(report_json, max_bytes=MAX_MCP_INPUT_BYTES))
        if len(rendered.encode("utf-8")) > MAX_MCP_OUTPUT_BYTES:
            raise ValueError("rendered report exceeds the MCP output budget")
        return rendered

    return server


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="aihumanifier-mcp",
        description="Start the optional read-only AiHumanifier MCP stdio server.",
    )
    parser.parse_args()
    try:
        build_server().run(transport="stdio")
    except ToolUnavailable as exc:
        raise SystemExit(str(exc)) from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

