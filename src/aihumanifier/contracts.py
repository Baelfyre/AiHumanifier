# @codebase_provenance_JEO
"""Typed data contracts shared by inventory, analysis, and reporting."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from . import REPORT_SCHEMA_VERSION


@dataclass(frozen=True, slots=True)
class SourceUnit:
    path: str
    content: bytes = field(repr=False)
    sha256: str
    byte_count: int
    whitespace_tokens: int


@dataclass(frozen=True, slots=True)
class InventoryEntry:
    path: str
    sha256: str
    byte_count: int
    whitespace_tokens: int


@dataclass(frozen=True, slots=True)
class InventoryResult:
    repository_name: str
    source_commit: str
    source_tree: str
    mode: str
    eligible_files: int
    selected_files: int
    total_bytes: int
    whitespace_tokens: int
    skipped: dict[str, int]
    budget_limited: bool
    entries: tuple[InventoryEntry, ...]
    working_tree_clean_before: bool | None
    working_tree_clean_after: bool | None
    working_tree_fingerprint_before: str | None
    working_tree_fingerprint_after: str | None
    units: tuple[SourceUnit, ...] = field(repr=False)
    source_read_bytes: int | None = None
    authorization_scope_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository_name": self.repository_name,
            "source_commit": self.source_commit,
            "source_tree": self.source_tree,
            "mode": self.mode,
            "eligible_files": self.eligible_files,
            "selected_files": self.selected_files,
            "total_bytes": self.total_bytes,
            "source_read_bytes": self.source_read_bytes,
            "authorization_scope_id": self.authorization_scope_id,
            "whitespace_tokens": self.whitespace_tokens,
            "skipped": dict(self.skipped),
            "budget_limited": self.budget_limited,
            "entries": [asdict(entry) for entry in self.entries],
            "working_tree_clean_before": self.working_tree_clean_before,
            "working_tree_clean_after": self.working_tree_clean_after,
            "working_tree_fingerprint_before": self.working_tree_fingerprint_before,
            "working_tree_fingerprint_after": self.working_tree_fingerprint_after,
        }


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    rule_version: str
    category: str
    severity: str
    path: str
    start_byte: int
    end_byte: int
    start_line: int
    end_line: int
    evidence: str
    rationale: str
    applicability: str
    exceptions: str
    safety_risks: str
    remediation: str | None
    evidence_kind: str
    confidence_limit: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ParseSummary:
    status: str
    parser: str
    node_count: int = 0
    max_depth: int = 0
    function_count: int = 0
    decision_node_count: int = 0
    has_parse_errors: bool | None = None
    message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class FileAnalysis:
    path: str
    source_sha256: str
    parse: ParseSummary
    lexical_metrics: dict[str, int]
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "source_sha256": self.source_sha256,
            "parse": self.parse.to_dict(),
            "lexical_metrics": self.lexical_metrics,
            "findings": [finding.to_dict() for finding in self.findings],
        }


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    schema_version: str
    tool_version: str
    source_commit: str
    source_tree: str
    repository_name: str
    inventory: dict[str, Any]
    parser_capability: str
    files: tuple[FileAnalysis, ...]
    findings: tuple[Finding, ...]
    limitations: tuple[str, ...]
    detectors: tuple[dict[str, Any], ...] = ()
    asbe: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "source": {
                "commit": self.source_commit,
                "tree": self.source_tree,
                "repository_name": self.repository_name,
            },
            "inventory": self.inventory,
            "parser_capability": self.parser_capability,
            "files": [file.to_dict() for file in self.files],
            "findings": [finding.to_dict() for finding in self.findings],
            "detectors": list(self.detectors),
            "limitations": list(self.limitations),
        }
        if self.asbe is not None:
            payload["asbe"] = self.asbe
        return payload


def report_schema_version() -> str:
    return REPORT_SCHEMA_VERSION

