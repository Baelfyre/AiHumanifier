# @codebase_provenance_JEO
"""Local CLI. All source analysis is read-only and bound to a commit ID."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from .analyzer import analyze_inventory, refinement_plan
from .authorization import build_audit_scope
from .comparison import compare_prediction_reports
from .contextual import load_contextual_packet_source
from .contracts import AnalysisReport
from .detectors import detector_status
from .diff_audit import compare_audit_reports
from .errors import AiHumanifierError, InputError
from .inventory import inventory_git, resolve_head_commit
from .reporting import load_json_file, render_markdown, to_json_bytes, validate_report_document
from .reporting_v02 import validate_v02_report
from .security import (
    AUDIT_TIMEOUT_SECONDS,
    _any_reparse_component,
    audit_wall_guard,
    check_deadline,
    is_reparse_or_symlink,
    recover_run_orphans,
)
from .unified import run_unified_audit
from .validation import summarize_validation_manifest


def _resolve_target_commit(args: argparse.Namespace, deadline: float) -> str:
    if args.commit is not None:
        return args.commit
    return resolve_head_commit(
        args.root,
        allowed_roots=args.allowed_root,
        require_allowlist=False,
        deadline=deadline,
    )


def _analysis_report(args: argparse.Namespace, commit_id: str, deadline: float) -> AnalysisReport:
    inventory = inventory_git(
        args.root,
        commit_id,
        mode=args.mode,
        sample_count=args.sample_count,
        include_paths=args.include,
        exclude_paths=args.exclude,
        allowed_roots=args.allowed_root,
        require_allowlist=False,
        deadline=deadline,
    )
    build_audit_scope(
        args.root,
        inventory.source_commit,
        include_paths=args.include,
        exclude_paths=args.exclude,
    )
    report = analyze_inventory(inventory, include_asbe=args.asbe, deadline=deadline)
    check_deadline(deadline)
    return AnalysisReport(
        schema_version=report.schema_version,
        tool_version=report.tool_version,
        source_commit=report.source_commit,
        source_tree=report.source_tree,
        repository_name=report.repository_name,
        inventory=report.inventory,
        parser_capability=report.parser_capability,
        files=report.files,
        findings=report.findings,
        limitations=report.limitations,
        detectors=tuple(detector_status()),
        asbe=report.asbe,
    )


def _unified_report(args: argparse.Namespace, commit_id: str, deadline: float) -> dict[str, Any]:
    inventory = inventory_git(
        args.root,
        commit_id,
        mode=args.mode,
        sample_count=args.sample_count,
        include_paths=args.include,
        exclude_paths=args.exclude,
        allowed_roots=args.allowed_root,
        require_allowlist=False,
        deadline=deadline,
    )
    build_audit_scope(
        args.root,
        inventory.source_commit,
        include_paths=args.include,
        exclude_paths=args.exclude,
    )
    ctx_packet: dict[str, Any] | None = None
    if getattr(args, "contextual_input", None) is not None:
        ctx_packet = load_contextual_packet_source(args.contextual_input)
    report = run_unified_audit(
        inventory,
        include_asbe=args.asbe,
        contextual_packet=ctx_packet,
        trust_policy=getattr(args, "trust_policy", "verified_only"),
        deadline=deadline,
    )
    check_deadline(deadline)
    return validate_v02_report(report)


def _output(
    value: Any,
    *,
    deadline: float | None = None,
) -> None:
    check_deadline(deadline)
    if isinstance(value, bytes):
        sys.stdout.buffer.write(value)
    elif isinstance(value, str):
        text = value if value.endswith("\n") else value + "\n"
        sys.stdout.buffer.write(text.encode("utf-8"))
    else:
        sys.stdout.buffer.write(to_json_bytes(value))
    sys.stdout.buffer.flush()


def _add_hidden_legacy_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--output", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--overwrite", action="store_true", default=False, help=argparse.SUPPRESS)


def _analysis_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--root", required=True, help="local Git worktree root")
    parser.add_argument("--commit", help="full 40/64-char commit ID (defaults to verified HEAD commit ID)")
    parser.add_argument("--include", action="append", default=None, help="repository-relative include prefix (repeatable)")
    parser.add_argument("--exclude", action="append", default=None, help="repository-relative exclude prefix (repeatable)")
    parser.add_argument("--mode", choices=("full", "sampled"), default="full")
    parser.add_argument("--sample-count", type=int, default=100)
    parser.add_argument(
        "--allowed-root",
        action="append",
        default=None,
        help="authorized root directory (repeatable; complements AIHUMANIFIER_ALLOWED_ROOTS)",
    )
    parser.add_argument(
        "--asbe",
        action="store_true",
        help="enable opt-in AST-aware semantic block extraction (ASBE)",
    )
    parser.add_argument(
        "--schema-version",
        choices=("0.1", "0.2"),
        default="0.1",
        help="report schema version ('0.1' legacy default; '0.2' unified UCQT/UCQI review)",
    )
    parser.add_argument(
        "--contextual-input",
        default=None,
        help="optional contextual review packet JSON via stdin '-' (requires --schema-version 0.2)",
    )
    parser.add_argument(
        "--trust-policy",
        choices=("verified_only", "attested_review"),
        default="verified_only",
        help="contextual trust policy (default: verified_only)",
    )
    _add_hidden_legacy_output_args(parser)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aihumanifier",
        description="Local, read-only code-quality evidence and reviewed refinement plans.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("audit", "analyze", "critique", "refine"):
        command = commands.add_parser(name, help=f"{name} a pinned JavaScript source snapshot")
        _analysis_args(command)
    validate = commands.add_parser("validate", help="summarize an already executed validation manifest")
    validate.add_argument("manifest")
    validate.add_argument("--commit", help="require evidence for this full commit ID")
    _add_hidden_legacy_output_args(validate)
    compare = commands.add_parser("compare", help="compare matched raw-label prediction reports")
    compare.add_argument("left")
    compare.add_argument("right")
    _add_hidden_legacy_output_args(compare)
    compare_audit = commands.add_parser(
        "compare-audit",
        help="compare two validated v0.2 unified audit reports under fixed paired exposure",
    )
    compare_audit.add_argument("baseline")
    compare_audit.add_argument("candidate")
    _add_hidden_legacy_output_args(compare_audit)
    report = commands.add_parser("report", help="render a saved analysis report")
    report.add_argument("input")
    report.add_argument("--format", choices=("json", "markdown"), default="markdown")
    _add_hidden_legacy_output_args(report)
    recover = commands.add_parser(
        "recover",
        help="display non-destructive manual cleanup guidance for abandoned run files",
    )
    recover.add_argument("--dir", required=True, help="workspace directory for manual cleanup guidance")
    recover.add_argument("--run-id", required=True, help="16-64 character lowercase hex run identifier")
    recover.add_argument("--scratch", help="optional scratch directory path inside --dir for guidance")
    return parser


def _run(args: argparse.Namespace, deadline: float | None = None) -> int:
    if getattr(args, "output", None) is not None or getattr(args, "overwrite", False):
        raise InputError(
            "--output and --overwrite are unsupported; AiHumanifier writes sanitized reports to stdout only"
        )

    if args.command in {"audit", "analyze", "critique", "refine"}:
        active_deadline = time.monotonic() + AUDIT_TIMEOUT_SECONDS if deadline is None else deadline
        schema_ver = getattr(args, "schema_version", "0.1")
        ctx_src = getattr(args, "contextual_input", None)
        if ctx_src is not None:
            if schema_ver == "0.1":
                raise InputError("--contextual-input requires --schema-version 0.2")
            if ctx_src != "-":
                raise InputError("contextual input only supports stdin ('-'); file paths are not permitted")
        commit_id = _resolve_target_commit(args, active_deadline)
        if schema_ver == "0.2":
            unified = _unified_report(args, commit_id, active_deadline)
            if args.command == "critique":
                result: Any = render_markdown(unified)
            else:
                result = unified
            _output(result, deadline=active_deadline)
            return 0
        report = _analysis_report(args, commit_id, active_deadline)
        if args.command == "refine":
            result = refinement_plan(report)
        elif args.command == "critique":
            result = render_markdown(report)
        else:
            result = report.to_dict()
        _output(result, deadline=active_deadline)
        return 0

    if args.command == "recover":
        raw_dir = Path(args.dir).expanduser()
        dir_abs = Path(os.path.abspath(os.fspath(raw_dir)))
        if is_reparse_or_symlink(raw_dir) or _any_reparse_component(dir_abs):
            raise InputError("recovery directory cannot be or traverse a symbolic link or reparse point")
        scratch_path: Path | None = None
        if args.scratch is not None:
            raw_scratch = Path(args.scratch).expanduser()
            scratch_path = Path(os.path.abspath(os.fspath(raw_scratch)))
        summary = recover_run_orphans(
            dir_abs,
            report_parent=dir_abs,
            run_id=args.run_id,
            scratch_path=scratch_path,
        )
        sys.stdout.buffer.write((json.dumps(summary, sort_keys=True) + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()
        return 0

    if args.command == "validate":
        manifest = load_json_file(args.manifest)
        _output(summarize_validation_manifest(manifest, args.commit))
        return 0

    if args.command == "compare":
        left = load_json_file(args.left)
        right = load_json_file(args.right)
        _output(compare_prediction_reports(left, right))
        return 0

    if args.command == "compare-audit":
        baseline_raw = load_json_file(args.baseline)
        candidate_raw = load_json_file(args.candidate)
        baseline = validate_v02_report(baseline_raw, imported=True)
        candidate = validate_v02_report(candidate_raw, imported=True)
        _output(compare_audit_reports(baseline, candidate))
        return 0

    if args.command == "report":
        data = load_json_file(args.input)
        if args.format == "markdown":
            value: bytes | str = render_markdown(data, imported=True)
        else:
            validated = validate_report_document(
                data,
                allowed_kinds=("analysis_report", "refinement_plan", "unified_audit_report"),
                imported=True,
            )
            value = to_json_bytes(validated)
        _output(value)
        return 0

    raise InputError("unknown command")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command in {"audit", "analyze", "critique", "refine"}:
            with audit_wall_guard() as deadline:
                return _run(args, deadline)
        return _run(args)
    except AiHumanifierError as exc:
        sys.stderr.buffer.write(f"aihumanifier: {exc}\n".encode("utf-8", errors="replace"))
        sys.stderr.buffer.flush()
        return 2
    except OSError as exc:
        sys.stderr.buffer.write(f"aihumanifier: local I/O failed ({type(exc).__name__})\n".encode("utf-8", errors="replace"))
        sys.stderr.buffer.flush()
        return 2
    except (json.JSONDecodeError, UnicodeError, RecursionError) as exc:
        sys.stderr.buffer.write(f"aihumanifier: invalid input ({type(exc).__name__})\n".encode("utf-8", errors="replace"))
        sys.stderr.buffer.flush()
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
