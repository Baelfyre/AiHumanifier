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
from .contracts import AnalysisReport
from .detectors import detector_status
from .errors import AiHumanifierError, InputError
from .inventory import inventory_git, resolve_head_commit
from .reporting import load_json_file, render_markdown, to_json_bytes, validate_report_document, write_report_file
from .security import (
    AUDIT_TIMEOUT_SECONDS,
    _any_reparse_component,
    audit_wall_guard,
    check_deadline,
    is_reparse_or_symlink,
    recover_run_orphans,
)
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


def _analysis_report(args: argparse.Namespace, commit_id: str, deadline: float) -> tuple[AnalysisReport, str]:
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
    scope = build_audit_scope(
        args.root,
        inventory.source_commit,
        include_paths=args.include,
        exclude_paths=args.exclude,
    )
    report = analyze_inventory(inventory, include_asbe=args.asbe, deadline=deadline)
    check_deadline(deadline)
    return (
        AnalysisReport(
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
        ),
        scope.scope_id[:16],
    )


def _output(
    value: Any,
    args: argparse.Namespace,
    repository: str | None = None,
    *,
    deadline: float | None = None,
    run_id: str | None = None,
    source_commit: str | None = None,
    findings_count: int | None = None,
) -> None:
    if args.output:
        raw_dest = Path(args.output).expanduser()
        if is_reparse_or_symlink(raw_dest) or is_reparse_or_symlink(raw_dest.parent):
            raise InputError("report destination cannot be a symbolic link or reparse point")
        destination = raw_dest.resolve(strict=False)
        if repository is not None:
            root = Path(repository).expanduser().resolve(strict=True)
            if destination == root or root in destination.parents:
                raise InputError("reports must be written outside the analyzed repository")
        if isinstance(value, bytes):
            content = value
        elif isinstance(value, str):
            content = (value if value.endswith("\n") else value + "\n").encode("utf-8")
        else:
            content = to_json_bytes(value)
        check_deadline(deadline)
        written = write_report_file(destination, content, overwrite=args.overwrite, run_id=run_id)
        receipt: dict[str, Any] = {
            "status": "ok",
            "output_path": os.fspath(written),
        }
        if source_commit is not None:
            receipt["source_commit"] = source_commit
        if findings_count is not None:
            receipt["findings_count"] = findings_count
        sys.stdout.buffer.write((json.dumps(receipt, sort_keys=True) + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()
        return
    if isinstance(value, bytes):
        sys.stdout.buffer.write(value)
    elif isinstance(value, str):
        text = value if value.endswith("\n") else value + "\n"
        sys.stdout.buffer.write(text.encode("utf-8"))
    else:
        sys.stdout.buffer.write(to_json_bytes(value))
    sys.stdout.buffer.flush()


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
    parser.add_argument("--output", help="optional report file outside the analyzed repository")
    parser.add_argument("--overwrite", action="store_true", help="replace an existing report file")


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
    validate.add_argument("--output")
    validate.add_argument("--overwrite", action="store_true")
    compare = commands.add_parser("compare", help="compare matched raw-label prediction reports")
    compare.add_argument("left")
    compare.add_argument("right")
    compare.add_argument("--output")
    compare.add_argument("--overwrite", action="store_true")
    report = commands.add_parser("report", help="render a saved analysis report")
    report.add_argument("input")
    report.add_argument("--format", choices=("json", "markdown"), default="markdown")
    report.add_argument("--output")
    report.add_argument("--overwrite", action="store_true")
    recover = commands.add_parser(
        "recover",
        help="display non-destructive manual cleanup guidance for abandoned run files",
    )
    recover.add_argument("--dir", required=True, help="workspace directory for manual cleanup guidance")
    recover.add_argument("--run-id", required=True, help="16-64 character lowercase hex run identifier")
    recover.add_argument("--scratch", help="optional scratch directory path inside --dir for guidance")
    return parser


def _run(args: argparse.Namespace, deadline: float | None = None) -> int:
    if args.command in {"audit", "analyze", "critique", "refine"}:
        active_deadline = time.monotonic() + AUDIT_TIMEOUT_SECONDS if deadline is None else deadline
        commit_id = _resolve_target_commit(args, active_deadline)
        report, run_id = _analysis_report(args, commit_id, active_deadline)
        if args.command == "refine":
            result: Any = refinement_plan(report)
        elif args.command == "critique":
            result = render_markdown(report)
        else:
            result = report.to_dict()
        _output(
            result,
            args,
            args.root,
            deadline=active_deadline,
            run_id=run_id,
            source_commit=report.source_commit,
            findings_count=len(report.findings),
        )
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
        _output(summarize_validation_manifest(manifest, args.commit), args)
        return 0

    if args.command == "compare":
        left = load_json_file(args.left)
        right = load_json_file(args.right)
        _output(compare_prediction_reports(left, right), args)
        return 0

    if args.command == "report":
        data = load_json_file(args.input)
        if args.format == "markdown":
            rendered = render_markdown(data)
            value: bytes | str = rendered.encode("utf-8") if args.output else rendered
        else:
            validated = validate_report_document(data, allowed_kinds=("analysis_report", "refinement_plan"))
            value = to_json_bytes(validated)
        _output(value, args)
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
