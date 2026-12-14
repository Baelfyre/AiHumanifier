# @codebase_provenance_JEO
"""Local CLI. All source analysis is read-only and bound to a commit ID."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from .analyzer import analyze_inventory, refinement_plan
from .authorization import validate_request
from .security import AUDIT_TIMEOUT_SECONDS, audit_wall_guard, check_deadline, empty_run_scratch, recover_run_orphans
from .comparison import compare_prediction_reports
from .contracts import AnalysisReport
from .detectors import detector_status
from .errors import AiHumanifierError, InputError
from .inventory import inventory_git
from .reporting import load_json_file, render_markdown, to_json_bytes, validate_report_document, write_report_file
from .validation import summarize_validation_manifest


def _analysis_report(args: argparse.Namespace, request: dict, deadline: float) -> AnalysisReport:
    inventory = inventory_git(
        args.root,
        args.commit,
        mode=args.mode,
        sample_count=args.sample_count,
        allowed_roots=args.allowed_root,
        authorization=request,
        deadline=deadline,
    )
    scope = validate_request(request, args.root, args.commit)
    with empty_run_scratch(scope.scratch):
        report = analyze_inventory(inventory, include_asbe=args.asbe, deadline=deadline)
    if "synthetic_render_qualification" in request:
        if not args.asbe or args.command not in {"audit", "analyze"} or report.asbe is None:
            raise InputError("synthetic context qualification requires audit/analyze with --asbe")
        from .context_qualification import qualify_context
        report.asbe["context_qualification"] = qualify_context(inventory, request, args.root, args.commit, deadline=deadline)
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


def _output(
    value: Any,
    args: argparse.Namespace,
    repository: str | None = None,
    *,
    deadline: float | None = None,
    run_id: str | None = None,
) -> None:
    if args.output:
        destination = Path(args.output).expanduser().resolve(strict=False)
        if repository is not None:
            root = Path(repository).expanduser().resolve(strict=True)
            if destination == root or root in destination.parents:
                raise InputError("reports must be written outside the analyzed repository")
        if isinstance(value, bytes):
            content = value
        elif isinstance(value, str):
            content = value.encode("utf-8")
        else:
            content = to_json_bytes(value)
        check_deadline(deadline)
        write_report_file(destination, content, overwrite=args.overwrite, run_id=run_id)
        if repository is None:
            print(destination)
        else:
            print("Local sanitized report written")
        return
    if isinstance(value, bytes):
        sys.stdout.buffer.write(value)
    elif isinstance(value, str):
        sys.stdout.write(value)
        if not value.endswith("\n"):
            sys.stdout.write("\n")
    else:
        sys.stdout.buffer.write(to_json_bytes(value))


def _analysis_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--request", required=True, help="explicit v1.2 synthetic audit authorization JSON")
    parser.add_argument("--root", required=True, help="local Git worktree root")
    parser.add_argument("--commit", required=True, help="full commit object ID, not a branch or tag")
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
    recover = commands.add_parser("recover", help="recover run-owned orphan temp files and empty scratch")
    recover.add_argument("--request", required=True, help="explicit v1.2 synthetic audit authorization JSON")
    recover.add_argument("--root", required=True, help="local Git worktree root")
    recover.add_argument("--commit", required=True, help="full commit object ID, not a branch or tag")
    return parser


def _run(args: argparse.Namespace) -> int:
    if args.command in {"audit", "analyze", "critique", "refine"}:
        deadline = time.monotonic() + AUDIT_TIMEOUT_SECONDS
        request = load_json_file(args.request, max_bytes=65536)
        scope = validate_request(request, args.root, args.commit)
        if args.output is not None and Path(args.output) != scope.report_path:
            raise InputError("output does not match authorized report destination")
        args.output = str(scope.report_path)
        report = _analysis_report(args, request, deadline)
        if args.command == "refine":
            result = refinement_plan(report)
        elif args.command == "critique":
            result = render_markdown(report)
        else:
            result = report.to_dict()
        if validate_request(request, args.root, args.commit) != scope:
            raise InputError("authorized scope changed before report publication")
        _output(result, args, args.root, deadline=deadline, run_id=scope.scope_id[:16])
        return 0

    if args.command == "recover":
        request = load_json_file(args.request, max_bytes=65536)
        scope = validate_request(request, args.root, args.commit, allow_existing_scratch=True)
        summary = recover_run_orphans(
            scope.workspace,
            report_parent=scope.report_path.parent,
            run_id=scope.scope_id[:16],
            scratch_path=scope.scratch,
        )
        print(json.dumps(summary, sort_keys=True))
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
            with audit_wall_guard():
                return _run(args)
        return _run(args)
    except AiHumanifierError as exc:
        print(f"aihumanifier: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"aihumanifier: local I/O failed ({type(exc).__name__})", file=sys.stderr)
        return 2
    except (json.JSONDecodeError, UnicodeError, RecursionError) as exc:
        print(f"aihumanifier: invalid input ({type(exc).__name__})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

