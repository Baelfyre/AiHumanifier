# @codebase_provenance_JEO
"""Strict structural and exact-rational semantic validation and Markdown rendering for v0.2 reports."""

from __future__ import annotations

import copy
import re
from typing import Any

from .errors import InputError
from .js_rules import load_catalog
from .scoring import load_rubric, score_from_units
from .security import has_secret_indicator, safe_repo_path

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_REQUIRED_TOP_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "tool_version",
        "catalog_version",
        "catalog_sha256",
        "rubric_version",
        "rubric_sha256",
        "profile_id",
        "provenance",
        "snapshot_id",
        "deterministic_result_id",
        "source",
        "scope",
        "inventory",
        "coverage",
        "observations",
        "groups",
        "assessment",
        "maintainability_pattern_clusters",
        "proposals",
        "validation",
        "limitations",
    }
)
_OPTIONAL_TOP_KEYS = frozenset({"asbe"})

_VALID_DISPOSITIONS = frozenset(
    {
        "confirmed",
        "duplicate",
        "disputed",
        "inconclusive",
        "justified_exception",
        "not_assessed",
        "advisory",
    }
)
_VALID_SEVERITIES = frozenset({"informational", "minor", "moderate", "major", "critical"})
_VALID_PROVENANCE = frozenset({"local_verified_audit", "unverified_import"})


def _scan_strings_safe(value: Any, label: str = "report") -> None:
    stack: list[Any] = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _CONTROL_RE.search(cur):
                raise InputError(f"{label} contains forbidden control characters")
            if has_secret_indicator(cur.encode("utf-8", errors="replace")):
                raise InputError(f"{label} contains a blocked secret indicator")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)


def _req_str(obj: dict[str, Any], key: str, label: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val:
        raise InputError(f"{label}.{key} must be a non-empty string")
    return val


def _req_int(obj: dict[str, Any], key: str, label: str, *, min_value: int = 0) -> int:
    val = obj.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val < min_value:
        raise InputError(f"{label}.{key} must be an integer >= {min_value}")
    return val


def validate_v02_report(
    data: dict[str, Any],
    *,
    imported: bool = False,
) -> dict[str, Any]:
    """Structurally and semantically validate a v0.2 unified audit report."""
    if not isinstance(data, dict):
        raise InputError("v0.2 report must be a JSON object")
    keys = set(data.keys())
    missing = _REQUIRED_TOP_KEYS - keys
    extra = keys - (_REQUIRED_TOP_KEYS | _OPTIONAL_TOP_KEYS)
    if missing or extra:
        raise InputError(
            f"v0.2 report keys mismatch (missing={sorted(missing)}, extra={sorted(extra)})"
        )

    _scan_strings_safe(data, "v0.2 report")

    if data["schema_version"] != "0.2":
        raise InputError("schema_version must be '0.2'")
    if data["kind"] != "unified_audit_report":
        raise InputError("kind must be 'unified_audit_report'")

    rubric = load_rubric()
    catalog = load_catalog()
    rules_by_id = catalog["_rules_by_id"]
    dim_by_family: dict[str, str] = rubric["primary_dimension_by_family"]
    sev_units_map: dict[str, int] = rubric["severity_units"]
    dim_ids = [d["id"] for d in rubric["dimensions"]]

    if data["catalog_version"] != catalog["catalog_version"]:
        raise InputError("unsupported catalog_version in v0.2 report")
    if data["rubric_version"] != rubric["rubric_version"]:
        raise InputError("unsupported rubric_version in v0.2 report")
    if data["profile_id"] != rubric["profile_id"]:
        raise InputError("unsupported profile_id in v0.2 report")
    if data["provenance"] not in _VALID_PROVENANCE:
        raise InputError("invalid provenance value in v0.2 report")

    for hex_field in ("catalog_sha256", "rubric_sha256", "snapshot_id", "deterministic_result_id"):
        val = _req_str(data, hex_field, "report")
        if not _HEX64_RE.match(val):
            raise InputError(f"report.{hex_field} must be a 64-char lowercase hex digest")

    source = data["source"]
    if not isinstance(source, dict):
        raise InputError("report.source must be an object")
    commit = _req_str(source, "source_commit", "source")
    tree = _req_str(source, "source_tree", "source")
    if not _COMMIT_RE.match(commit) or not _COMMIT_RE.match(tree):
        raise InputError("source commit/tree must be valid Git hex IDs")
    _req_str(source, "repository_name", "source")
    if source.get("assessment_mode") not in {"deterministic_only", "deterministic_plus_contextual"}:
        raise InputError("source.assessment_mode is invalid")

    inventory = data["inventory"]
    if not isinstance(inventory, dict) or not isinstance(inventory.get("files"), list):
        raise InputError("report.inventory.files must be a list")
    inv_paths: set[str] = set()
    for idx, frec in enumerate(inventory["files"]):
        if not isinstance(frec, dict):
            raise InputError(f"inventory.files[{idx}] must be an object")
        path = _req_str(frec, "path", f"inventory.files[{idx}]")
        if not safe_repo_path(path):
            raise InputError(f"inventory.files[{idx}].path is unsafe")
        inv_paths.add(path)
        _req_int(frec, "eligible_sloc", f"inventory.files[{idx}]", min_value=0)

    observations = data["observations"]
    if not isinstance(observations, list):
        raise InputError("report.observations must be a list")
    obs_by_id: dict[str, dict[str, Any]] = {}
    for idx, obs in enumerate(observations):
        if not isinstance(obs, dict):
            raise InputError(f"observations[{idx}] must be an object")
        oid = _req_str(obs, "observation_id", f"observations[{idx}]")
        if oid in obs_by_id:
            raise InputError(f"duplicate observation_id '{oid}'")
        rid = _req_str(obs, "rule_id", f"observations[{idx}]")
        if rid not in rules_by_id:
            raise InputError(f"unknown rule_id '{rid}' in observations[{idx}]")
        path = _req_str(obs, "path", f"observations[{idx}]")
        if not safe_repo_path(path):
            raise InputError(f"unsafe path in observations[{idx}]")
        sb = _req_int(obs, "start_byte", f"observations[{idx}]", min_value=0)
        eb = _req_int(obs, "end_byte", f"observations[{idx}]", min_value=1)
        if sb >= eb:
            raise InputError(f"invalid byte span in observations[{idx}]")
        sl = _req_int(obs, "start_line", f"observations[{idx}]", min_value=1)
        el = _req_int(obs, "end_line", f"observations[{idx}]", min_value=1)
        if sl > el:
            raise InputError(f"invalid line span in observations[{idx}]")
        fam = _req_str(obs, "ucqt_family", f"observations[{idx}]")
        dim = _req_str(obs, "primary_dimension", f"observations[{idx}]")
        if fam not in dim_by_family or dim_by_family[fam] != dim:
            raise InputError(f"invalid family/dimension mapping in observations[{idx}]")
        if obs.get("severity") not in _VALID_SEVERITIES:
            raise InputError(f"invalid severity in observations[{idx}]")
        obs_by_id[oid] = obs

    groups = data["groups"]
    if not isinstance(groups, list):
        raise InputError("report.groups must be a list")
    assessment = data["assessment"]
    if not isinstance(assessment, dict):
        raise InputError("report.assessment must be an object")
    scoring_policy = assessment.get("scoring_policy")
    if scoring_policy not in {"verified_only", "attested_review"}:
        raise InputError("assessment.scoring_policy is invalid")

    group_ids: set[str] = set()
    charged_obs_ids: set[str] = set()
    recomputed_units: dict[str, int] = {d: 0 for d in dim_ids}
    recomputed_critical = False
    recomputed_disputes = False

    for idx, grp in enumerate(groups):
        if not isinstance(grp, dict):
            raise InputError(f"groups[{idx}] must be an object")
        gid = _req_str(grp, "group_id", f"groups[{idx}]")
        if gid in group_ids:
            raise InputError(f"duplicate group_id '{gid}'")
        group_ids.add(gid)

        disp = grp.get("disposition")
        if disp not in _VALID_DISPOSITIONS:
            raise InputError(f"invalid disposition in groups[{idx}]")
        fam = _req_str(grp, "ucqt_family", f"groups[{idx}]")
        dim = _req_str(grp, "primary_dimension", f"groups[{idx}]")
        if fam not in dim_by_family or dim_by_family[fam] != dim:
            raise InputError(f"invalid family/dimension in groups[{idx}]")
        sev = grp.get("severity")
        if sev not in _VALID_SEVERITIES:
            raise InputError(f"invalid severity in groups[{idx}]")
        prid = _req_str(grp, "primary_rule_id", f"groups[{idx}]")
        if prid not in rules_by_id:
            raise InputError(f"unknown primary_rule_id '{prid}' in groups[{idx}]")

        oids = grp.get("member_observation_ids")
        if not isinstance(oids, list) or not oids:
            raise InputError(f"groups[{idx}].member_observation_ids must be a non-empty list")
        for oid in oids:
            if oid not in obs_by_id:
                raise InputError(f"groups[{idx}] references unknown observation_id '{oid}'")
            if disp == "confirmed":
                if oid in charged_obs_ids:
                    raise InputError(f"observation '{oid}' is charged in multiple confirmed groups")
                charged_obs_ids.add(oid)

        units = int(sev_units_map[sev])
        basis = grp.get("confirmation_basis", "")
        if disp == "confirmed":
            if basis == "reviewer_attested":
                if scoring_policy == "attested_review":
                    recomputed_units[dim] += units
                    if sev == "critical":
                        recomputed_critical = True
            else:
                recomputed_units[dim] += units
                if sev == "critical":
                    recomputed_critical = True
        elif disp == "disputed":
            recomputed_disputes = True

    claimed_units = assessment.get("confirmed_units_by_dimension")
    if not isinstance(claimed_units, dict):
        raise InputError("assessment.confirmed_units_by_dimension must be an object")
    for dim in dim_ids:
        if claimed_units.get(dim) != recomputed_units[dim]:
            raise InputError(
                f"forged or mismatched confirmed_units_by_dimension for '{dim}': "
                f"expected {recomputed_units[dim]}, got {claimed_units.get(dim)}"
            )

    if bool(assessment.get("critical_override")) != recomputed_critical:
        raise InputError("assessment.critical_override does not match confirmed critical groups")

    eligible_sloc = assessment.get("eligible_sloc")
    if eligible_sloc is not None and (not isinstance(eligible_sloc, int) or isinstance(eligible_sloc, bool) or eligible_sloc < 0):
        raise InputError("assessment.eligible_sloc must be a non-negative integer or null")

    coverage = data["coverage"]
    if not isinstance(coverage, dict):
        raise InputError("report.coverage must be an object")
    fully_assessed = bool(coverage.get("fully_assessed", False))
    inc_dims = set(coverage.get("incomplete_dimensions", []) or [])
    empty_scope = len(inv_paths) == 0 and eligible_sloc == 0

    recomputed = score_from_units(
        eligible_sloc,
        recomputed_units,
        critical_override=recomputed_critical,
        fully_assessed=fully_assessed,
        has_disputes=recomputed_disputes,
        empty_scope=empty_scope,
        incomplete_dimensions=inc_dims,
        rubric=rubric,
    )

    if assessment.get("total_penalty") != recomputed["total_penalty"]:
        raise InputError(
            f"forged or mismatched total_penalty: expected {recomputed['total_penalty']}, "
            f"got {assessment.get('total_penalty')}"
        )
    if assessment.get("classification") != recomputed["classification"]:
        raise InputError(
            f"forged or mismatched classification: expected {recomputed['classification']}, "
            f"got {assessment.get('classification')}"
        )
    if assessment.get("dimensions") != recomputed["dimensions"]:
        raise InputError("forged or mismatched dimension penalties")

    proposals = data["proposals"]
    if not isinstance(proposals, list):
        raise InputError("report.proposals must be a list")
    valid_actions = set(catalog["action_codes"])
    for idx, prop in enumerate(proposals):
        if not isinstance(prop, dict):
            raise InputError(f"proposals[{idx}] must be an object")
        if prop.get("execution_authorized") is not False:
            raise InputError(f"proposals[{idx}].execution_authorized must be false")
        if prop.get("action_code") not in valid_actions:
            raise InputError(f"proposals[{idx}].action_code is not registered in catalog")
        gids = prop.get("group_ids")
        if not isinstance(gids, list) or not gids or any(g not in group_ids for g in gids):
            raise InputError(f"proposals[{idx}].group_ids references unknown group")
        anchors = prop.get("affected_anchors")
        if not isinstance(anchors, list) or not anchors:
            raise InputError(f"proposals[{idx}].affected_anchors must be a non-empty list")
        for anc in anchors:
            if not isinstance(anc, dict) or not safe_repo_path(str(anc.get("path", ""))):
                raise InputError(f"proposals[{idx}] contains unsafe anchor path")

    out = copy.deepcopy(data)
    if imported:
        out["provenance"] = "unverified_import"
    return out


def _md_escape(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").replace("`", "\\`")


def render_v02_markdown(report: dict[str, Any], *, imported: bool = False) -> str:
    """Validate and render a sanitized Markdown summary for a v0.2 unified audit report."""
    validated = validate_v02_report(report, imported=imported)
    src = validated["source"]
    assess = validated["assessment"]
    cov = validated["coverage"]
    groups = validated["groups"]
    proposals = validated["proposals"]
    clusters = validated["maintainability_pattern_clusters"]
    limitations = validated["limitations"]

    lines: list[str] = [
        "# AiHumanifier Unified Code Review Report (v0.2)",
        "",
        f"- **Repository**: `{_md_escape(src['repository_name'])}`",
        f"- **Commit**: `{_md_escape(src['source_commit'])}`",
        f"- **Profile / Rubric / Catalog**: `{_md_escape(validated['profile_id'])}` / `{_md_escape(validated['rubric_version'])}` / `{_md_escape(validated['catalog_version'])}`",
        f"- **Provenance**: `{_md_escape(validated['provenance'])}`",
        f"- **Assessment Status**: `{_md_escape(assess['status'])}` (policy: `{_md_escape(assess['scoring_policy'])}`)",
        f"- **UCQI Penalty**: `{_md_escape(assess['total_penalty'])}` (Classification: `{_md_escape(assess['classification'])}`, Critical Override: `{assess['critical_override']}`)",
        f"- **Eligible SLOC**: `{_md_escape(assess['eligible_sloc'])}` (AST parsed bytes: `{cov['ast_parsed_bytes']}` / `{cov['total_selected_bytes']}`)",
        "",
        "## Dimension Penalties",
        "",
        "| Dimension | Confirmed Units | Penalty |",
        "| --- | ---: | ---: |",
    ]
    dim_details = assess.get("dimensions") or {}
    dim_units = assess.get("confirmed_units_by_dimension") or {}
    for dim_id in sorted(dim_units.keys()):
        dinfo = dim_details.get(dim_id, {})
        pen = dinfo.get("penalty", "null") if isinstance(dinfo, dict) else "null"
        lines.append(f"| `{_md_escape(dim_id)}` | {dim_units[dim_id]} | `{_md_escape(pen)}` |")

    lines.extend(["", "## Finding Groups", ""])
    if not groups:
        lines.append("No finding groups recorded in the assessed scope.")
    else:
        lines.extend(
            [
                "| Group ID | Rule | Family | Severity | Disposition | Basis |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for grp in groups:
            lines.append(
                f"| `{_md_escape(grp['group_id'])}` | `{_md_escape(grp['primary_rule_id'])}` "
                f"| `{_md_escape(grp['ucqt_family'])}` | `{_md_escape(grp['severity'])}` "
                f"| `{_md_escape(grp['disposition'])}` | `{_md_escape(grp['confirmation_basis'])}` |"
            )

    lines.extend(["", "## Revision Proposals (Non-Mutating)", ""])
    if not proposals:
        lines.append("No revision proposals generated.")
    else:
        for prop in proposals:
            anchors_str = ", ".join(
                f"`{_md_escape(a['path'])}:{a['start_line']}-{a['end_line']}`"
                for a in prop["affected_anchors"]
            )
            lines.append(
                f"- **`{_md_escape(prop['proposal_id'])}`** (`{_md_escape(prop['priority'])}`, "
                f"`{_md_escape(prop['action_code'])}`, `execution_authorized: false`): "
                f"{_md_escape(prop['summary'])} Anchors: {anchors_str}."
            )

    if clusters:
        lines.extend(
            [
                "",
                "## Maintainability Pattern Clusters (Non-Scoring, Non-Authorship)",
                "",
            ]
        )
        for cl in clusters:
            lines.append(
                f"- `{_md_escape(cl['cluster_id'])}`: `{_md_escape(cl.get('label', cl.get('pattern', 'cluster')))}` "
                f"(groups: {', '.join(_md_escape(g) for g in cl['group_ids'])}, score_contribution: 0)"
            )

    lines.extend(["", "## Limitations", ""])
    for lim in limitations:
        lines.append(f"- {_md_escape(lim)}")
    lines.append("")
    return "\n".join(lines)
