# AiHumanifier local review skill

> Canonical plugin skill definition: [`skills/aihumanifier/SKILL.md`](skills/aihumanifier/SKILL.md).

## Purpose

Use AiHumanifier natively to collect local, reproducible, read-only evidence about JavaScript readability and maintainability. It runs directly via Python 3.12+ and local Git on Windows or POSIX with no Docker, MCP, secondary Codex session, host launcher, or Kaos governance dependency. It analyzes committed `.js`, `.cjs`, and `.mjs` blobs at a pinned commit and produces sanitized reports, opt-in ASBE segmentation (`--asbe`), and human-reviewed refinement proposals. It does not determine authorship or optimize edits against detector scores.

## Required boundaries

- Work against `HEAD` resolved to its exact commit object or an explicit full 40- or 64-character commit ID. Branch names, tags, and moving revision expressions passed to `--commit` are rejected.
- Reads committed Git objects with hooks, replace objects, and `core.fsmonitor` disabled, rejecting symlinks, Windows reparse points, redirected `.git` metadata, and unsafe Git config directives. Never checks out, executes, or modifies the target repository.
- OS/IDE filesystem access is not proof of license, copyright permission, or external disclosure rights. AiHumanifier adds no network transport or inference call; note that model-hosted IDE environments may transmit conversation context under their own policy.
- Enforces 1 MiB/file, 20 MiB cumulative source budget, 4 MiB output report limit, bounded Git subprocess output/timeout guards, 300 s cooperative audit timeout (`ITIMER_REAL` additionally on POSIX main thread), and best-effort 512 MiB in-process RSS budget checking (OS cgroups are not enforced natively on Windows).
- Reports emit sanitized UTF-8 JSON or Markdown to stdout only on both Windows and POSIX, omitting raw source text by default, blocking secret indicators and forbidden source keys, and escaping Markdown/HTML syntax. Direct report file writing (`write_report_file`) is removed: passing legacy `--output` or `--overwrite` fails closed with exit code `2` and an explicit stdout-only error before any path resolution or filesystem write. Users who want a saved file must explicitly redirect stdout in their shell or save through their IDE/editor workflow; AiHumanifier never creates report files automatically (distinct from incidental Python `__pycache__` files unless run with `-B` / `PYTHONDONTWRITEBYTECODE=1`).
- `aihumanifier recover` is non-destructive on all platforms: it emits explicit manual cleanup instructions (`MANUAL_CLEANUP_REQUIRED`) without deleting, renaming, traversing, or enumerating abandoned files.
- Never use detector scores or labels to guide edits or evade detectors; treat every finding and plan as a prompt for human review.

## Native commands

```bash
aihumanifier audit --root <repository> [--commit <full-sha>] [--asbe]
aihumanifier analyze --root <repository> --mode sampled --sample-count 50
aihumanifier critique --root <repository>
aihumanifier refine --root <repository>
aihumanifier report <saved-report.json> --format markdown
aihumanifier compare <left.json> <right.json>
aihumanifier validate <manifest.json> --commit <full-sha>
aihumanifier recover --dir <workspace> --run-id <hex-id> [--scratch <path>]
```

Run `aihumanifier --help` and `aihumanifier <command> --help` for full options. Dependencies are pinned in `pyproject.toml` and `uv.lock`.


## P14 Unified Review (`--schema-version 0.2`)

- Use `--schema-version 0.2` on `audit`, `analyze`, `critique`, or `refine` to emit UCQT/UCQI unified reports with root-cause correlation and non-mutating proposals (`execution_authorized: false`).
- Pass optional contextual packets exclusively via stdin with `--contextual-input -` and `--trust-policy verified_only|attested_review` (default `verified_only`). Direct file paths are rejected before any filesystem access.
- Invoking hosts must supply finite UTF-8 JSON (at most 4 MiB), close stdin (EOF), and enforce a caller-level process wall timeout. On Windows, cooperative audit deadlines cannot interrupt a blocked stdin read if the caller leaves stdin open.
- Compare two validated v0.2 reports under fixed paired baseline exposure with `aihumanifier compare-audit <baseline.json> <candidate.json>`.

```python
import subprocess

result = subprocess.run(
    ["aihumanifier", "audit", "--root", "/path/to/repo", "--schema-version", "0.2", "--contextual-input", "-"],
    input=packet_json_text,
    text=True,
    capture_output=True,
    timeout=60,
    check=False,
)
```
