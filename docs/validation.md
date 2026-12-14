# Validation contract

The CLI does not execute commands from a repository or a validation manifest. It summarizes evidence that a trusted host has already collected and binds that evidence to a full candidate commit ID.

## Candidate checks

### Supported runtime: Qualified offline Linux Docker container

Windows is the host environment for candidate storage, manifest hash verification, and container invocation. Native Windows execution of `audit`, `analyze`, `critique`, `refine`, `recover`, or `inventory_git` is not supported and fails closed (because inventory requires Linux cgroup v2 memory/swap enforcement, POSIX UID/mode checks, `SIGALRM` wall-guard timers, and `/usr/bin/git`).

All audit and synthetic regression checks must run inside a disposable container instantiated from the qualified offline Linux Docker image (`sha256:56b5006da7a63d8add716fc0ec97a016a6486d5308b57c4263628a879a841b55`, `linux/amd64`) and removed after the run (`--rm` or explicit removal).

Mandatory host-enforced container confinement flags:
- `--network none` (disable all network interfaces)
- `--read-only` (read-only container root filesystem)
- `-v <candidate>:/candidate:ro` (read-only candidate mount)
- `--user 10001:10001` (unprivileged non-root UID/GID)
- `--memory 536870912` (`512m` hard memory limit)
- `--memory-swap 536870912` (`512m`, zero swap)
- `--cap-drop ALL` (drop all Linux capabilities)
- `--security-opt no-new-privileges:true` (prevent privilege escalation)
- `--cpus 2` (CPU quota)
- `--pids-limit 64` (process/thread limit)
- `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m` (disposable, bounded, non-suid/non-dev/non-exec tmpfs)

Reconciliation with in-process enforcement:
- `require_qualified_memory_boundary()` verifies Linux cgroup v2 `memory.max <= 536870912` and `memory.swap.max == 0`.
- `validate_repository_ownership()` and `recover_run_orphans()` verify POSIX `geteuid()` ownership, `0700` directory modes, and directory-descriptor-relative traversal.
- `audit_wall_guard()` enforces the 300 s `SIGALRM` wall timer, and `inventory_git()` invokes `/usr/bin/git` with hooks/`core.fsmonitor` disabled.
- Network isolation, read-only root/candidate mounts, capability dropping, `no-new-privileges`, CPU quota, PIDs limit, and disposable `tmpfs` are enforced by the host Docker runtime and must be verified via `docker inspect` / live runtime probes.

```bash
docker run --rm \
  --network none --read-only \
  -v <candidate>:/candidate:ro \
  --user 10001:10001 \
  --memory 536870912 --memory-swap 536870912 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --cpus 2 --pids-limit 64 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m \
  -e PYTHONPATH=/candidate/src:/candidate:/opt/aihumanifier-parser \
  sha256:56b5006da7a63d8add716fc0ec97a016a6486d5308b57c4263628a879a841b55 \
  python3 -m unittest discover -s /candidate/tests -t /candidate -v
PYTHONPATH=/candidate/src python3 -m aihumanifier --help
PYTHONPATH=/candidate/src python3 -m aihumanifier audit --help
PYTHONPATH=/candidate/src python3 -m aihumanifier analyze --help
PYTHONPATH=/candidate/src python3 -m aihumanifier refine --help
PYTHONPATH=/candidate/src python3 -m aihumanifier recover --help
```

### Windows host pre/post integrity check

```powershell
Get-FileHash -Algorithm SHA256 .\pyproject.toml
```

The unit and integration fixtures are synthetic and offline. They cover deterministic inventory, exclusions, invalid inputs, scoped authorization, ownership validation, `.git` confinement, bounded scratch cleanup, bounded external orphan recovery, resource budgets, closed-schema report sanitization, ASBE UTF-8 coverage, bounded dependency context, estimated vs exact token counts, parser absence and error recovery, detector-independent plans, validation manifests, packaging discovery, and (when `mcp` extra is installed) a local MCP stdio handshake.

Qualified offline Linux Docker execution is the sole supported runtime for this candidate; native Windows audit execution is unsupported. Optional parser and MCP checks are reported as skipped when their extras are absent. Mock or unavailable detector adapters do not count as model smoke tests.

Acceptance requires exact candidate identity, unchanged target worktree fingerprints, passing applicable tests, explicit skipped checks, dependency and license inventory, docs/example review, and independent governance findings. No test result is a merge, release, deployment, security, accessibility, or authorship approval.

