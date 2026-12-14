# Third-party notices and dependency status

The implementation is independently authored. No third-party source code, prompts, rules, model weights, or datasets are vendored.

Optional direct dependencies are exactly pinned in `pyproject.toml` and `uv.lock`:

| Package | Use | License evidence | Status |
| --- | --- | --- | --- |
| `tree-sitter` | Optional JavaScript parser binding | MIT at the pinned upstream tag | Optional extra; Python 3.12 Windows tests passed |
| `tree-sitter-javascript` | Optional JavaScript grammar | MIT at the pinned upstream tag | Optional extra; Python 3.12 Windows compatibility tests passed |
| `mcp` | Optional local stdio adapter | MIT at the pinned upstream release | Optional extra; Python 3.12 Windows handshake passed; no network transport is exposed |
| `hatchling` | Build backend | MIT | Build-time only |

## Resolved package and license inventory

The table below is the complete third-party set resolved for the Python 3.12 Windows candidate with the `build` group and both optional extras enabled, plus the platform-conditional lock entries. Versions are exact and `uv.lock` records artifact hashes. License labels were read from each installed distribution's `METADATA` fields (`License-Expression`, `License`, or the OSI classifier when needed); the Emscripten-only entry was checked against its pinned PyPI release metadata. A metadata label is not a substitute for retaining the full upstream notice when redistribution is considered.

| Package | Version | Reported license | Role |
| --- | --- | --- | --- |
| `annotated-types` | `0.8.0` | MIT | MCP dependency |
| `anyio` | `4.16.0` | MIT | MCP dependency |
| `attrs` | `26.1.0` | MIT | MCP dependency |
| `cffi` | `2.1.1` | MIT-0 | MCP dependency |
| `click` | `8.5.1` | BSD-3-Clause | MCP dependency |
| `cryptography` | `51.0.1` | Apache-2.0 OR BSD-3-Clause | MCP dependency |
| `h11` | `0.16.0` | MIT | MCP dependency |
| `httpcore2` | `2.18.1` | BSD-3-Clause | MCP dependency |
| `httpx2` | `2.18.1` | BSD-3-Clause | MCP dependency |
| `httpx2-jsfetch` | `1.0` | BSD-3-Clause | MCP dependency for Emscripten only; locked but not installed on Windows |
| `idna` | `3.22` | BSD-3-Clause | MCP dependency |
| `jsonschema` | `4.26.0` | MIT | MCP dependency |
| `jsonschema-specifications` | `2025.9.1` | MIT | MCP dependency |
| `mcp` | `2.3.0` | MIT | Optional local stdio adapter |
| `mcp-types` | `2.3.0` | MIT | MCP dependency |
| `opentelemetry-api` | `1.46.1` | Apache-2.0 | MCP dependency |
| `packaging` | `26.4` | Apache-2.0 OR BSD-2-Clause | Build dependency |
| `pathspec` | `1.1.1` | Mozilla Public License 2.0 (MPL-2.0) | Build dependency |
| `pluggy` | `1.7.0` | MIT | Build dependency |
| `pycparser` | `3.12` | BSD-3-Clause | MCP dependency |
| `pydantic` | `2.14.4` | MIT | MCP dependency |
| `pydantic-core` | `2.50.5` | MIT | MCP dependency |
| `PyJWT` | `2.15.1` | MIT | MCP dependency |
| `python-multipart` | `0.0.34` | Apache-2.0 | MCP dependency |
| `pywin32` | `312` | PSF | MCP dependency, Windows-specific |
| `referencing` | `0.37.0` | MIT | MCP dependency |
| `rpds-py` | `2026.9.1` | MIT | MCP dependency |
| `sse-starlette` | `3.7.1` | BSD-3-Clause | MCP dependency |
| `starlette` | `1.10.0` | BSD-3-Clause | MCP dependency |
| `tree-sitter` | `0.27.0` | MIT License | Optional syntax parser |
| `tree-sitter-javascript` | `0.25.0` | MIT | Optional JavaScript grammar |
| `trove-classifiers` | `2026.9.21.13` | Apache Software License (Apache-2.0) | Build dependency |
| `truststore` | `0.10.5` | MIT | MCP dependency |
| `typing-extensions` | `4.16.0` | PSF-2.0 | MCP dependency |
| `typing-inspection` | `0.4.5` | MIT | MCP dependency |
| `uvicorn` | `0.56.0` | BSD-3-Clause | MCP dependency |
| `hatchling` | `1.29.0` | MIT | Pinned build backend |

AiHumanifier source code is licensed under the MIT License (see [`LICENSE`](../LICENSE)). This inventory does not alter third-party license obligations: `pathspec` uses MPL-2.0 as a build-only dependency and is not copied into the application; record its notice if the build environment is redistributed. Before redistributing any artifact, retain applicable full license texts and notices from all resolved packages, then have the owner and independent reviewer recheck the exact release lock and its platform-specific packages.

