# Third-party notices and dependency status

The implementation is independently authored. No third-party source code, prompts, rules, model weights, or datasets are vendored.

Optional runtime and build dependencies are pinned in [`pyproject.toml`](../pyproject.toml) and [`uv.lock`](../uv.lock). The base CLI and library require only the Python 3.12+ standard library.

| Package | Version | Use | Reported license | Status |
| --- | --- | --- | --- | --- |
| `tree-sitter` | `0.27.0` | Optional `[syntax]` JavaScript parser binding | MIT | Optional extra; Python 3.12+ native tests pass |
| `tree-sitter-javascript` | `0.25.0` | Optional `[syntax]` JavaScript grammar | MIT | Optional extra; Python 3.12+ native tests pass |
| `hatchling` | `1.29.0` | Build backend (`[dependency-groups].build`) | MIT | Build-time only |
| `packaging` | `26.4` | Build dependency | Apache-2.0 OR BSD-2-Clause | Build-time only |
| `pathspec` | `1.1.1` | Build dependency | MPL-2.0 | Build-time only |
| `pluggy` | `1.7.0` | Build dependency | MIT | Build-time only |
| `trove-classifiers` | `2026.9.21.13` | Build dependency | Apache-2.0 | Build-time only |

AiHumanifier source code is licensed under the MIT License (see [`LICENSE`](../LICENSE)). The prior optional `mcp` extra and its transitive dependency tree were removed in the Task 85 native simplification. Retain applicable license texts and notices for packages actually redistributed. Optional parser and build dependencies are not bundled in the verified development wheel or skill archive. Software licensing does not establish brand-asset rights. For proposed public distribution, apply the proportionate owner-led checks in [Brand asset provenance](asset-provenance.md) and the approval boundaries in [Governance review status](governance-review-status.md). Separate independent clearance is not a blanket requirement; unresolved material risks must be addressed or affected assets omitted. Private personal-use testing is not public redistribution approval.
