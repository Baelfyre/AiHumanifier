# Reference register

Retrieved or checked on 2026-12-11. A repository branch is mutable; the commit or release below is the reviewed source identity. No source code, rules, prompts, datasets, checkpoints, or paper text are copied into AiHumanifier.

## Qualified for bounded reference or optional dependency

| ID | Source identity | Revision / version | License evidence | Applicability and disposition | Risks / result |
| --- | --- | --- | --- | --- | --- |
| RW-01 | [Code Humanizer](https://github.com/LeonardNJU/code-humanizer) | Commit `8ffe07b2f1301f4285c9ccaed387bd203ff6ef4c` | MIT `LICENSE` fetched at that commit | `reference_only`; used for general evidence/severity/exception workflow concepts. Rule IDs, wording, rationale, and implementation are independently authored. | Source also markets AI-slop reduction; AiHumanifier excludes detector evasion, authorship concealment, and score-directed rewriting. |
| RW-02 | [Tree-sitter core](https://github.com/tree-sitter/tree-sitter) | Tag `v0.27.0`, commit `6070dbfefd326bd735e5683eb128cc1b57dad0c0` | MIT `LICENSE` verified at tag | Optional syntax parser support. | Source release is pinned; host runtime tests are required. |
| RW-03 | [Python Tree-sitter bindings](https://github.com/tree-sitter/py-tree-sitter) | Tag `v0.27.0`, commit `79cb0b8e43cf12a9cdbd6613956176d1695020a2`; PyPI `tree-sitter==0.27.0` | MIT `LICENSE` verified at tag | Optional `syntax` extra; Python 3.12 Windows and Linux wheel listings were checked. | PyPI files had no provenance attestations. `uv.lock` hashes artifacts. Only local Windows runtime is exercised here; Linux runtime remains `NEEDS_VERIFICATION`. |
| RW-04 | [Tree-sitter JavaScript grammar](https://github.com/tree-sitter/tree-sitter-javascript) | Tag `v0.25.0`, commit `44c892e0be055ac465d5eeddae6d3e194424e7de`; PyPI `tree-sitter-javascript==0.25.0` | MIT `LICENSE` and `pyproject.toml` verified at tag | Optional `syntax` extra for `.js`, `.cjs`, and `.mjs`. Python 3.12 Windows parser tests pass against the separately pinned 0.27 binding. | Its published `core` extra constrains `tree-sitter~=0.24`; AiHumanifier does not select that extra. PyPI files had no provenance attestations; `uv.lock` hashes artifacts. Linux runtime remains `NEEDS_VERIFICATION`. |
| RW-05 | [REFINE: Evidence-Guided Code Refactoring](https://arxiv.org/abs/2608.23611v1) | arXiv `2608.23611v1`, 2026-08-21 | No software license or code reuse permission assumed | `reference_only`; informs a high-level evidence, planning, validation, and residual-risk workflow. | Study evaluates Java files. Findings are not generalized to JavaScript; no performance metrics are claimed. |
| MCP-01 | [Official MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) | Release `v2.3.0`, commit `2118f14f8a19bc158d8a1cf90af58d85d187f849` | MIT `LICENSE` verified at the release | Optional `mcp` extra; local stdio only, shared engine, read-only tools. Python 3.12 Windows handshake and read-only audit tests pass. | SDK transitive runtime dependency versions and metadata licenses are listed in `docs/third-party-notices.md`. No HTTP endpoint or host configuration change. Linux runtime remains `NEEDS_VERIFICATION`. |
| MCP-02 | [httpx2-jsfetch](https://pypi.org/project/httpx2-jsfetch/1.0/) | `1.0`; package is a conditional dependency of `httpx2==2.18.1` when `sys_platform == 'emscripten'` | BSD-3-Clause release metadata on PyPI | Lock-only conditional dependency of the approved MCP stack; not installed on Windows. | Not executed or runtime-tested here. Its wheel and sdist hashes are in `uv.lock`; PyPI package metadata identifies its Pyodide/Emscripten scope. |
| BUILD-01 | [Hatchling 1.29.0](https://pypi.org/project/hatchling/1.29.0/) | `1.29.0` | MIT metadata for the pinned release | Build-time only. | Exact version pinned and included in `uv.lock`; the local wheel and sdist build is an acceptance gate. |

## Not adopted; qualification pending

The following references remain leads only. Their current exact source revision, applicable license, attribution conditions, and security posture were not independently qualified in this implementation pass. They are not installed, copied, cited for substantive claims, or adopted as behavior.

| ID | Packet-listed source | Disposition |
| --- | --- | --- |
| RW-06 | [Humanify](https://github.com/jehna/humanify) | `reference_only_unverified`; no code or transformation reused |
| RW-07 | [No More Slop](https://github.com/hellozheat/no-more-slop) | `reference_only_unverified`; no rules or prompts reused |
| RW-08 | [Humanizer](https://github.com/blader/humanizer) | `reference_only_unverified`; natural-language patterns are not evidence of source-code authorship |
| RW-09 | [QuillBot AI Humanizer](https://quillbot.com/ai-humanizer) | `rejected_for_implementation`; commercial service, no code/content/API reuse or submission of private code |
| RW-10 | [ast-grep](https://github.com/ast-grep/ast-grep) | `reference_only_unverified`; no dependency |
| RW-11 | [jscodeshift](https://github.com/meta/jscodeshift) | `reference_only_unverified`; no Node runtime or codemod dependency |
| RW-12 | [ESLint](https://eslint.org/) | `reference_only_unverified`; no plugin/config execution |
| RW-13 | [OpenRewrite](https://github.com/openrewrite/rewrite) | `reference_only_unverified`; no JVM dependency or recipes reused |
| RW-14 | [Can LLMs Refactor Their Own Smelly Code?](https://www.mdpi.com/2076-3417/16/15/7733) | `reference_only_unverified`; no metrics or claims relied on |
| RW-15 | [RefAgent](https://arxiv.org/abs/2511.03153) | `reference_only_unverified`; no code or multi-agent dependency |
| RW-16 | [Code for Machines, Not Just Humans](https://arxiv.org/abs/2601.02200) | `reference_only_unverified`; no claims or results relied on |

## Detector references

| ID | Source | Status |
| --- | --- | --- |
| DET-01 | [DroidDetect-Base](https://huggingface.co/project-droid/DroidDetect-Base) at packet revision `88c3fcef361f7d3d814771bca3c7ca80625ce735` | `unavailable`; pinned artifact hash is recorded as expected only. Architecture, checkpoint, base-model license, label mapping, pooling, and inference behavior require revalidation. |
| DET-02 | [Pancode](https://huggingface.co/tiagozip/pancode) at packet revision `3b06c7ce975918017676d9cd76ccdaf45d31c19f` | `unavailable`; no checkpoint loaded. Verify artifact hash, license, normalization, minimum text length, labels, and threshold semantics before an adapter. |
| DET-03 | [Codect](https://github.com/BennettSchwartz/Codect) at packet revision `7d75f7c560539e75fec4569ecc0f4725bd65077a` | `unavailable`; archived GPL-3.0 status and current provenance require review; no source or executable adopted. |

## Adoption policy

Every optional dependency must remain exact-pinned and separately inventoried. Re-run parser behavior, Windows/Linux compatibility, wheel hash, and license checks when versions change. Unverified sources remain non-adopted. No private research report or target-project identifier is part of this register.

