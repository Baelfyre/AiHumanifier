# Related work

AiHumanifier uses a small number of external sources as bounded design references. It does not copy executable code, prompts, rule wording, datasets, or research reports.

| Source | Use | Boundary |
| --- | --- | --- |
| [Code Humanizer](https://github.com/LeonardNJU/code-humanizer/tree/8ffe07b2f1301f4285c9ccaed387bd203ff6ef4c) | Reference for evidence-bearing quality categories, justified exceptions, and test-gated review | MIT license verified at the pinned commit. The AiHumanifier rules are separately named and written; detector evasion and blanket style rules are excluded. |
| [Tree-sitter](https://github.com/tree-sitter/tree-sitter/tree/v0.27.0) and [Python bindings](https://github.com/tree-sitter/py-tree-sitter/tree/v0.27.0) | Optional syntax-aware analysis | Separate MIT-licensed core, binding, and JavaScript grammar; optional only. Parser absence and errors remain explicit. |
| [REFINE](https://arxiv.org/abs/2608.23611v1) | High-level evidence-to-finding-to-plan-to-validation workflow | The paper studies Java files. Its reported outcomes are not transferred to JavaScript. No code or text is reused. |

Other packet-listed references remain reference-only or unverified until a concrete need exists. They are not dependencies and do not authorize code, content, or license reuse. See the detailed status table in [`reference-register.md`](reference-register.md).

