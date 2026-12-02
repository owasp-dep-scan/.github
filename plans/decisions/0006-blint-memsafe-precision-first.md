# 0006. Precision first for binary memory-safety findings

Status: proposed, 2026-12-02. Plans: [blint-memsafe-overview.md](../blint-memsafe-overview.md), [blint-memsafe-detectors.md](../blint-memsafe-detectors.md), [blint-memsafe-evaluation.md](../blint-memsafe-evaluation.md).

## Context

Published binary memory-safety detectors report many more wrong findings than right ones on real code: an 82.8% false-positive rate for angr's buffer-overlap detector on CGC, around 50% precision for cwe_checker on Juliet CWE-121, and a third to a half of sampled alerts for the best firmware taint tools. A linter that people run on every binary in a container image, and whose output dep-scan turns into findings and policy gates, cannot work at those rates. blint's existing rules already prefer exact evidence: its `AGENTS.md` says false positives in SBOM output are harder to review than missed low-confidence hints.

## Decision

1. **Facts before findings.** Facts about a binary (mitigations, their per-function coverage, build records, languages) are reported separately from defect findings, are never counted as defects, and never raise a finding's confidence by themselves.
2. **A finding states what the machine code proves.** Each finding names the function and instruction, the rule, the CWE, a confidence (`high`, `medium`, `low`), and a trace of the instructions that establish it (where the buffer comes from, where its extent comes from, where the length comes from, the call or store that overflows). A finding without a trace is not reported.
3. **No decisions from names.** A function's behaviour comes from imports and symbols that name library functions, from API summaries keyed by those names and their platform, from inferred function summaries and from debug information. A rule never fires because an analysed function is called `free_buffer` or `bad`.
4. **Default-on only at 90% precision.** A rule is enabled by default only when, on the corpus gates in [blint-memsafe-evaluation.md](../blint-memsafe-evaluation.md), its precision is at least 90% on every architecture and optimisation level it claims, stripped and unstripped, and a hand-read sample of its findings on real binaries is at least 90% correct. Otherwise it ships disabled, and its rule metadata says why.
5. **Negative controls are hard failures.** A finding on a negative control fails the change.
6. **Not assessed is not clean.** Anything the analysis could not do (an unknown architecture, a function without a usable CFG, a decoder disagreement, an exhausted budget) is recorded per function with its reason, and summarised per binary. No architecture falls back to another architecture's model.
7. **Dangerous-API reports are counted apart.** A report that a binary calls `gets` or `strcpy` is a review, not a memory-safety defect, unless the trace proves an overflow, and it is excluded from detector precision, which is the accounting mistake that distorted earlier comparisons.

## Consequences

Recall will be modest at first, and the documentation says so with the measured numbers. Some well-known defect shapes (loop-carried overflows, overflows through several helpers) wait until the value domain and function summaries can prove them. dep-scan can trust a `high` blint finding enough to use it in policy gates, and can show facts without confusing them with defects.
