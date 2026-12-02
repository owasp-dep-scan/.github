# blint memory safety: corpus, gates and release

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/297 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | [blint-memsafe.corpus.json](blint-memsafe.corpus.json), all tiers |

## Why

A memory-safety detector is only as trustworthy as the measurement behind it. The research found that published binary analysers are often evaluated on ground truth with known errors (Arbiter found 190 Juliet cases whose labels were wrong), with dangerous-function reports counted as defects, or on a few hand-picked real programs. These plans set a precision bar ([decisions/0006](decisions/0006-blint-memsafe-precision-first.md)) and need the measurement to hold it: labelled binaries for every format and architecture blint claims, a scorer that maps findings in stripped binaries back to source lines, gates in CI, and hand-read samples of findings on real binaries.

The corpus that feeds this was built for these plans and is described in [the overview](blint-memsafe-overview.md#corpus) and in [blint-memsafe.corpus.json](blint-memsafe.corpus.json). Two properties of it matter for every gate. Its labels are carried to machine addresses through each build's own line table, including inlined calls, and a label the optimiser removed is marked absent rather than counted as missed. And a scorer self-test (a perfect detector built from the truth itself must score 100% recall and precision, and one finding per negative line must be counted as a negative-control hit) passes on every build.

## Scope

The corpus inside blint's tests and as a published artifact, the scorer, the CI gates, precision review on real binaries, budgets on large binaries, documentation, the contract dep-scan reads, and the release.

## Deliverables

### D1. The corpus and scorer in blint

Add a small tier-1 subset to blint's tests: the `src/binary` fixtures and the C fixtures their rules need, for x86-64, AArch64, ARM32 and i386 (ELF), x86-64 PE, arm64 Mach-O and wasm32, at `-O0` and `-O2`, stripped and unstripped, with their truth files, under `tests/data/memory-safety/` (a few MB, as the existing `tests/data/elf-memory-safety/` is), plus the sources and the build script so anyone can rebuild them. Add the scorer as `tests/scripts/memsafe_score.py`, with its self-test, and a `pytest` marker for corpus tests.

Publish the full corpus (tiers 1, 1m, 1l, 2 and 3, the zig and GCC builds; not the Apple SDK and NDK builds until their terms are checked) as a versioned OCI artifact on GHCR with ORAS, and record each version's digest in [blint-memsafe.corpus.json](blint-memsafe.corpus.json). CI pulls it by digest; it is never cached with `actions/cache`.

Done when `pytest -m memsafe_corpus` runs the scorer self-test and the subset on every CI platform, including Windows, when the artifact can be pulled and verified by digest, and when the corpus README in the artifact says how to rebuild every tier.

### D2. CI gates and baselines

Run blint with `--memory-safety` over the corpus in CI and compare with a committed baseline per rule, format, architecture, optimisation level and stripped or not: labels found, labels missed, findings, negative-control hits, and functions not assessed. A pull request fails on any negative-control hit, on a fall in a default-on rule's precision below 90%, and on a fall in recall or a rise in not-assessed functions beyond what its description explains. The full corpus runs nightly and on release branches; the subset runs on every pull request. The baseline is updated only in the pull request that explains the change, in the style of the existing callgraph KPI baseline (`tests/scripts/callgraph_kpi_baseline.py`).

Done when the gate job runs on pull requests and nightly, a deliberately broken detector (a test-only rule that fires on every `memcpy`) fails it on the negative controls, and the baseline file documents every field.

### D3. Precision review on real binaries

Run the enabled rules over the precision arms (tier 4: Debian packages with their debug symbols for amd64, arm64, armhf, riscv64 and ppc64el, Alpine musl packages, Homebrew bottles, Windows releases with PDBs, Android native libraries) and read the findings by hand: every finding when there are fewer than 50 per rule, otherwise a random sample of 50 per rule and architecture, recorded with the binary, address, verdict and a one-line reason. Publish the sample size and the result with each release. A rule below 90% correct on its sample is disabled by default until fixed; each wrong finding becomes an issue with its binary and address.

Done when every rule that ships enabled has a reviewed sample on at least three architectures and two formats, and the review file is part of the release notes.

### D4. Budgets and output size on large binaries

Check that the per-function and per-binary budgets bound the work on large real binaries (for example a full `libLLVM`, Chromium's or Firefox's main library, `dyld`, a large Go and a large Rust binary from the precision arms) without timing runs: a test asserts that analysis of each stops within its budget and that the functions it did not reach are recorded as not assessed. Check that `--memory-safety` writes its findings and coverage to their own file and does not grow the metadata JSON.

Done when each large binary finishes with a complete coverage record, and when the metadata JSON of a corpus binary is the same size with and without `--memory-safety`.

### D5. Documentation, dep-scan contract and release

Write `docs/MEMORY_SAFETY.md`: what blint analyses on which formats and architectures, every rule with its CWE, confidence, default and measured precision and recall, every fact with its evidence, what "not assessed" means, the SARIF mapping, budgets, and how to read a trace. Update `docs/API.md` and `docs/METADATA.md`, and `AGENTS.md` with the memory-safety playbooks.

Agree the contract dep-scan reads for its hardening posture and correlation work ([dep-scan#617](https://github.com/owasp-dep-scan/dep-scan/issues/617), [dep-scan#618](https://github.com/owasp-dep-scan/dep-scan/issues/618)): the facts and their field names, the finding fields, the fingerprint, the coverage record, and the `blint.api` calls, documented with a JSON Schema in the repository. Release blint 4.2.0 with these features, through the existing release process (PyPI, Homebrew and the container images).

Done when every sentence of the documentation has been checked against the code, the schema validates the output of every corpus binary, dep-scan's memory-safety plan can name the fields it reads, and 4.2.0 is published.

## Risks and open questions

- Juliet's labels have known errors. The Juliet tier excludes the cases listed in the SARD 1.3.1 errata and the Frama-C SATE VI patches, and any further disagreement found during review is checked by hand and recorded in the corpus, not worked around in a detector.
- Hand review costs maintainer and agent time. The sample sizes above are the minimum that makes a 90% claim meaningful; the review files make it repeatable.
