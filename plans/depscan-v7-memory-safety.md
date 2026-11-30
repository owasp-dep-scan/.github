# dep-scan v7: memory safety

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/dep-scan/issues/570 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | `depscan-v7.corpus.json` (C and C++ memory-safety fixtures with negative controls) |

## Why

Memory-safety defects (out-of-bounds writes, use after free, integer overflows that size an allocation) are still the largest class of exploited vulnerabilities in native code, and most of them are in code that never gets a CVE before it is exploited. A dependency scanner that only reports known advisories says nothing about them, even though they sit in the same C and C++ libraries it reports on, in native extensions of Python, Node.js and Ruby packages, in cgo and `-sys` crates, and in every binary a container ships.

atom 4.0 and chen 4.0 ship `atom memory-safety`, which checks C and C++ code for 37 rules in the bounds, integer and conversion, allocation-state, null, escape, format-string, initialisation, invalidation, TOCTOU, division, shift, pointer and overlap families (rule ids `MS-BOUND-001` to `MS-OVERLAP-001`, each with a CWE and a default confidence). It writes JSON or SARIF with a flow for each finding, and can use the EDG front end through edga with a fallback to CDT. Memory-safety findings for Rust (rusi), Go (golem) and Kotlin and JVM native boundaries (kosi) are planned in cdxgen-plugins-bin with a shared finding contract. blint already checks binaries for the hardening that limits what a memory-safety bug can do. dep-scan v7 brings these together, ranks them by whether untrusted input can reach them, and connects them to the advisories it already reports.

## Scope

Running and ingesting memory-safety analysis for C and C++ source, for native code inside dependencies, and from the cdxgen plugins; binary hardening posture; correlation with advisories; and a corpus gate. dep-scan does not add memory-safety rules; rules belong in chen and the plugins.

## Approach

cdxgen does not run `atom memory-safety`, by design, so dep-scan calls atom directly, with an argument list built in code, under `ATOM_TIMEOUT`, when `--checks memory-safety` is on and the project has C or C++ sources. Up to atom 4.0.3 the command refuses an atom built by another command, so it needs its own atom file. From atom 4.0.4, `--reuse-atom` accepts an atom that any command of 4.0.4 or later built, adds the data-flow layer and runs the memory-safety passes over it, through a copy that leaves the original file unchanged ([atom#430](https://github.com/AppThreat/atom/pull/430)). dep-scan reuses a C or C++ atom file from the same scan when the atom that built it is 4.0.4 or later, and builds a separate one otherwise; the scan manifest records which path ran. edga is used when `depscan doctor` finds it (atom's container images include it). A compilation database makes results much better; dep-scan finds an existing `compile_commands.json`, can export one from CMake when the user allows a configure step, and otherwise uses atom's `--auto-defines`.

The scanned project is untrusted, so the argument list always includes `--no-build-tools` and never `--project-config`, which would read an `atom.json` from the project. dep-scan passes `--parse-report` and turns every file atom left out or only partly read into a not-assessed coverage entry for that file, so a project atom could not parse is never reported as free of defects. It passes the scan's BOM with `--bom-file`, so atom marks vendored directories (`cdx:vendored:path`) as external and attribution starts from atom's own view of the tree, and `--external-paths` when the user names more vendored paths. In-house allocation and copy wrappers are declared in a `memory-apis.json` file that the user points to from `depscan.toml`; dep-scan passes it with `--memory-api-config` and records its digest in the scan manifest. Library profiles (glib, the Linux kernel, PostgreSQL, APR, nginx, CPython and PHP) are chosen with `--memory-api-profiles`, added in atom 4.0.3: dep-scan passes `auto`, which selects profiles per translation unit from the headers it includes, unless `depscan.toml` names profiles or `none`, and records the profiles atom reports following in the manifest. `--auto-defines` changes what is analysed, so the manifest records the defines atom chose. From atom 4.0.4, `--parse-report` also writes a `units` section with the settings each translation unit was given, which dep-scan keeps in the manifest beside the coverage entries ([atom#416](https://github.com/AppThreat/atom/issues/416)). `--c-build-contexts all` analyses every build context of a file the compilation database compiles more than once ([atom#417](https://github.com/AppThreat/atom/issues/417)); it multiplies the cost, so dep-scan leaves the default (`first`) and lets `depscan.toml` choose `all`. dep-scan never passes `--include-system-headers`.

## Deliverables

### D1. C and C++ memory-safety scan

Tracked in [dep-scan#613](https://github.com/owasp-dep-scan/dep-scan/issues/613).

Run `atom memory-safety -l c|cpp --format json` (and SARIF for pass-through) with `--c-frontend edg-fallback` when edga is present, `--compile-commands` when a compilation database exists, and `--min-confidence medium` by default (configurable). Map each finding into a `memory-safety` finding: rule id, CWE, confidence, severity, message, and the flow as an evidence path. Attribute each file to a component: files under vendored paths that cdxgen marks (`cdx:vendored:path`, `cdx:cmake:sourceDir`) belong to that component's purl, everything else to the application. A timeout or a file atom could not parse makes the affected files not assessed. Done when the C and C++ fixtures in the corpus produce their labelled findings at the default confidence, the negative controls produce none, and a vendored library's findings carry its purl.

Findings in system or toolchain headers belong to neither the application nor a component. From atom 4.0.4 the command drops findings located outside the analysed directory unless `--include-system-headers` is given ([chen#337](https://github.com/AppThreat/chen/issues/337)), and prints paths inside the input relative to it. With an older atom, such findings are kept with a `toolchain` attribution and left out of the application's counts and gates. From atom 4.0.4, findings from the instances of one C++ template that agree on every printed field are printed once with an `instances` list naming each instance's template arguments ([atom#415](https://github.com/AppThreat/atom/issues/415)); dep-scan maps that to one finding with several instances and does not group findings itself.

atom 4.0.4 findings also carry `function`, `purl` (only when a located BOM component owns the file) and a line-free `fingerprint`, which SARIF repeats under `partialFingerprints` as `atom/memorySafety/v1` ([atom#413](https://github.com/AppThreat/atom/issues/413)); the finding and callsites record schemas are published in atom's `specification/schemas`. dep-scan validates atom's JSON against the published schema, uses atom's `purl` when it is present and its own attribution otherwise, and keeps atom's fingerprint as evidence beside dep-scan's `dsf1` fingerprint. The fingerprint recipe is atom's own until [cdxgen-plugins-bin#171](https://github.com/cdxgen/cdxgen-plugins-bin/issues/171) defines a shared one, so baselines match on `dsf1`.

D1 also covers the fixtures from the former D7: a small C and C++ fixture set whose licences allow redistribution, with labelled findings and negative controls, and a test in which any finding on a negative control fails.

### D2. Native code inside dependencies

Tracked in [dep-scan#614](https://github.com/owasp-dep-scan/dep-scan/issues/614).

Many packages carry C or C++ sources: Python sdists and wheels with extension modules, node-gyp packages in `node_modules`, Ruby gems with native extensions, Rust `-sys` crates and Go modules with cgo. With `--checks memory-safety` and `--memory-safety-deps`, find those sources in installed dependency trees (cdxgen's occurrences and the package manager's install location tell where), run D1 on each package directory with a per-package time budget, and attribute findings to the package purl. Done when a fixture project that installs a package with a known memory-safety defect in its C extension reports it against that package, and the per-package budget is recorded when it cuts a run short.

### D3. Unsafe boundary inventory

Tracked in [dep-scan#615](https://github.com/owasp-dep-scan/dep-scan/issues/615).

golem, rusi and kosi already report where code leaves memory-safe territory: Go `unsafe` and `native-interop` signals and cgo, Rust `unsafe-code` and `native-interop`, and kosi's JNI, JNA and foreign-function boundaries. cdxgen writes them as `cdx:golem:*`, `cdx:rusi:*` and `cdx:kosi:*` properties today. Report a per-component inventory of these boundaries (count, kinds and locations) as informational `memory-safety` findings, so users can see which dependencies carry unsafe code before full findings exist. golem in plugins-bin 4.4.0 classifies cgo's pointer check per call site and adds the `cgo-pointer-check-untyped`, `cgo-unpinned-reachable`, `cgocheck-disabled` and `cgocheck2-enabled` categories with per-argument `cgo.callSites[]` records (schema v7, [cdxgen-plugins-bin#237](https://github.com/cdxgen/cdxgen-plugins-bin/pull/237)); the inventory carries these with golem's confidence (`textual` or `high`). cdxgen 13.9 runs golem with `CGO_ENABLED=0` unless `evinse --golem-cgo` is given, so a package's `#cgo` directives cannot run the C compiler ([cdxgen#4851](https://github.com/cdxgen/cdxgen/pull/4851)). dep-scan never passes `--golem-cgo` for an untrusted project, which leaves `cgo-unpinned-reachable` (compiled mode only) not assessed with that reason. Done when the Go, Rust and Kotlin test projects show their unsafe boundaries per component, and the inventory can be filtered out by policy.

### D4. Rust, Go and Kotlin memory-safety findings (Horizon Next)

Tracked in [dep-scan#616](https://github.com/owasp-dep-scan/dep-scan/issues/616), which is off the v7.0.0 milestone until its upstream work ships.

Once rusi, golem and kosi produce memory-safety findings ([cdxgen-plugins-bin#170](https://github.com/cdxgen/cdxgen-plugins-bin/issues/170)) and cdxgen maps them to `cdx:<tool>:memorySafety:*` properties and a SARIF file beside the BOM ([cdxgen#4777](https://github.com/cdxgen/cdxgen/issues/4777)), read the raw findings (`memory_safety_findings` from rusi, `memorySafetyFindings` from golem and kosi) through the adapters, using the contract's fingerprints. Done when each plugin's golden findings from plugins-bin appear as dep-scan findings with their rule ids (`RUSI-MS-*`, `GOLEM-MS-*`, `KOSI-MS-*`) and fingerprints.

### D5. Binary hardening posture

Tracked in [dep-scan#617](https://github.com/owasp-dep-scan/dep-scan/issues/617).

Report blint's hardening checks as `binary-hardening` findings for every binary dep-scan analyses: PIE, NX, RELRO, stack canaries, FORTIFY, RPATH, writable and executable segments, Windows ASLR, DEP and CFG, Mach-O hardened runtime, and on Android BTI, PAC, MTE and 16 KB pages. Feed the same facts into the Barrier axis of [depscan-v7-exploitability.md](depscan-v7-exploitability.md), so a memory-safety advisory in a hardened binary is distinguished from one in an unhardened binary. blint 4.1.0 adds sanitizer, CFI, CET, FORTIFY and stack-clash facts for every ELF ([blint#273](https://github.com/owasp-dep-scan/blint/issues/273)), and D5 reports them too. Done when the `gobintests.yml` binaries and a Windows test binary show hardening findings, and the Barrier axis cites them.

### D6. Correlation with advisories and reachability

Tracked in [dep-scan#618](https://github.com/owasp-dep-scan/dep-scan/issues/618).

Connect memory-safety findings to the rest of the report in two directions. When an advisory's CWE is a memory-safety class and a memory-safety finding sits in the affected component (or the affected function when vdb's `affected_symbols` names it), mark the advisory's Presence as corroborated and link the finding. When a memory-safety finding in first-party code is on a path from an entry point (atom reachables and the exposure data from the exploitability plan), raise its grade; when no entry point reaches it, say so. Done when a fixture with a vulnerable vendored function called from a request handler ranks above the same defect in unreachable code, and the explanation shows both the finding and the path.

### D7. Fingerprints and corpus gate

Merged on 2026-11-20 ([dep-scan#619](https://github.com/owasp-dep-scan/dep-scan/issues/619) closed). The C and C++ fixtures and negative controls moved to D1, and the CI gate to [depscan-v7-quality-release.md](depscan-v7-quality-release.md) D2. The finding fingerprint (`dsf1`, [dep-scan#664](https://github.com/owasp-dep-scan/dep-scan/pull/664)) already leaves out line numbers, so no separate memory-safety fingerprint is needed. [atom#413](https://github.com/AppThreat/atom/issues/413) stays an upstream link for D1.

## Upstream work that changes this plan

These issues were opened after the plan was written. Each one changes what dep-scan receives from atom or the plugins, so the deliverable it names is checked against the issue's state before it starts.

| Upstream | What changes | Affects |
| --- | --- | --- |
| [chen#328](https://github.com/AppThreat/chen/issues/328), tasks [chen#320](https://github.com/AppThreat/chen/issues/320) to [chen#327](https://github.com/AppThreat/chen/issues/327) (in atom 4.0.3) | allocation styles: scope cleanup, regions owned by a pool, reference counting and header-prefixed allocator families, with fewer false allocation-state findings | D1 mapping, quality D2 floors |
| [chen#325](https://github.com/AppThreat/chen/issues/325) (in atom 4.0.3) | library profiles selected by the headers a file includes, chosen with `--memory-api-profiles` | D1: pass `auto` or the profiles `depscan.toml` names, and record the profiles atom followed |
| [atom#414](https://github.com/AppThreat/atom/issues/414) (in atom 4.0.3) | allocation-style documentation and the precision and recall measurement (68.49% recall and 90.91% precision at medium on atom's corpus) | quality D2 corpus floors start from atom's published numbers |
| [chen#337](https://github.com/AppThreat/chen/issues/337) (closed, ships in atom 4.0.4) | findings outside the analysed directory dropped unless `--include-system-headers` is given | D1 attribution |
| [chen#335](https://github.com/AppThreat/chen/issues/335), [atom#416](https://github.com/AppThreat/atom/issues/416), [atom#417](https://github.com/AppThreat/atom/issues/417) (closed, ship in atom 4.0.4) | C and C++ front-end contexts: template identity, toolchains, per-unit settings in the parse report and `--c-build-contexts` | D1 (how the compilation database and toolchain reach atom, and what the manifest records) |
| [atom#415](https://github.com/AppThreat/atom/issues/415) (closed, ships in atom 4.0.4) | findings and slice entries grouped by template instance, with an `instances` list | D1 |
| [atom#413](https://github.com/AppThreat/atom/issues/413) (closed, ships in atom 4.0.4) | function, purl and a line-free fingerprint per finding, published schemas, and `--reuse-atom` on an atom any command built | D1: schema check, purl and fingerprint, and one atom build instead of two |
| [cdxgen-plugins-bin#171](https://github.com/cdxgen/cdxgen-plugins-bin/issues/171) | the shared finding contract, SARIF golden files and the scorer for rusi, golem and kosi | D4 adapters; quality D2 reuses the scorer instead of writing a second one |
| [cdxgen-plugins-bin#173](https://github.com/cdxgen/cdxgen-plugins-bin/issues/173), [#179](https://github.com/cdxgen/cdxgen-plugins-bin/issues/179), [#185](https://github.com/cdxgen/cdxgen-plugins-bin/issues/185) | the first memory-safety findings and SARIF from rusi, golem and kosi | D4 can start when any one of them is released |

## Risks and open questions

- The low-confidence rules (null dereference, integer length overflow, leaks) are noisy on large trees. The default stays at medium; users who want more choose it.
- A second atom build doubles the analysis cost for C and C++ projects. atom 4.0.4 removes it through `--reuse-atom`, but only for an atom that 4.0.4 or later built, so the saving reaches dep-scan once the atom that cdxgen bundles is 4.0.4 or later; until then dep-scan builds twice.
- New rule families in chen change the number of findings between atom releases. The scan manifest records the atom and chen versions, and baselines compare fingerprints, so an upgrade shows as new findings with the producer version that found them rather than as a regression.
- D2 depends on installed dependency trees. A scan without installs reports native dependencies as not assessed rather than clean.

## Outcome

Filled in when the work ends.
