# dep-scan v7 Lodestar (overview)

| | |
| --- | --- |
| Epic | Each plan below has its own epic; this file is the map. All of them are in the [v7.0.0 Lodestar](https://github.com/owasp-dep-scan/dep-scan/milestone/2) milestone. |
| Owner | @prabhu |
| AI use | Auto: implementation agents write each deliverable, a reviewing agent verifies, refactors and opens the pull request, a maintainer approves |
| Corpus | `depscan-v7.corpus.json`, created by [depscan-v7-quality-release.md](depscan-v7-quality-release.md) D1 |

## Why

dep-scan 6.3.2 is a good vulnerability reporter for source projects and container images, with reachability for some languages. Everything around it has moved on, and dep-scan has not followed:

- It pins vulnerability-db 6.7.7, while vdb 7.0.5 has shards, flavors, coverage gaps, staleness signals, an MCP server and more advisories.
- Its container images and standalone binaries install the cdxgen 12.9 line, which uses atom 2.5. cdxgen 13.8 brings atom 4 with callsites for every atom language, `atom memory-safety` for C and C++, introspection, audit rule packs, compliance benchmarks, signing and conversion.
- It pins blint 3.2, while blint 4 analyses Android and iOS apps, Windows drivers and installers, links ELF closures, diffs builds and has a Python API.
- dosai 5, golem, rusi and kosi report exploit chains, attack surfaces, trust zones and witness paths that dep-scan reads only in part, and kosi not at all.

There is a larger gap too. Users ask dep-scan the same question about very different software: what here can be exploited, how sure is that answer, and what should be fixed first. Today it answers only for known vulnerabilities in packages. It says nothing about memory-safety defects in C and C++ code, little about supply-chain risk beyond registry metadata, and little about mobile apps, binaries or firmware. Its answers reach a person through console tables and an HTML report, and reach a coding agent only through files the agent has to parse. It has no subcommands, no suppressions, no policy gate, no SARIF and no MCP server.

v7 closes both gaps. The goal is a security tool that gives one honest, evidence-backed answer for source trees, container images, binaries, mobile apps and firmware, covering known vulnerabilities, memory-safety defects, supply-chain risk and the cryptography the software uses, and that gives the same answer to a person at a terminal, a CI job and a coding agent.

## What v7 is

Three ideas carry the release. Each has a decision record.

**One finding model.** Every analyzer, from vdb matching to `atom memory-safety`, blint reviews and `cdx-audit` rules, produces findings of one shape. Each finding carries its evidence, the producer and version that made it, a stable fingerprint, and a coverage state. "Not assessed" (an analyzer did not run, hit a budget or had no data) is a separate state from "assessed and not found", and no report, VEX statement or policy gate may confuse them. See [decisions/0002](decisions/0002-depscan-v7-one-finding-model.md).

**Delegate what the toolchain already does.** cdxgen owns BOM generation, evidence, audit rules, validation, signing and conversion. vdb owns vulnerability data. atom, the cdxgen plugins, dosai and blint own analysis. dep-scan owns orchestration, matching, exploitability grading, policy, triage and presentation. When a needed capability is missing upstream, the fix goes upstream. See [decisions/0004](decisions/0004-depscan-v7-delegate-to-the-toolchain.md).

**Every capability is reachable by people and agents alike.** The CLI with JSON output is the contract. The Python API, the MCP server, the agent skills and plugins, the HTTP server, the HTML report and the console are views of the same scan directory. A feature is not done until an agent can use it without parsing human text. No LLM runs in the scan path. See [decisions/0003](decisions/0003-depscan-v7-people-and-agents.md).

v7 is a clean break from v6: subcommands, vdb 7 and Python 3.11. See [decisions/0001](decisions/0001-depscan-v7-clean-break.md).

## Where things stand

| Component | dep-scan 6.3.2 uses | Current upstream (2026-12-07) |
| --- | --- | --- |
| vulnerability-db | 6.7.7 | 7.0.8 |
| cdxgen | 12.9.x (`@cyclonedx/cdxgen`), atom 2.5.6 | 13.9.0, with atom 4.0.2, atom-parsetools 2.0.0 and cdxgen-plugins-bin 4.4.0 |
| cdxgen-plugins-bin | through cdxgen 12 | 4.4.0 (golem, rusi, kosi, dosai 5.0.0, trustinspector) |
| atom-tools | ~=0.9.1 | 1.0.5 |
| blint | ~=3.2.3 | 4.1.1 |
| dosai | report schema 4.x and 5.x | 5.0.0, report schema 5.1.0 |
| chen / atom | not called directly | 4.0.8 / 4.0.6 (released 2026-12-06), with `atom memory-safety` (37 rules), library profiles, the atom 4.0.4 finding fields, crypto tags for every language and TypeScript 7.1 syntax; cdxgen 13.9.0 still bundles atom 4.0.2, and cdxgen 13.10.0 is planned to bundle atom 4.0.6 or later ([cdxgen#4998](https://github.com/cdxgen/cdxgen/issues/4998)) |
| edga | not used | 0.4.1 (EDG front end for atom's C and C++ analysis) |
| Python | >=3.10 (end of life since October 2026) | 3.11 to 3.14 supported |

## The plans

| plan | epic | what |
| --- | --- | --- |
| [depscan-v7-foundation.md](depscan-v7-foundation.md) | [dep-scan#565](https://github.com/owasp-dep-scan/dep-scan/issues/565) | open the v7 line; vdb 7, cdxgen 13.8 and atom 4, blint 4; `depscan doctor` |
| [depscan-v7-findings.md](depscan-v7-findings.md) | [dep-scan#566](https://github.com/owasp-dep-scan/dep-scan/issues/566) | finding schema, evidence store, scan pipeline and Python API, scan directory, SARIF, VDR writer |
| [depscan-v7-cli-policy.md](depscan-v7-cli-policy.md) | [dep-scan#567](https://github.com/owasp-dep-scan/dep-scan/issues/567) | subcommands, configuration, policy gates and exit codes, triage decisions, baselines |
| [depscan-v7-exploitability.md](depscan-v7-exploitability.md) | [dep-scan#568](https://github.com/owasp-dep-scan/dep-scan/issues/568) | exploitability axes and rule table, reach from atom 4, analyzer uplifts, exposure |
| [depscan-callsites.md](depscan-callsites.md) | [dep-scan#555](https://github.com/owasp-dep-scan/dep-scan/issues/555) | keep atom's callsites slice (done in dep-scan#669); scoring reachability against labels (dep-scan#553) moved to the exploitability epic |
| [depscan-v7-supply-chain.md](depscan-v7-supply-chain.md) | [dep-scan#569](https://github.com/owasp-dep-scan/dep-scan/issues/569) | audit rule packs, package risk, malware, provenance, CI pipelines, AI supply chain, dependency health and licences |
| [depscan-v7-crypto.md](depscan-v7-crypto.md) | [dep-scan#717](https://github.com/owasp-dep-scan/dep-scan/issues/717) | crypto inventory and CBOM, crypto findings, crypto reachability and exploitability, the `depscan crypto` migration view, migration plans, context and owners, progress, explanations and guide |
| [depscan-v7-memory-safety.md](depscan-v7-memory-safety.md) | [dep-scan#570](https://github.com/owasp-dep-scan/dep-scan/issues/570) | C and C++ memory safety, native code inside packages, unsafe boundaries, Rust/Go/Kotlin findings, binary hardening, correlation with CVEs |
| [depscan-v7-binaries.md](depscan-v7-binaries.md) | [dep-scan#571](https://github.com/owasp-dep-scan/dep-scan/issues/571) | binaries, installers, drivers, container images, presence corroboration, build diffs, firmware |
| [blint-depscan-v7.md](blint-depscan-v7.md) | [blint#270](https://github.com/owasp-dep-scan/blint/issues/270) | what blint must fix or add for dep-scan v7 |
| [blint-uefi-firmware-images.md](blint-uefi-firmware-images.md) | [blint#264](https://github.com/owasp-dep-scan/blint/issues/264) | UEFI firmware images in blint (already planned) |
| [depscan-v7-mobile.md](depscan-v7-mobile.md) | [dep-scan#572](https://github.com/owasp-dep-scan/dep-scan/issues/572) | Android and iOS apps, reachability inside apps |
| [depscan-v7-agents.md](depscan-v7-agents.md) | [dep-scan#573](https://github.com/owasp-dep-scan/dep-scan/issues/573) | agent output contract, MCP server, skills and plugins, remediation plans, evals |
| [depscan-v7-reports-docs.md](depscan-v7-reports-docs.md) | [dep-scan#574](https://github.com/owasp-dep-scan/dep-scan/issues/574) | console, HTML, Markdown and PR summaries, explain and query, CI integrations, documentation |
| [depscan-v7-compliance.md](depscan-v7-compliance.md) | [dep-scan#575](https://github.com/owasp-dep-scan/dep-scan/issues/575) | VEX, CSAF 2.1, CRA and CISA benchmarks, signing, input and output formats |
| [depscan-v7-distribution.md](depscan-v7-distribution.md) | [dep-scan#576](https://github.com/owasp-dep-scan/dep-scan/issues/576) | container images, standalone binaries, offline mode, server mode, dep-scan's own release supply chain |
| [depscan-v7-quality-release.md](depscan-v7-quality-release.md) | [dep-scan#577](https://github.com/owasp-dep-scan/dep-scan/issues/577) | ground-truth corpus, scorer and gates, false-positive backlog, the 7.0.0 release |
| [depscan-analyzers.md](depscan-analyzers.md) | [dep-scan#739](https://github.com/owasp-dep-scan/dep-scan/issues/739) | the analyzer registry, the `isolation` category, findings about assets, configuration evidence, target identity, a `host` target, grading and selectors for every category, audit packs per target ([decision 0008](decisions/0008-depscan-analyzers.md)) |
| [depscan-isolation.md](depscan-isolation.md) | [dep-scan#740](https://github.com/owasp-dep-scan/dep-scan/issues/740) | after 7.0.0: host, container and agent-sandbox escape: workload, image and node facts joined into escape-path findings, graded with the barriers that apply |
| [depscan-hardware-isolation.md](depscan-hardware-isolation.md) | [dep-scan#741](https://github.com/owasp-dep-scan/dep-scan/issues/741) | after 7.0.0: CPU, memory and GPU side channels between tenants: the kernel's verdicts, ECC and GPU modes, GPU sharing, GPU driver advisories, tenancy as configuration |

## Order of work

```
wave 1  foundation D1-D3, D5 ‖ findings D1 ‖ blint D1, D4
wave 2  foundation D4, D6-D8 ‖ findings D2-D4 ‖ cli-policy D1-D2 ‖ agents D1 ‖ distribution D1
wave 3  agents D2-D4 ‖ findings D5-D6 ‖ cli-policy D3-D5 ‖ exploitability ‖ supply-chain
        ‖ memory-safety D1, D3, D5 ‖ binaries D1-D4 ‖ mobile ‖ compliance D1-D5 ‖ reachability scoring (#553)
        ‖ crypto D1, D2, D8
wave 4  agents D5-D7 ‖ reports-docs ‖ quality D1-D3 ‖ distribution D2-D5 ‖ memory-safety D2, D6, D7
        ‖ crypto D3-D7
wave 5  quality D4: release candidates and 7.0.0
next    memory-safety D4 (Rust, Go, Kotlin findings), binaries D5 (firmware),
        agents D8 (chennai handoff)
```

The finding schema (findings D1) and the scan pipeline (findings D3) come first because every later deliverable writes findings into them. The agent output contract (agents D1), the MCP server (agents D2) and the first skills (agents D3, D4) follow the scan directory (findings D4) and the subcommands (cli-policy D1) directly, so agents can use each later deliverable as soon as it lands. Memory-safety D1 needs only the finding schema and `depscan doctor`, so it can start in wave 3 beside them. Work in the same wave can run in parallel. The "next" row depends on upstream releases that are planned but not shipped: memory-safety findings in rusi, golem and kosi (cdxgen/cdxgen-plugins-bin#170, cdxgen/cdxgen#4777), firmware SBOMs in cdxgen 13.9 with romi, and a maintainer decision on chennai. They are off the v7.0.0 milestone with Status Backlog, and the release does not wait for them.

## Horizon and priority

Horizon Now marks work that 7.0.0 needs. Horizon Next marks work that may move to 7.1 if its upstream dependency is late. Priority P0 marks the release-blocking core (foundation, finding model, CLI and policy). P1 marks the capabilities v7 is named for. P2 marks the rest.

## How work is checked

Every deliverable is gated by tests in the repository it lands in. A deliverable that changes what dep-scan reports also runs against the corpus, and its pull request states the before and after numbers for the categories it touches. Scores are never improved by changing the product to fit the scorer: when the scorer is wrong, fix the scorer.

Three properties are checked in review on every pull request, because they are the ones that silently break a security tool:

1. A failure must not look like a clean result. A missing tool, a timeout, a coverage gap or an empty database is reported as not assessed, never as zero findings.
2. A claim needs evidence. A reachability, exploitability or `not_affected` verdict without an evidence path behind it is a bug.
3. Untrusted input stays untrusted. Scanning a repository, image or app must not run its build scripts unless the user asked for it, and server and MCP modes must not widen what a caller can read or execute.

## How agents pick up work

Each deliverable is a sub-issue of its plan's epic, in the v7.0.0 Lodestar milestone. Issues ready for an agent have Status Ready and the `needs agent` label. An issue blocked by another issue or by an upstream release lists it under "Blocked by", and its Status stays Backlog or Blocked until that clears.

An implementation agent takes one issue, reads its plan section, works on a branch named after the issue (for example `v7/foundation-vdb7`), and opens one pull request against `master` that closes the issue. A reviewing agent re-runs every claim in the pull request, checks the three properties above, and either refactors on the same branch or sends the work back. A maintainer approves and the merge queue merges. Pull requests carry the `ai-auto` label. Commit messages and pull request descriptions follow the organization's [contributing guide](../CONTRIBUTING.md).

## Upstream dependencies

| Need | Upstream issue | Needed by |
| --- | --- | --- |
| a default blintdb image that exists on linux-amd64 (blint 4.1.1 still names a missing image) | [blint#271](https://github.com/owasp-dep-scan/blint/issues/271) | foundation D7 |
| `PackageReachability.EdgeIds` that exist in `CallGraph.Edges` (fixed on dosai `main`, not yet released) | [dosai#129](https://github.com/owasp-dep-scan/dosai/issues/129) | exploitability D5 |
| minimal-API flows attributed to the route that holds the sink | [dosai#140](https://github.com/owasp-dep-scan/dosai/issues/140) | exploitability D5 |
| a JSON Schema for dosai 5.x reports | [dosai#135](https://github.com/owasp-dep-scan/dosai/issues/135) | exploitability D5 |
| flavor and metadata presence in `vdb db status` | [vulnerability-db#308](https://github.com/AppThreat/vulnerability-db/issues/308) | foundation D4 |
| end-of-life data in vdb | [vulnerability-db#204](https://github.com/AppThreat/vulnerability-db/issues/204) | supply-chain D7 |
| a cdxgen release that bundles atom 4.0.6 or later and cdxgen-plugins-bin 4.5.0, which brings atom 4.0.4's memory-safety fields, `--reuse-atom`, system-header filtering, template instance grouping and front-end contexts ([atom#413](https://github.com/AppThreat/atom/issues/413), [chen#337](https://github.com/AppThreat/chen/issues/337), [chen#335](https://github.com/AppThreat/chen/issues/335), [atom#415](https://github.com/AppThreat/atom/issues/415), all released in atom 4.0.4) to the toolchain dep-scan installs | [cdxgen#4998](https://github.com/cdxgen/cdxgen/issues/4998) | memory-safety D1, D4; exploitability D7; distribution D1 |
| memory-safety in rusi, golem and kosi (rules merged on cdxgen-plugins-bin `main` for 4.5.0; cdxgen's BOM properties, audit rules, `--memory-safety-sarif`, `--rusi-memory-safety` and `--golem-memory-safety` merged for 13.10.0 in [cdxgen#4974](https://github.com/cdxgen/cdxgen/pull/4974) and [cdxgen#4976](https://github.com/cdxgen/cdxgen/pull/4976), which closed cdxgen#4777) | [cdxgen-plugins-bin#170](https://github.com/cdxgen/cdxgen-plugins-bin/issues/170) | memory-safety D4 |
| structured crypto records from atom, and correct Java and Python algorithm names in cdxgen | [atom#431](https://github.com/AppThreat/atom/issues/431), [cdxgen#4921](https://github.com/cdxgen/cdxgen/issues/4921) | crypto D1, D3 |
| NIST IR 8547 classes on CycloneDX 1.7 components, CNSA 2.0 and 1.0 status and rules, and the other crypto needs listed in the crypto plan | cdxgen epic [cdxgen#4973](https://github.com/cdxgen/cdxgen/issues/4973) (milestone 13.10.0, with cdxgen-plugins-bin 4.5.0 and atom and chen v5.0.0); blint epic [blint#345](https://github.com/owasp-dep-scan/blint/issues/345) | crypto D2, D5 |
| SPDX input in `cdx-convert` | [cdxgen#4807](https://github.com/cdxgen/cdxgen/issues/4807) | compliance D5 |
| firmware SBOMs | [cdxgen#4620](https://github.com/cdxgen/cdxgen/issues/4620), [blint#264](https://github.com/owasp-dep-scan/blint/issues/264) | binaries D5 |
| R8 mapping for Android bytecode | [atom#360](https://github.com/AppThreat/atom/issues/360) | mobile D4 |
| shared memory-safety finding contract and scorer for the plugins (closed by [cdxgen-plugins-bin#263](https://github.com/cdxgen/cdxgen-plugins-bin/pull/263), ships in cdxgen-plugins-bin 4.5.0), and atom writing the same contract | [cdxgen-plugins-bin#171](https://github.com/cdxgen/cdxgen-plugins-bin/issues/171), [atom#442](https://github.com/AppThreat/atom/issues/442) | memory-safety D1, D4 |
| rusi dependency package cache and per-package expansion budgets ([cdxgen-plugins-bin#222](https://github.com/cdxgen/cdxgen-plugins-bin/issues/222) and [cdxgen-plugins-bin#255](https://github.com/cdxgen/cdxgen-plugins-bin/issues/255), closed, ship in cdxgen-plugins-bin 4.5.0), and `evinse --rusi-deps` with a cache directory ([cdxgen#4889](https://github.com/cdxgen/cdxgen/issues/4889), closed by [cdxgen#4925](https://github.com/cdxgen/cdxgen/pull/4925), ships in cdxgen 13.10.0) | [cdxgen#4998](https://github.com/cdxgen/cdxgen/issues/4998) | exploitability D7 |

## Keeping the plans current

cdxgen, atom, chen, the cdxgen plugins, vulnerability-db, blint and dosai change every week, and dep-scan v7 is built on them. The plans are reviewed once a week, and the review is a pull request to this repository:

1. Update "Where things stand" from the latest releases of each component.
2. Read the issues and pull requests opened or closed that week in cdxgen, cdxgen-plugins-bin, AppThreat (atom, chen, vulnerability-db, atom-tools, edga, chennai) and owasp-dep-scan (blint, dosai), and the changes to cdxgen's `agent-plugin/`. For each new tool, option, output format or agent feature, decide whether a plan section uses it, needs to wait for it, or can ignore it.
3. Edit the affected plan sections and the "Upstream dependencies" table. A new deliverable gets a section in its plan and a sub-issue of that plan's epic in the milestone; a changed deliverable gets its issue body updated to match.
4. Add a dated entry to "Changes to the plans" below that names what changed and why.

Plans describe the work, not its progress. Which tasks are done is tracked in the issues and the project board.

## Changes to the plans

- **2026-12-07.** Weekly review of the changes since 2026-11-30. "Where things stand" moves to vulnerability-db 7.0.8, atom 4.0.6 and chen 4.0.8; cdxgen 13.9.0, cdxgen-plugins-bin 4.4.0, atom-tools 1.0.5, edga 0.4.1, blint 4.1.1 and dosai 5.0.0 are unchanged. atom 4.0.4 is released, so the upstream table drops the separate rows for [atom#413](https://github.com/AppThreat/atom/issues/413), [chen#337](https://github.com/AppThreat/chen/issues/337) and [chen#335](https://github.com/AppThreat/chen/issues/335) with [atom#415](https://github.com/AppThreat/atom/issues/415), and gains one row for [cdxgen#4998](https://github.com/cdxgen/cdxgen/issues/4998), the cdxgen 13.10.0 release that brings atom 4.0.6 and cdxgen-plugins-bin 4.5.0 to the toolchain dep-scan installs. The rusi, golem and kosi memory-safety rules and the shared contract are merged in cdxgen-plugins-bin, and cdxgen's mapping is merged ([cdxgen#4974](https://github.com/cdxgen/cdxgen/pull/4974), [cdxgen#4976](https://github.com/cdxgen/cdxgen/pull/4976), closing cdxgen#4777), none of it released. Memory safety D4 now reads findings from the `--memory-safety-sarif` document, because the BOM properties carry only per-component summaries, and supply chain D1 drops cdxgen's matching `*-MS-*` audit results so they are not reported twice. Exploitability D7 records that `evinse --rusi-deps` is merged for 13.10.0. Foundation D5 reads the build-failure annotation cdxgen 13.10.0 writes when a Gradle invocation fails ([cdxgen#4939](https://github.com/cdxgen/cdxgen/issues/4939)), so an empty BOM from a failed build is not assessed instead of clean. Distribution D1 asks for cdxgen 13.10.0 once released, for the atom and chen fixes to helper lookup and link handling, and for the next dosai release, for its hardening against untrusted repositories. Binaries D2 notes the image inventory fixes in [cdxgen#4946](https://github.com/cdxgen/cdxgen/pull/4946), including shaded JAR libraries. Items read and left out: the CBOM, crypto, isolation and memory-safety posture issues opened on 2026-12-06 in cdxgen, cdxgen-plugins-bin, atom, chen, vulnerability-db, blint and dosai, which the analyzer tranche entries below already place; vulnerability-db 7.0.8's removal of rejected and disputed CVEs and its app+OS `full-*` flavors, which dep-scan receives by passing flavors through and pinning `<8`; TypeScript 7.1 syntax in atom 4.0.6; blint's memory-safety foundation work on `main` ([blint#291](https://github.com/owasp-dep-scan/blint/issues/291) sub-issues), which memory safety D8 already waits for; dosai's `methods` and routing fixes, which do not touch the dosai rows in the upstream table; and cdxgen's `agent-plugin/`, whose only change was the version bump to 13.10.0. AppThreat/chennai had no activity.
- **2026-12-06, later.** The maintainer chose three of the new analyzers for 7.0.0: memory safety ([depscan-v7-memory-safety.md](depscan-v7-memory-safety.md) D8 to D11), post-quantum readiness ([depscan-v7-crypto.md](depscan-v7-crypto.md) D14) and crypto reachability (crypto D3), with analyzers D1, D2, D3, D7, D8, D10, D11 and D12. The harvest-now-decrypt-later view (crypto D13), side-channel advisories in crypto libraries (crypto D15), analyzers D4, D5, D6 and D9, the isolation plan, the hardware-isolation plan, blint D6 and D7, and the upstream issues only they need are taken up after 7.0.0. Their issues moved to Horizon Later and lost their milestones; nothing was closed.
- **2026-12-06.** The analyzer tranche. AI agents read dep-scan master (b0c4b98e), these plans, and the default branches of cdxgen, cdx-hbom, safer-exec, cdxgen-plugins-bin, atom, chen, atom-tools, vulnerability-db, blint and dosai to find what a memory-safety analyzer, a post-quantum readiness analyzer, crypto reachability, a harvest-now-decrypt-later analyzer, a host and container escape analyzer and a GPU and memory side-channel analyzer need. Three new plans: [depscan-analyzers.md](depscan-analyzers.md) for what every analyzer needs from dep-scan (an analyzer registry instead of about fifteen hand-written tables, the category enum in one place, findings about assets that have no purl, configuration evidence, target identity, a `host` target, grading of every category, and audit packs chosen per target), [depscan-isolation.md](depscan-isolation.md) and [depscan-hardware-isolation.md](depscan-hardware-isolation.md), with [decision 0008](decisions/0008-depscan-analyzers.md) (proposed) for the registry, asset subjects and one new `isolation` category. The memory-safety plan gains D8 to D11 (blint findings, binaries attributed by install path, source-to-binary linking, a posture view per component) and records that the atom 4.0.4+ and plugins-bin 4.5.0 features it relies on are merged but not in a release dep-scan installs. The crypto plan gains D13 (a harvest-now-decrypt-later view per channel), D14 (post-quantum readiness facts per asset and dependency, with no score) and D15 (side-channel advisories graded with crypto use), and its upstream table lists the 2026-12-06 issues, including a golem bug that gives SHA-1 an OID from Novell's arc. Upstream plans: cdxgen's isolation facts and memory-safety posture plans in cdxgen/.github, new sub-issues of [cdxgen#4973](https://github.com/cdxgen/cdxgen/issues/4973), and vulnerability-db's platform matching plan in AppThreat/.github. The new dep-scan work is Horizon Next, except the registry, category, asset and configuration deliverables, which the memory-safety and crypto work needs now.
- **2026-12-03.** New plan [depscan-v7-crypto.md](depscan-v7-crypto.md) with its epic [dep-scan#717](https://github.com/owasp-dep-scan/dep-scan/issues/717), after the NSA advisory PP-26-4956 (Immediate Actions to Push Toward Post-Quantum), the ONCD, NSA and CISA joint statement on cryptographic capabilities of frontier AI models, and the statement by eight technology companies backing the move to the NIST post-quantum standards, all published on 2026-12-02. The 2026-11-30 review left cdxgen's CBOM work out of the plans because it did not change how dep-scan maps the `cbom-security` rules; that holds, but `--checks crypto` has no stage behind it, the agent skill runs the engines by hand, and the advisory's first action is an inventory that dep-scan is placed to produce with reach and exposure. The plan has eight deliverables: the crypto inventory and `depscan.cbom.json`, crypto findings from every producer, crypto reach, crypto exploitability on the existing axes, a post-quantum migration view with crypto selectors for gates and focus rules, CBOM output with dep-scan's reach and grade, the agent interface, and a crypto corpus. It keeps dep-scan out of algorithm detection and classification: the CNSA 2.0, CNSA 1.0 and NIST IR 8547 classes, rule fixes and detection for C, C++, Swift, PHP, Ruby and binaries are upstream needs, listed in the plan. Related edits: supply chain D1 and exploitability point to the crypto plan, compliance D3 runs the CBOM minimum-elements benchmark once cdxgen has one, agents names the crypto MCP tool, the blint plan records the signature-algorithm need, and "Where things stand" moves to chen 4.0.7 and atom 4.0.5. The `deep` profile named in cli-policy D1 and the binaries risks was removed in [dep-scan#716](https://github.com/owasp-dep-scan/dep-scan/pull/716); link closure on images now runs under `research`.
- **2026-12-03, later.** The crypto plan now covers guiding the post-quantum transition, not only reporting it: who it is for, a `depscan crypto` verb laid out by the advisory's six actions (D5, which adds the verb to the CLI plan), migration plans in `depscan fix` (D9, [dep-scan#726](https://github.com/owasp-dep-scan/dep-scan/issues/726)), project context, owners and an inventory export (D10, [#727](https://github.com/owasp-dep-scan/dep-scan/issues/727)), progress across scans and projects (D11, [#728](https://github.com/owasp-dep-scan/dep-scan/issues/728)), and explanations and a migration guide (D12, [#729](https://github.com/owasp-dep-scan/dep-scan/issues/729)), with a `depscan-pqc-migration` skill and a planner subagent in D7. The facts come from the new cdxgen epic [cdxgen#4973](https://github.com/cdxgen/cdxgen/issues/4973). The maintainer decided that the `research` profile runs `crypto` by default; the other profiles keep it behind `--checks crypto`.
- **2026-11-30.** Weekly review of the changes since 2026-11-23. "Where things stand" moves to cdxgen 13.9.0 (which still bundles atom 4.0.2), cdxgen-plugins-bin 4.4.0, blint 4.1.1 and vulnerability-db 7.0.7; atom 4.0.4 and chen 4.0.6 remain unreleased. Distribution D1 builds the images on cdxgen 13.9.0 or later, which closes ten security advisories and runs as a non-root user. Foundation D7 pins blint 4.1.1 and passes the user's exclude patterns to it. Supply chain D1 and D7 read the registry rules INT-020 to INT-031, the corrected INT-005 and the per-result coverage that `cdx-audit` gained for dep-scan ([cdxgen#4907](https://github.com/cdxgen/cdxgen/pull/4907)), and the risks note the registry pacing variables from [cdxgen#4915](https://github.com/cdxgen/cdxgen/issues/4915). Exploitability D2 needs vdb 7.0.7 for the metadata check, and D7 describes the rusi dependency cache and expansion budgets and how dep-scan keeps that cache from crossing scans. Memory safety D3 adds golem's cgo pointer-check categories and keeps cgo off for untrusted projects. The upstream table drops vulnerability-db#320 and cdxgen#4733, which are released, and adds the rusi cache work. Items read and left out of the plans: the CBOM and crypto-flow issues ([atom#431](https://github.com/AppThreat/atom/issues/431), [chen#355](https://github.com/AppThreat/chen/issues/355), [cdxgen#4921](https://github.com/cdxgen/cdxgen/issues/4921)), which change cdxgen's crypto inventory but not how dep-scan maps the `cbom-security` rules; the `bom-audit` skill updates in cdxgen's `agent-plugin/`, which document the same `cdx-audit` options; the vdb app+OS flavors ([vulnerability-db#324](https://github.com/AppThreat/vulnerability-db/pull/324), unreleased) and the date-ceiling matching fix in 7.0.7, which need no plan change because dep-scan passes flavors through to vdb and already pins `<8`; and the dosai routing issues opened this week, which do not touch the dosai rows above.
- **2026-11-23.** Weekly review of the changes since 2026-11-17. "Where things stand" moves to blint 4.1.0, atom 4.0.3, chen 4.0.5 and edga 0.4.1. Memory safety: atom 4.0.3 adds `--memory-api-profiles`, and the atom 4.0.4 changes merged on `main` (fingerprint, function and purl per finding with published schemas, `--reuse-atom` on any atom, template instance grouping, per-unit settings in the parse report, `--c-build-contexts`, system-header findings dropped by default) now shape D1, D5 and the risk about building atom twice. Foundation D7 uses blint 4.1.0's public API, and its only remaining blocker is the missing linux-amd64 blintdb image (blint#271). Exploitability D2 reads callsites occurrences from the BOM, which cdxgen 13.8 already writes (cdxgen#4693 closed), checks vdb metadata before reading `affected_symbols`, and notes the JavaScript sink and C header changes in atom 4.0.4; D5 notes that dosai#129 is fixed but unreleased and adds dosai#140; D7 keeps rusi's `expanded_from`. Supply chain D5 reads cdxgen 13.9's `actions.lock` support and rules, and binaries D2 handles cdxgen 13.9's JDK components, which vdb cannot match. The upstream table drops the rows for cdxgen 13.8.0, cdxgen#4693, chen#328, chen#325 and atom#414, which are closed and released, and adds blint#271, dosai#140, vulnerability-db#320 and cdxgen#4733.
- **2026-11-20.** Milestone triage, approved by the maintainer: v7 does not use KEV or EPSS, so the Pressure axis and exploitability D3 are dropped and findings are graded on presence, reach, exposure and barrier. dep-scan keeps no hand-maintained data packs, so the symbol hint pack (exploitability D4) and the MASVS mapping (mobile D5) are dropped, and function-level reach reads `affected_symbols` from vdb. Exploitability D6 merged into D7, memory-safety D7 into D1 and quality D2, compliance D5 lost its CycloneDX 2.0 half, and memory-safety D4, binaries D5 and agents D8 left the milestone for the backlog.
- **2026-11-19.** cdxgen will not get an MCP server (maintainer decision). The agents plan no longer models `depscan mcp` on one, and the overview no longer lists cdxgen#4656 as an upstream dependency; `depscan mcp` runs cdxgen as a command-line tool.
- **2026-11-17.** Memory safety: the atom 4 options dep-scan must pass (`--no-build-tools`, `--parse-report`, `--bom-file`, `--memory-api-config`), findings in system headers and template instances, and a table of the chen, atom and plugins issues opened after the plan. Agents: cdxgen's current plugin (hooks, `userConfig`, evals, the `bom-reviewer` agent), shared MCP schemas and tool naming with cdxgen, plugin directory submissions, a `depscan-coverage-loop` skill and the Copilot cloud agent recipe. Order of work: agents D2 to D4 move from wave 4 to wave 3. "Where things stand" updated to 2026-11-17.

## Non-goals

- No hosted service, no telemetry and no network access the user did not ask for. Air-gapped CI remains a first-class deployment.
- No LLM in the scan path. Agents read dep-scan's results; dep-scan never needs a model to produce them.
- No vulnerability data sources inside dep-scan, and no hand-maintained data packs (symbol lists, advisory overrides, rule-to-control mappings). Data belongs in vulnerability-db, and such data lives with its producer (vdb, blint, cdxgen).
- No exploit-likelihood feeds (KEV, EPSS) in grading or policy.
- No secret scanning in v7, and no static analysis rules written in dep-scan itself. Code-level findings come from the analyzers' own rules (dosai, kosi, golem, rusi, atom and blint), as planned in [depscan-v7-exploitability.md](depscan-v7-exploitability.md) D9.

## Outcome

Filled in when the release ships.
