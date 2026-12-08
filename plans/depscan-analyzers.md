# dep-scan analyzers: the registry, targets, subjects and coverage new analyzers need

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/dep-scan/issues/739 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | `depscan-v7.corpus.json` (one positive and one negative-control item per analyzer, added by D11) |

## Why

The next tranche of dep-scan work adds analyzers that answer questions a package scanner does not: where memory-unsafe code is and what protects it ([depscan-v7-memory-safety.md](depscan-v7-memory-safety.md)), which cryptography needs to move to post-quantum algorithms and which recorded traffic is at risk today ([depscan-v7-crypto.md](depscan-v7-crypto.md)), whether a workload can escape its container or host ([depscan-isolation.md](depscan-isolation.md)), and whether shared CPUs, memory and GPUs leak across tenants ([depscan-hardware-isolation.md](depscan-hardware-isolation.md)). On 2026-12-06 AI agents read dep-scan master (b0c4b98e), the plans, and the default branches of cdxgen, cdx-hbom, safer-exec, cdxgen-plugins-bin, atom, chen, atom-tools, vulnerability-db, blint and dosai, to find what each of these analyzers needs. This plan collects what all of them need from dep-scan itself. The analyzer-specific work is in the plans above.

Three things stand in the way today.

**Adding an analyzer is expensive and easy to get wrong.** Nothing describes an analyzer as a unit. Its check name is in `depscan/commands/checks.py` (`CHECKS`, `PROFILES`), its capability in `depscan/lib/doctor.py` (`CAPABILITIES`, and `ANALYZER_CAPABILITIES` for the five reachability analyzers only), its gate state in `analysis_lib/findings/decisions.py` (`UNASSESSED_CAPABILITIES`) and again in `depscan-decisions.schema.json`, its producer in `pipeline.REACHABILITY_PRODUCERS` or `EVIDENCE_PRODUCERS` with one `_<producer>_adapter_result` function each, its state in named `TypeScan` fields, its findings behind a boolean on `scan_directory.build_findings`, its raw reports in the `store_rebuild` dispatch, and its stage in `contrib/corpus/score.py::STAGE_CATEGORIES`. The ten finding categories are copied into seven schemas, the fingerprint vectors, two corpus schemas, `fingerprint.CATEGORIES`, `html_report.CATEGORY_ORDER` and two dictionaries in `sarif_write`. The copies already disagree: container scans emit `crypto` findings from `cbom-security` while `depscan doctor` says the `crypto` capability is not implemented and refuses `[[require]] capability = "crypto"`.

**The new analyzers are about things that are not packages, on targets dep-scan cannot name.** `Finding.components` and the evidence `subject` accept purls only, so an algorithm, a GPU, a kernel or a pod survives only as a string property. Every evidence location must name a file, so a sysctl, a kernel command-line token or a CPU mitigation state cannot be recorded. `TARGET_KINDS` has no live host and no set of deployment manifests, and the manifest records inputs only as `dir`, `file` or `purl`, without an image digest or any host identity. `-t os` and `-t hardware` reach cdxgen, but nothing reads what comes back: of cdxgen's 29 audit packs dep-scan runs six, and never `obom-runtime`, `host-topology`, `hbom-security` or the golem, kosi and rusi security packs.

**Coverage and grading stop at vulnerabilities and reachability.** The manifest's `analyzers[]` lists only the reachability producers. blint is a hand-recorded `binary-review` stage and cdx-audit hides inside the `risk` stage, whose scorer mapping knows only `supply-chain`. Exploitability is computed only for VDR entries (`pipeline._collect_exploitability(ctx, vdr_result)`), and the rule table matches axes but not categories, so blint and cdx-audit findings carry no grade. A component vdb cannot match (the `pkg:generic` JDK cdxgen 13.9 reports, a device, a kernel without a usable identity) produces neither a finding nor a not-assessed entry, so it reads as clean.

## Scope

The analyzer registry, the category enum, asset subjects, configuration evidence, target identity, a host target, grading and selectors for every category, component-level not-assessed entries, a corpus that can score any category, doctor probes for the rest of the toolchain, and the per-target choice of cdx-audit packs. The analyzers themselves, their findings and their views are in the four analyzer plans. The rules and facts stay upstream ([decision 0004](decisions/0004-depscan-v7-delegate-to-the-toolchain.md)). The design choices are recorded in [decision 0008](decisions/0008-depscan-analyzers.md).

## Approach

The registry comes first, as a refactor of what already works, and is proved by comparing the existing corpus's manifest, findings and `evidence.db` before and after. The schema changes (category enum, assets, configuration evidence, target identity, the `isolation` category) follow in one finding schema version, `finding:4`, so readers see one change rather than five. The host target and the per-target audit packs then give the isolation and hardware analyzers somewhere to run. Grading, selectors, the corpus and component coverage are generic, so each analyzer plan only declares what it needs from them.

## Deliverables

### D1. Analyzer registry

Tracked in [dep-scan#742](https://github.com/owasp-dep-scan/dep-scan/issues/742).

Add `analysis_lib/analyzers` with a frozen `AnalyzerSpec` per analyzer (fields as in decision 0008: `name`, `check`, `capability`, `issue`, `implemented`, `target_kinds`, `applies`, `requirements`, `optional`, `budget`, `profiles`, `run`, `reports`, `adapter`, `findings`, `categories`, `axes`, `selectors`, `docs`, `corpus`) and register the analyzers that exist today: vdb matching, atom, rusi, golem, kosi and dosai reachability, cdxgen evidence, tracebom, cdx-audit and the blint review. Derive from it `CHECKS` and the profile defaults, the doctor capability rows (including `ANALYZER_CAPABILITIES`), `UNASSESSED_CAPABILITIES` and the decisions schema's `require.capability` enum, the pipeline's producer loop and `_x_adapter_result` calls, the `store rebuild` dispatch, the arguments of `build_findings`, and the scorer's stage-to-category map. Each analyzer run writes one manifest entry with `status` (`completed`, `not-assessed`, `not-applicable`, `failed`), `reason`, `caveats`, `budgetSpent`, the targets it covered and its record and finding counts, replacing `TypeScan`'s `*_not_assessed` fields and the hand-recorded `binary-review` stage; the `coverage` MCP tool lists them. `not-applicable` comes from the spec's target kinds and `applies()` and is never counted as assessed. The same pull request removes the `kev` and `epss` selector keys that remained after the overview dropped KEV and EPSS (the report-version check drift noted on 2026-12-06 was resolved the other way in [dep-scan#774](https://github.com/owasp-dep-scan/dep-scan/pull/774): adapters read reports by structure and never refuse on report versions). Done when the corpus's manifest, findings and `evidence.db` dumps are unchanged except for the new analyzer entries; a test analyzer that reads a fixture report needs one registry entry, an adapter and a converter, and is picked up by `--checks`, doctor, `[[require]]`, the manifest, `store rebuild`, the findings file and the scorer; and a test fails when a derived table is edited by hand.

### D2. Category enum in one place, and the `isolation` category

Tracked in [dep-scan#743](https://github.com/owasp-dep-scan/dep-scan/issues/743).

Publish the category enum once, as `$defs/category` in `depscan-finding.schema.json`, and make the decisions, focus, query, MCP and corpus schemas and the fingerprint vectors refer to it. Python reads the tuple from the schema; `html_report.CATEGORY_ORDER` and the SARIF help dictionaries come from the registry's `docs` entries. Add the `isolation` category from decision 0008, with its `isolation.boundary` and `isolation.kind` properties, documentation in `results/finding-categories.mdx`, SARIF help, and a focus rule row that keeps isolation findings out of the focus set unless they are graded `high` or above. Move the finding schema to `finding:4` together with D3. Done when `grep` finds no literal copy of the enum outside the schema, a test fails if one is added, and an `isolation` finding round-trips through JSON, SARIF, Markdown, HTML and the MCP `list_findings` tool.

### D3. Findings and evidence about assets

Tracked in [dep-scan#744](https://github.com/owasp-dep-scan/dep-scan/issues/744).

Add `assets: [{ref, type, identity}]` to findings and to the evidence `subject`, with the types and identity rules of decision 0008 point 3. The fingerprint (`dsf1`) uses the asset identity as a symbol when a finding has no purl, with test vectors per asset type. `depscan why`, `depscan query`, the selectors (`asset_type=`, `asset=`) and the MCP tools accept an asset. The cdx-audit converter maps a non-purl subject to an asset instead of the `cdx-audit:bomRef` string property it uses today. Done when a crypto algorithm, a GPU, a kernel and a Kubernetes workload can each be the subject of a finding, keep their fingerprint across two runs whose bom-refs differ, and a test shows that no serial number, hostname or user name reaches a finding, an evidence record or a fingerprint.

### D4. Configuration evidence

Tracked in [dep-scan#745](https://github.com/owasp-dep-scan/dep-scan/issues/745).

Move the evidence schema to version 2 with a `configuration` kind whose location is `{scope: host|image|workload|file, key}` (a file location stays required for every other kind), and an adapter path that turns cdxgen OBOM, HBOM and manifest properties into configuration records: kernel release and the mitigation tokens of the command line, `/sys/devices/system/cpu/vulnerabilities/*` states, sysctls, container security settings, GPU driver and modes. The value is kept as the producer wrote it, after redaction. Done when a host OBOM and HBOM fixture yields configuration records for its kernel, CPU vulnerability states and sysctls, and an evidence record for a manifest setting carries both the setting and the manifest's file and line.

### D5. Target identity in the manifest

Tracked in [dep-scan#746](https://github.com/owasp-dep-scan/dep-scan/issues/746).

Each input entry gains `kind` (the detected target kind) and an identity block: for an image its digest and platform; for a host a salted hash of the machine id, the kernel release and the architecture; for a set of manifests the files and the workloads they define. Document the privacy rule for host data in the manifest schema and the scan-directory reference: only `inputs` may carry a hostname, never findings or evidence. Done when an image scan records its digest and platform, two scans of the same host produce the same identity and two hosts produce different ones without either hostname appearing outside `inputs`, and `depscan diff` refuses to compare scans of two different targets unless asked.

### D6. A `host` target

Tracked in [dep-scan#747](https://github.com/owasp-dep-scan/dep-scan/issues/747).

Add `host` to `TARGET_KINDS`. `depscan scan --target-kind host` reads the machine it runs on: it runs `cdxgen -t os` (osquery) and, when present, cdx-hbom through `cdxgen -t hardware`, matches the packages, and runs the host audit packs (D12). It asks for confirmation on a terminal and needs an explicit flag in CI, the MCP server and the HTTP server, because it reads the live machine ([decision 0003](decisions/0003-depscan-v7-people-and-agents.md)). A supplied OBOM or HBOM (a BOM whose root component is an operating system or a device) is treated as a host target too. Missing osquery, an unprivileged run that hides tables, or a missing cdx-hbom becomes a not-assessed entry naming what was not collected. Done when a host scan on the Ubuntu CI runner reports `OBOM-LNX-*` findings and kernel package matches, a scan without osquery says "host posture not assessed", and a scan of a saved OBOM gives the same findings as the live scan that produced it.

### D7. Grading every category on the four axes

Tracked in [dep-scan#748](https://github.com/owasp-dep-scan/dep-scan/issues/748).

Compute exploitability for every finding, not only VDR entries. The rule table rows gain an optional `category` match, each analyzer declares in the registry which axes it can fill and from which evidence kinds, and an axis no producer can fill is `not_assessed`, never `refuted`. `binary-hardening`, `supply-chain`, `crypto`, `memory-safety` and `isolation` findings then carry an exploitability block and `grade=` selectors match them. Done when a `binary-hardening` and a `supply-chain` finding carry a grade with their unassessed axes listed, each new rule row has a test, and the corpus grades of vulnerability findings are unchanged.

### D8. Selectors from the registry

Tracked in [dep-scan#749](https://github.com/owasp-dep-scan/dep-scan/issues/749).

Analyzers register their selector keys (name, type, the finding property it reads, allowed values) and the decisions, focus-rules and query schemas are generated from them. Add generic keys that every analyzer needs: `producer=`, `cwe=`, `presence=`, `exposure=`, `asset_type=` and `boundary=`. Remove `kev` and `epss`, or document them as reading nothing, in line with the overview's non-goals. Done when the crypto selectors planned in [dep-scan#722](https://github.com/owasp-dep-scan/dep-scan/issues/722) can be added by a registry entry alone, and a policy that selects `category=isolation boundary=container-host grade=high` gates a fixture.

### D9. Components that could not be assessed

Tracked in [dep-scan#750](https://github.com/owasp-dep-scan/dep-scan/issues/750).

Record every component the matcher could not assess, with the reason (no purl, a purl type vdb has no data for, a `pkg:generic` identity vdb cannot match, a device), in the findings file and the `component` table, and show them in `list_components` and the coverage summary. Done when a JDK found in an image shows "present, not assessed for known vulnerabilities" and an HBOM device without a matchable identity is listed rather than silently dropped.

### D10. Doctor probes for the rest of the toolchain

Tracked in [dep-scan#751](https://github.com/owasp-dep-scan/dep-scan/issues/751).

Add tool probes with a minimum version for osquery, cdx-hbom, trustinspector, tracebom and safer-exec, and scalasem, so capabilities can require them and `--checks all` can gate on them. Done when `depscan doctor --format json` lists each with its version and the host, hardware, crypto and runtime-trace capabilities name them as requirements.

### D11. A corpus that scores any analyzer

Tracked in [dep-scan#752](https://github.com/owasp-dep-scan/dep-scan/issues/752).

Corpus labels can name assets (D3) and configuration locations (D4) as well as purls and files, the stage-to-category map comes from the registry, and each analyzer ships at least one positive and one negative-control item with a floor in `floors.json`. Done when the scorer reports precision and recall per analyzer and category in CI, a crypto or isolation label scores against an asset rather than a purl, and removing an analyzer's negative control fails the corpus schema check.

### D12. Audit packs per target kind

Tracked in [dep-scan#753](https://github.com/owasp-dep-scan/dep-scan/issues/753).

The cdx-audit categories dep-scan runs become a table in the registry, per target kind and profile, instead of `DIRECT_AUDIT_CATEGORIES` and `CONTAINER_AUDIT_CATEGORIES`. Host targets (D6) run `obom-runtime`, `host-topology`, `hbom-security` and `hbom-compliance`; source trees run the golem, kosi and rusi security packs when those engines ran; the new `container-escape` and `hardware-isolation` packs are added when cdxgen ships them. Each pack maps to a finding category in the registry. The interim `crypto` inconsistency is resolved here: the `cbom-security` findings on container scans are recorded under a `crypto:cbom-security` capability with target kind `container`, so doctor, gates and coverage agree until [dep-scan#718](https://github.com/owasp-dep-scan/dep-scan/issues/718) implements `crypto` fully. Done when a host OBOM fixture yields `OBOM-LNX-*` findings, a host inventory fixture yields `HMX-006`, a Go project yields `GOLEM-*` pack findings, and `depscan doctor` reports the `crypto:cbom-security` row as implemented for containers only. Coordinate with [dep-scan#606](https://github.com/owasp-dep-scan/dep-scan/issues/606), which chooses the supply-chain defaults per profile.

## Upstream dependencies

| Need | Upstream | Needed by |
| --- | --- | --- |
| OBOM facts for escape and side channels (sysctls, LSM, cgroup version, setuid list, a matchable running-kernel component) | [cdxgen#4991](https://github.com/cdxgen/cdxgen/issues/4991) | D6 |
| HBOM facts for CPU, memory and GPU isolation | [cdx-hbom#33](https://github.com/cdxgen/cdx-hbom/issues/33), [cdx-hbom#34](https://github.com/cdxgen/cdx-hbom/issues/34), [cdx-hbom#35](https://github.com/cdxgen/cdx-hbom/issues/35), [cdx-hbom#31](https://github.com/cdxgen/cdx-hbom/issues/31) | D4, D6 |
| `container-escape` and `hardware-isolation` audit packs | [cdxgen#4990](https://github.com/cdxgen/cdxgen/issues/4990), [cdxgen#4995](https://github.com/cdxgen/cdxgen/issues/4995) | D12 |

## Order of work

**Scope for 7.0.0.** On 2026-12-06 the maintainer chose the memory-safety analyzer, post-quantum readiness and crypto reachability for 7.0.0, and left the isolation and hardware-isolation analyzers for later. The three chosen analyzers need D1, D2, D3, D7, D8, D10, D11 and D12. D4 (configuration evidence), D5 (target identity), D6 (the host target) and D9 (components that could not be assessed) serve the isolation and hardware-isolation analyzers and are Horizon Later with no milestone. D2 still adds the `isolation` category, so the finding schema changes once; D12 lands with the source-tree packs and the `crypto:cbom-security` row, and its host rows wait for D6.

D1 first, alone, because everything else derives from it. D2 to D5 next, in one schema version. D6, D10 and D12 then make host targets possible. D7, D8, D9 and D11 can run in parallel with D6. The analyzer plans start their deliverables that need a new category, asset subjects or a host target after D2 to D6 land; the parts that read existing producers can start earlier.

## Risks and open questions

- **The registry is a refactor of working code.** It touches `pipeline.py`, `api.py` and the schemas together. It is done only behind the before-and-after corpus comparison, and no coverage entry may disappear.
- **Host data is sensitive.** OBOM tables include users, SSH keys and shell history. Redaction, the identity rule and the consent requirement for host scans are tested, and the MCP `run_scan` tool refuses a host target unless the server was started with host scans allowed.
- **Category creep.** One `isolation` category with boundary and kind properties is chosen over one category per analyzer, so focus rules and documentation do not fragment. Decision 0008 is proposed and needs the maintainer's acceptance before D2 lands.
- **A host is not its containers.** A container image scan cannot speak for the host kernel or runtime. D5 records which target a finding describes, and the isolation plan keeps image findings and node findings apart.

## Outcome

Filled in when the work ends.
