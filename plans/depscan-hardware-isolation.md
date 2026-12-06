# dep-scan: CPU, memory and GPU side channels between tenants

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/dep-scan/issues/741 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | `depscan-v7.corpus.json` (golden HBOMs and OBOMs from mitigated, unmitigated and unknown hosts, and Kubernetes GPU sharing fixtures, added by D5) |

## Why

This plan is not part of 7.0.0. On 2026-12-06 the maintainer chose the memory-safety analyzer, post-quantum readiness and crypto reachability for the release; the deliverables are Horizon Later with no milestone and are taken up after it.

Hosts that run code from more than one trust domain (cloud VMs, Kubernetes nodes, CI runners, GPU clusters serving several teams' models) rely on hardware to keep tenants apart, and that hardware leaks. Transient-execution attacks keep arriving (Spectre and Branch History Injection, Retbleed, Downfall, Zenbleed, Inception, RFDS, AMD's Transient Scheduler Attacks in 2025, Training Solo and Intel's ITS, VMScape between a KVM guest and its host); DRAM disturbance has moved from DDR4 (TRRespass, Half-Double, ZenHammer) to DDR5 (Phoenix, CVE-2025-6202) and to GPU memory (GPUHammer, USENIX Security 2025, against GDDR6 with ECC turned off); GPUs have leaked one process's local memory to another (LeftoverLocals, CVE-2023-4969); and NVIDIA's own documentation says GPU time-slicing gives "no memory or fault-isolation between replicas". Confidential computing narrows some of these and has its own software attacks (CacheWarp, WeSee, Heckler) and physical ones (Battering RAM, WireTap, TEE.fail).

A scanner cannot prove that a bit flips or a cache leaks. What it can do is report the facts that decide exposure and the settings that remove it, honestly: the Linux kernel's own verdict for each CPU issue in `/sys/devices/system/cpu/vulnerabilities/*`, which combines the CPU model, the running microcode and the kernel's mitigation choice; whether SMT is on where the kernel says a mitigation is only complete with SMT off; `mitigations=off` and per-issue overrides on the kernel command line; memory type, ECC mode and module vendor; the GPU, its driver release, its ECC, MIG, compute and confidential-computing modes; how a Kubernetes cluster shares GPUs between workloads; and the GPU driver and toolkit advisories that apply to the installed versions.

On 2026-12-06 AI agents checked what the toolchain collects. cdx-hbom records CPU family, model, stepping, flags and microcode, but not the kernel's vulnerability verdicts, SMT state or command line ([cdx-hbom#31](https://github.com/cdxgen/cdx-hbom/issues/31) plans the verdicts); on Linux it records no memory type or ECC mode; its GPU facts come from DRM only, without the NVIDIA driver release, VBIOS or any isolation mode. cdxgen's OBOM has `kernel_info` with the command line and an osquery `gpu_info` table, and its `host-topology` pack shows the pattern for a CPU-conditioned rule with an "unknown" sibling (HMX-006 and HMX-007), but no rule covers mitigations, SMT, ECC or GPU sharing, and the Kubernetes parser records images only. vulnerability-db drops hardware CPEs, so CPU issues match only through distro microcode and kernel packages, many of them over every version; it merges NVIDIA's Linux and Windows driver ranges under one purl, so a fixed Linux driver still matches; and nothing emits a purl that reaches its NVIDIA rows. blint does not recognise CUDA or ROCm code objects. dep-scan runs none of the host or hardware audit packs on `-t os` or `-t hardware` targets.

## Scope

Reading CPU, memory, GPU and confidential-computing facts from cdx-hbom and the OBOM; running the host and hardware audit packs; `isolation` findings with boundary `hardware` that name the kernel's or the producer's own words as evidence; tenancy as configuration; GPU driver, toolkit and CUDA advisories matched to the right platform; GPU sharing in clusters; and a corpus of golden inventories. Proving susceptibility (Rowhammer testing, measuring a cache or GPU channel), interposer attacks, attestation-time TCB checks and token-length channels in LLM serving are out of scope, and the documentation says so. Timing channels in application code (comparing a MAC with `==`) belong to [depscan-v7-crypto.md](depscan-v7-crypto.md), because the crypto producers' data flow is what finds them.

## Approach

**The kernel's verdict is the evidence.** For CPU issues the finding quotes the sysfs string ("Vulnerable", "Mitigation: ...; SMT vulnerable") and its file, instead of re-deriving exposure from a CPU model and a microcode table that dep-scan would have to maintain. A "Mitigation" string with a condition is graded as a partial barrier, never a proven one.

**Unknown is a state.** A host without the sysfs files, a GPU without `nvidia-smi`, memory without an EDAC driver: each fact that was not collected is a not-assessed entry with its reason, and each rule in the cdxgen pack has an "unknown" sibling, so a missing fact never reads as safe.

**Tenancy decides relevance.** SMT on a single-tenant workstation is not a finding worth acting on; SMT on a node that schedules untrusted CI jobs is. Tenancy is set in `depscan.toml` per host, node pool or cluster ([decision 0008](decisions/0008-depscan-analyzers.md) point 6), and without it the Exposure axis is `not_assessed`.

**A package is not the CPU.** A match against a distro microcode package says the package version is affected, not that the CPU runs that microcode, because the running revision may come from firmware. Such findings use that wording and point to the sysfs verdict when one exists.

## Deliverables

### D1. Hardware facts and hardware-isolation findings on host targets

Tracked in [dep-scan#761](https://github.com/owasp-dep-scan/dep-scan/issues/761).

On host targets and supplied HBOMs ([depscan-analyzers.md](depscan-analyzers.md) D6), read cdx-hbom's CPU vulnerability verdicts, SMT state, mitigation tokens, microcode, memory type and ECC mode, GPU driver release and modes, and confidential-computing state into configuration evidence, and run the `hbom-security`, `host-topology` and, when cdxgen ships it, `hardware-isolation` packs. Map their findings to `isolation` with boundary `hardware`. Per host, the report lists each fact collected, each rule outcome and each not-assessed fact with its reason. Done when golden HBOMs from a mitigated host, a host booted with `mitigations=off nosmt` and a host without sysfs data produce, respectively, no finding, the expected findings with the sysfs strings as evidence, and only not-assessed entries.

### D2. Tenancy and grading

Tracked in [dep-scan#762](https://github.com/owasp-dep-scan/dep-scan/issues/762).

A `[tenancy]` table in `depscan.toml` names hosts, node pools or clusters as `single` or `multi` tenant, and triage decisions can set it per finding. Rule rows for `isolation` findings with boundary `hardware` read it as Exposure, read the sysfs state as Presence and Barrier, and grade at most `moderate` when tenancy is not set. Physical attacks are never graded above `low`. Done when the same unmitigated host grades `high` under `multi`, `low` under `single` and `moderate` with a "tenancy not assessed" caveat when unset, and each row has a test.

### D3. GPU driver, container toolkit and CUDA advisories

Tracked in [dep-scan#763](https://github.com/owasp-dep-scan/dep-scan/issues/763).

Match the GPU driver component cdx-hbom and cdxgen emit, with its operating-system qualifier, against vdb's NVIDIA rows; match CUDA runtime versions that blint identifies inside libraries; and link NVIDIA driver and vGPU advisories to the workloads that request the GPU, because a container with `/dev/nvidia*` can reach the kernel driver. Microcode package matches carry the "package installed" wording from the approach. Done when an HBOM from an NVIDIA host with a Linux 535 driver before the fix reports the expected CVEs and a fixed Linux 535.309.01 driver reports none of the Windows-only ranges, and a PyTorch CUDA wheel's CUDA runtime version is matched.

### D4. GPU sharing in clusters

Tracked in [dep-scan#764](https://github.com/owasp-dep-scan/dep-scan/issues/764).

Read the GPU sharing facts cdxgen records from Kubernetes manifests (GPU requests, MIG profiles, DRA claims and their sharing strategy, the device plugin's time-slicing and MPS settings, GPU Operator policy, runtime classes) and run its GPU sharing rules. Report, per node pool, whether workloads from more than one namespace share a GPU without hardware isolation, with the configuration evidence, and a confidential runtime class combined with time-slicing or MIG. Done when fixtures for time-slicing, MPS, MIG and DRA produce one finding each for the time-slicing and MPS cases and none for MIG only, and a cluster without GPU requests produces nothing.

### D5. Corpus and guide

Tracked in [dep-scan#765](https://github.com/owasp-dep-scan/dep-scan/issues/765).

Add golden HBOMs and OBOMs (a mitigated server, an unmitigated server, a host with SMT on and "SMT vulnerable" verdicts, an ECC-off GPU from NVIDIA's July 2025 Rowhammer notice, a host without sysfs data) and the GPU sharing fixtures to the corpus, with negative controls. The documentation gains a guide that lists, per threat class, what dep-scan reports, which tool collects it, and what no scanner can see. Done when the scorer reports hardware isolation precision and recall in CI and the guide's out-of-scope list matches the research table in the plan.

## Upstream dependencies

| Need | Upstream | Needed by |
| --- | --- | --- |
| CPU vulnerability verdicts, hex microcode and hypervisor state | [cdx-hbom#31](https://github.com/cdxgen/cdx-hbom/issues/31) | D1 |
| SMT state and the mitigation tokens of the kernel command line | [cdx-hbom#33](https://github.com/cdxgen/cdx-hbom/issues/33) | D1, D2 |
| Memory type, ECC mode and module vendor on Linux | [cdx-hbom#34](https://github.com/cdxgen/cdx-hbom/issues/34) | D1 |
| GPU driver release, VBIOS, and ECC, MIG, compute and confidential-computing modes | [cdx-hbom#35](https://github.com/cdxgen/cdx-hbom/issues/35) | D1, D3 |
| Confidential-computing host and guest state | [cdx-hbom#36](https://github.com/cdxgen/cdx-hbom/issues/36) | D1 |
| A `hardware-isolation` audit pack with "unknown" siblings | [cdxgen#4995](https://github.com/cdxgen/cdxgen/issues/4995) | D1 |
| A matchable GPU driver identifier | [cdxgen#4997](https://github.com/cdxgen/cdxgen/issues/4997) | D3 |
| GPU sharing facts from Kubernetes manifests, and rules over them | [cdxgen#4987](https://github.com/cdxgen/cdxgen/issues/4987), [cdxgen#4996](https://github.com/cdxgen/cdxgen/issues/4996) | D4 |
| NVIDIA driver ranges kept apart by operating system | [vulnerability-db#330](https://github.com/AppThreat/vulnerability-db/issues/330) | D3 |
| NVIDIA advisories ingested from NVIDIA's CVE records | [vulnerability-db#331](https://github.com/AppThreat/vulnerability-db/issues/331) | D3 |
| NVIDIA repository packages mapped to NVIDIA advisories | [vulnerability-db#328](https://github.com/AppThreat/vulnerability-db/issues/328) | D3 |
| GPU code objects and CUDA and ROCm runtime versions in binaries | [blint#360](https://github.com/owasp-dep-scan/blint/issues/360) | D3 |
| Host target, configuration evidence, assets, audit packs per target | [depscan-analyzers.md](depscan-analyzers.md) D3, D4, D6, D12 | all |

## Order of work

D1 can start with the existing `hbom-security` and `host-topology` packs once the host target lands, and grows as cdx-hbom adds facts. D2 follows D1. D3 waits for the vdb platform split and the driver identifier. D4 waits for cdxgen's manifest parser, which the isolation plan needs too. D5's fixtures are written with D1.

## Risks and open questions

- **Partial mitigations.** "Mitigation: ...; SMT vulnerable" is not a proven barrier. The kernel's string is kept as the evidence and the barrier is at most `likely`.
- **New issues without sysfs files.** Some 2026 AMD issues may not have a sysfs file on current kernels, and Reptar never had one. They are reported through firmware or microcode versions only when a producer has the data, and otherwise not at all; the guide lists them.
- **Rowhammer rules are low precision.** A module vendor and memory type say "possibly affected", never "affected". These rules default to `low` severity.
- **Command lines can hold secrets.** Only the mitigation tokens are recorded, never the whole command line.
- **GPU tenancy is invisible.** Which tenants land on the same GPU is a scheduling fact. The findings describe the configuration ("shared without hardware isolation") and let tenancy and policy decide.

## Outcome

Filled in when the work ends.
