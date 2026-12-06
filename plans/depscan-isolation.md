# dep-scan: host, container and sandbox escape

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/dep-scan/issues/740 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | `depscan-v7.corpus.json` (deployment, image and node fixture sets with labelled escape paths and negative controls, added by D7) |

## Why

This plan is not part of 7.0.0. On 2026-12-06 the maintainer chose the memory-safety analyzer, post-quantum readiness and crypto reachability for the release; the deliverables are Horizon Later with no milestone and are taken up after it.

A container is a set of kernel features, not a wall. Most real container escapes need one of three things: a workload that was given too much (a privileged pod, an added `CAP_SYS_ADMIN`, a `hostPath` of `/` or of the container runtime's socket, `hostPID` with `SYS_PTRACE`, an unconfined seccomp or AppArmor profile), a container runtime with a known escape (runc CVE-2019-5736 and CVE-2024-21626 "Leaky Vessels", the 2025 runc mount races CVE-2025-31133, CVE-2025-52565 and CVE-2025-52881, the NVIDIA Container Toolkit's CVE-2024-0132 and CVE-2025-23266), or a kernel privilege escalation reachable from inside the container (Dirty Pipe CVE-2022-0847, the cgroup v1 `release_agent` escape CVE-2022-0492, nf_tables CVE-2024-1086). Each is a fact about a different place: the deployment manifest, the node's packages and binaries, and the node's kernel and settings. MITRE ATT&CK lists the class as [T1611](https://attack.mitre.org/techniques/T1611/), and the Kubernetes [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) name the settings that prevent most of it.

dep-scan sees none of this today. On 2026-12-06 AI agents found that cdxgen inventories the images a Kubernetes, Helm or Compose file names but keeps no security setting from it (`parseContainerSpecData` and `parseContainerFile` in `lib/ecosystems/parsers-misc.js` keep image names only); the OCI image config is read for `Env` and `Cmd` but not `User`, `ExposedPorts` or `Entrypoint`; file capabilities are never read; the host OBOM's `sysctl_hardening` query covers three settings and none of those that matter for escape; and the `docker_containers` rows that already carry `privileged` and the namespace columns have no rule reading them. cdxgen's `container-risk` pack (CTR-001 to CTR-010) flags escape helpers shipped inside an image, which is the one piece dep-scan already runs. vulnerability-db matches the runc, containerd, BuildKit, kubelet and NVIDIA toolkit advisories by upstream purl, but cannot match the upstream kernel at all (`VDB_IGNORE_LINUX_KERNEL` is on by default and NVD operating-system CPEs are dropped), and matches none of `docker-ce`, `containerd.io` or `nvidia-container-toolkit` as installed from their vendors' repositories. dep-scan has no host or manifest target, no finding category for an escape, and reports kernel CVEs found in a container image against the image, although a container never runs that kernel.

The same class appears outside containers. AI coding agents and MCP servers run tools on a developer's machine, often inside Docker or a sandbox mode the agent's settings choose; an MCP server launched with `docker run --privileged -v /var/run/docker.sock:...` is a container escape by configuration. cdxgen already inventories MCP servers and agent instruction files, but not their launch arguments or sandbox settings.

## Scope

Reading workload, image, node and agent-sandbox facts from the toolchain; joining an image with the manifests that deploy it and the node that runs it; isolation findings with the evidence of each fact; grading those findings with the barriers that apply; attributing kernel and runtime findings to the right target; the agent interface; and a corpus. The facts and rules belong to cdxgen (manifest, Dockerfile, image config, OBOM, the `container-escape` and `obom-runtime` packs), cdx-hbom (hypervisor and IOMMU), blint (kernel modules and runtime binaries), safer-exec (confinement in effect) and vulnerability-db (kernel and vendor-repository matching), and are listed under "Upstream dependencies". dep-scan writes no escape rules ([decision 0004](decisions/0004-depscan-v7-delegate-to-the-toolchain.md)). VM escape from inside a guest, the seccomp or LSM policy actually loaded when no runtime facts were collected, admission-time mutations, and whether an attacker controls an image are out of reach for a scanner; the findings say so instead of guessing.

## Approach

**Three places, one finding.** An escape path needs facts from the workload (how it runs), the image (what is inside) and the node (kernel, runtime, settings). A finding names every fact it rests on, each with its evidence and target, and a fact that was not collected is listed as not assessed. Removing any one fact either removes the finding or lowers its grade. The chaining itself is a rule in cdxgen's `container-escape` pack evaluated over a combined BOM; dep-scan builds the combined input, keeps the evidence and grades the result.

**A container scan cannot speak for the host.** An image scan reports what is in the image (`CTR-*`, setuid helpers, a final stage running as root) and records the node's kernel and runtime as not assessed. A `linux-image-*` or `kernel` package inside an image is not the kernel that runs, so its CVEs are not image findings. Node facts come from a host scan or a supplied node OBOM ([depscan-analyzers.md](depscan-analyzers.md) D6).

**Barriers are facts, not assumptions.** User namespaces (`hostUsers: false`, rootless, `userns-remap`), seccomp `RuntimeDefault`, AppArmor or SELinux enforcing, a gVisor or Kata `runtimeClassName`, and a read-only root file system lower a grade only when a producer reported them. The strongest evidence is the confinement in effect for a running process (`Seccomp`, `NoNewPrivs`, `CapEff` from `/proc/<pid>/status`, through cdxgen and safer-exec); a manifest setting is weaker, because admission controllers can change it.

**Exposure is where untrusted code runs.** An internet-facing service, a CI runner, an image build from an untrusted Dockerfile (the `RUN --mount` vector of the 2025 runc and BuildKit advisories), and an agent or MCP sandbox are the exposed cases. Whether a node runs code from more than one trust domain is set in `depscan.toml` ([decision 0008](decisions/0008-depscan-analyzers.md) point 6).

**Kernel CVEs need grouping.** The Linux kernel CNA assigns thousands of CVEs a year. A node finding reports kernel CVEs grouped by subsystem, with the loaded modules as a weak reach signal, and the distro's own advisory data, never upstream version ranges, decides whether a distro kernel is affected.

## Deliverables

### D1. Workload, image and node facts in the scan

Tracked in [dep-scan#754](https://github.com/owasp-dep-scan/dep-scan/issues/754).

Read the facts cdxgen and the other producers report into configuration evidence ([depscan-analyzers.md](depscan-analyzers.md) D4) and asset subjects (D3 there): workload settings from Kubernetes, Helm and Compose files, Dockerfile facts, the image config's user, ports and entry point, file capabilities and setuid files, and the node's sysctls, LSM state, cgroup version, setuid list and running containers. Add a `manifests` target kind for a directory of deployment files, with the workloads it defines recorded in the input identity. Run the `container-escape` pack on images and manifests and the `obom-runtime` pack on hosts through the registry's audit-pack table, and map their findings to the `isolation` category with the boundary and kind properties. Until the cdxgen facts ship, the analyzer reports the workload settings as not assessed. Done when a fixture deployment with a privileged pod mounting the Docker socket yields an `isolation` finding naming the workload, its container, the image and both settings with file and line, and the same deployment without those settings yields none.

### D2. Image, deployment and node joined: escape-path findings

Tracked in [dep-scan#755](https://github.com/owasp-dep-scan/dep-scan/issues/755).

`depscan scan <dir-with-manifests> --image <ref>... --node-bom <obom>`, or a BOM directory holding all three, builds one combined input, records the three targets in the manifest, and runs the `container-escape` pack's joined rules over it. Each escape-path finding lists its facts (for example: runc in the node OBOM inside the CVE-2025-31133 range, a workload without `hostUsers: false` running as root, and no AppArmor profile), each with its target, evidence and producer, and the facts that were not collected. Done when the fixture set (a Deployment, its image and a node OBOM) produces one escape-path finding whose evidence lists the three facts with paths, removing any one fact removes the finding or lowers its grade, and running with only the manifests reports the node facts as not assessed.

### D3. Grading isolation findings

Tracked in [dep-scan#756](https://github.com/owasp-dep-scan/dep-scan/issues/756).

Add rows to the exploitability rule table ([depscan-analyzers.md](depscan-analyzers.md) D7) for the `isolation` category. Presence: the escape primitive in the workload configuration, or a vulnerable runtime or kernel on the node. Reach: whether the workload gets the primitive (privileged, the capability, the mount, the device). Exposure: untrusted code in the container (an internet-facing service from the exploitability plan's entry points, a CI runner, an untrusted build, an agent sandbox), or more than one trust domain on the node from `depscan.toml`. Barrier: user namespaces, seccomp, AppArmor or SELinux, a sandboxed runtime class, a read-only root file system, with the confinement in effect ranked above a manifest setting. An axis without a fact is `not_assessed`. Done when each row has a test, a privileged pod on a node with no node facts grades at most `moderate`, and the same pod with node facts showing a vulnerable runc and no user namespaces grades `high`.

### D4. Kernel and runtime findings on the right target

Tracked in [dep-scan#757](https://github.com/owasp-dep-scan/dep-scan/issues/757).

Kernel package matches inside a container image are marked not applicable to the image, with a coverage note that the node kernel is not assessed unless a node OBOM was given. On a host or node target, the running kernel (the component cdxgen marks as running, not every installed kernel package) is matched through distro advisories, its CVEs are grouped by subsystem in the report, and a CVE in a module that is not loaded and is blacklisted is graded lower with that evidence. Container runtimes and the NVIDIA Container Toolkit found on a node, from packages or from blint's binary identification, are matched and linked to the workloads that use them (GPU requests for the toolkit). Done when an image that ships `linux-image-*` reports no kernel CVE as an image finding, a node OBOM with a vulnerable kernel reports grouped kernel findings, and a node with `nvidia-container-toolkit` 1.17.7 and a GPU workload reports CVE-2025-23266 linked to that workload.

### D5. Agent and MCP sandboxes

Tracked in [dep-scan#758](https://github.com/owasp-dep-scan/dep-scan/issues/758).

Read the MCP server launch arguments and agent sandbox settings that cdxgen records, and run its agent and MCP rule packs, so a privileged or socket-mounting MCP launch, a host network MCP container, or an agent configured to run without a sandbox (for example Codex `sandbox_mode = "danger-full-access"`, or a Claude Code permission mode that skips approval) is an `isolation` finding with boundary `agent-sandbox`. Done when a fixture `.mcp.json` with a privileged Docker launch and a fixture agent configuration without a sandbox each produce one finding naming the file and setting, and secrets in the launch arguments never appear in the finding.

### D6. The isolation view for people and agents

Tracked in [dep-scan#759](https://github.com/owasp-dep-scan/dep-scan/issues/759).

`depscan report` gains an isolation section at `--level 2` and the HTML report a section grouped by boundary and target, each finding showing its facts, its barriers and what was not assessed. `depscan query` and the MCP `list_findings` tool filter by `boundary=` and `asset_type=workload`. A `depscan-isolation` agent skill reads a saved scan, explains the escape paths in plain words, and proposes the manifest change that removes each one (drop the capability, remove the mount, set `hostUsers: false`, add a seccomp profile), applying nothing without consent. The documentation gains an isolation guide that states what a scanner cannot see. Done when an eval answers "which workloads can reach the host, and what removes each path" from a saved scan without running a tool, and the guide's commands run as written in CI.

### D7. Isolation corpus

Tracked in [dep-scan#760](https://github.com/owasp-dep-scan/dep-scan/issues/760).

Add fixture sets to `depscan-v7.corpus.json`: deployments for each Pod Security Standards baseline and restricted violation, a Compose file with a socket mount, images with and without a `USER`, node OBOMs with vulnerable and fixed runc, a host with permissive sysctls, an MCP configuration, and negative controls for each (a privileged system DaemonSet in `kube-system` is labelled as expected, not as a false positive to suppress silently). Done when the scorer reports isolation precision and recall per boundary in CI and a change that loses a labelled escape path fails the gate.

## Upstream dependencies

| Need | Upstream | Needed by |
| --- | --- | --- |
| Workload security settings from Kubernetes, Helm, Compose and Podman files, linked to the images they run | [cdxgen#4987](https://github.com/cdxgen/cdxgen/issues/4987) | D1, D2 |
| Dockerfile `USER`, `RUN --mount`, `RUN --security=insecure`, `setcap` and setuid steps | [cdxgen#4988](https://github.com/cdxgen/cdxgen/issues/4988) | D1 |
| Image config `User`, `ExposedPorts`, `Entrypoint`, `Volumes`, labels, and file capabilities for every image file | [cdxgen#4989](https://github.com/cdxgen/cdxgen/issues/4989) | D1 |
| A `container-escape` rule pack over workload, image and node facts | [cdxgen#4990](https://github.com/cdxgen/cdxgen/issues/4990) | D1, D2 |
| Escape-relevant OBOM facts (sysctls, LSM, cgroup version, setuid list, container mounts, a matchable running-kernel component) | [cdxgen#4991](https://github.com/cdxgen/cdxgen/issues/4991) | D1, D4 |
| `obom-runtime` rules over running containers and host preconditions | [cdxgen#4992](https://github.com/cdxgen/cdxgen/issues/4992) | D1 |
| MCP launch arguments, agent sandbox settings and their rules | [cdxgen#4993](https://github.com/cdxgen/cdxgen/issues/4993) | D5 |
| Confinement in effect for running processes | [cdxgen#4994](https://github.com/cdxgen/cdxgen/issues/4994), [safer-exec#27](https://github.com/cdxgen/safer-exec/issues/27) | D3 |
| Linux kernel modules and kernel images in binaries | [blint#361](https://github.com/owasp-dep-scan/blint/issues/361) | D4 |
| Container runtime binaries identified with versions, including C runtimes and `(devel)` Go builds | [blint#362](https://github.com/owasp-dep-scan/blint/issues/362) | D4 |
| The upstream kernel made matchable in an opt-in flavor | [vulnerability-db#327](https://github.com/AppThreat/vulnerability-db/issues/327) | D4 |
| Vendor-repository packages of runtimes and the NVIDIA toolkit mapped to their advisories | [vulnerability-db#328](https://github.com/AppThreat/vulnerability-db/issues/328) | D4 |
| Coverage for landmark escape CVEs and repository-only runtime advisories | [vulnerability-db#329](https://github.com/AppThreat/vulnerability-db/issues/329) | D4, D7 |
| Hypervisor and IOMMU facts | [cdx-hbom#31](https://github.com/cdxgen/cdx-hbom/issues/31), [cdx-hbom#37](https://github.com/cdxgen/cdx-hbom/issues/37) | D3 |
| Host target, assets, configuration evidence, grading of every category | [depscan-analyzers.md](depscan-analyzers.md) D3, D4, D6, D7 | all |

## Order of work

D4's image half (kernel packages in images) can start now. D1 starts when cdxgen's workload and OBOM facts land, and the analyzers plan's D2 to D6 are in. D2 and D3 follow D1. D5 can start with cdxgen's agent facts, independently of the rest. D6 and D7 run alongside D2 and D3; D7's fixtures are written first so each deliverable is measured.

## Risks and open questions

- **Installed is not running.** Several kernels are installed on most hosts, and a runtime package may not be the one in use. Only the component cdxgen marks as running is matched as the running kernel.
- **Distro backports.** Upstream kernel version ranges mark patched distro kernels as vulnerable. Distro advisories decide distro kernels; the upstream kernel flavor in vdb applies only to kernels without a distro.
- **Privileged by design.** CNI, storage and monitoring DaemonSets are privileged on purpose. They are reported, with the boundary and the workload's namespace, and suppressed through triage decisions, not through dep-scan defaults.
- **Mitigations change applicability.** Some advisories name a setting that removes the risk (CDI mode for the NVIDIA toolkit, a blacklisted module, user namespaces). When the producer reports the setting it is a barrier; when it does not, the finding says the setting was not assessed.
- **Old CVEs without rows.** A fixture built on CVE-2019-5736 or Dirty COW passes silently if vdb has no rows for them. The corpus checks that each labelled CVE resolves in vdb before it scores dep-scan.
- **osquery needs privileges.** An unprivileged host scan hides tables; the coverage entry names them.

## Outcome

Filled in when the work ends.
