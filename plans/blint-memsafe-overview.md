# Binary memory-safety analysis in blint (overview)

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/291. Each plan below has its own epic, a sub-issue of this one. |
| Owner | @prabhu |
| AI use | Auto: an implementation agent writes each deliverable, a reviewing agent re-runs its claims against the corpus, refactors and opens the pull request, and a maintainer approves |
| Corpus | [blint-memsafe.corpus.json](blint-memsafe.corpus.json) |

## Why

Out-of-bounds writes, use after free and integer errors that size a buffer are still the largest group of exploited vulnerabilities in native code. CISA, NSA and their partners ask software producers to publish memory-safety roadmaps and to measure how much of what they ship is written in memory-safe languages and protected by compiler mitigations ([The Case for Memory Safe Roadmaps](https://www.cisa.gov/resources-tools/resources/case-memory-safe-roadmaps), 2023; [Memory Safe Languages: Reducing Vulnerabilities in Modern Software Development](https://media.defense.gov/2025/Jun/23/2003742198/-1/-1/0/CSI_MEMORY_SAFE_LANGUAGES_REDUCING_VULNERABILITIES_IN_MODERN_SOFTWARE_DEVELOPMENT.PDF), 2025).

Much of that code reaches users only as binaries: vendor libraries, container image layers, mobile apps, drivers and firmware. atom and chen now analyse C and C++ source for memory-safety defects (`atom memory-safety`, 37 rules), and dep-scan v7 runs them ([depscan-v7-memory-safety.md](depscan-v7-memory-safety.md)). For a binary without source, blint is the only tool in the family that can answer, and today it answers only part of the question. It reports whether a binary was built with PIE, NX, RELRO, stack canaries, FORTIFY, CET, CFG and similar mitigations, and for every ELF file whether sanitizers or Clang CFI are present ([blint#273](https://github.com/owasp-dep-scan/blint/issues/273)). It reports no memory-safety defect in machine code, no per-function coverage of those mitigations, and nothing about which parts of a binary are written in a memory-safe language.

This set of plans adds binary-level memory-safety analysis to blint for every format and architecture it parses: facts about how a binary was built and how much of it each mitigation covers, and findings for defects that the machine code proves.

## What the research says

Four surveys were made for these plans: an audit of blint's source at `main` 40d2592, a review of binary memory-safety analysis in the literature and in maintained tools, a reference of how each mitigation shows in a binary, and a survey of ground-truth datasets. Their conclusions shape every deliverable.

**Precision is the hard part, and published tools rarely reach it.** angr's value-set buffer-overlap detector had an 82.8% false-positive rate on the DARPA CGC binaries (27 true, 130 false) ([SoK: The Art of War](https://sites.cs.ucsb.edu/~vigna/publications/2016_SP_angrSoK.pdf), IEEE S&P 2016). The only independent measurement of [cwe_checker](https://github.com/fkie-cad/cwe_checker) found 50.3% precision on Juliet CWE-121, partly because its CWE-676 reports were counted, and BinAbsInspector found 8 of 1,762 vulnerable cases ([BASICS](https://arxiv.org/abs/2511.19670), Computers & Security 2025). Firmware taint tools are right on a third to a half of hand-checked samples: SaTC 683 of 2,084 alerts ([USENIX Security 2021](https://www.usenix.org/system/files/sec21-chen-libo.pdf)), Operation Mango 47% for buffer overflows ([USENIX Security 2024](https://www.usenix.org/system/files/usenixsecurity24-gibbs.pdf)). Arbiter's true-positive share ranged from 8% for format strings to 44% for incorrect buffer sizes ([USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/vadayath)).

**The reasons are known, and cwe_checker's own documentation lists most of them.** It cannot tell apart two objects in one stack frame, so it only catches overflows that leave the whole frame; when unsure it uses the smallest bound it found; its use-after-free check assumes `realloc` always frees and is not path-sensitive; and its integer-overflow check looks only for a multiplication in the block before `malloc`. BinAbsInspector's design (memory split into regions, values as a region plus an offset, a size-limited value set that widens to unknown and carries a taint bit) is the right model for a lightweight interpreter ([Technical Details](https://github.com/KeenSecurityLab/BinAbsInspector/wiki/Technical-Details)); value-set analysis and abstract locations come from [Balakrishnan and Reps, CC 2004](https://research.cs.wisc.edu/wpis/papers/cc04.pdf).

**So blint goes precision first.** In expected precision order: facts about the build (close to 100%), overflows at library call sites where both the length and the destination's extent are constants (90% or better), use after free and double free that hold on every path inside one function, allocation results used before a NULL check, format strings that come from a parameter, and size arithmetic that reaches an allocation. Generic buffer-overlap detection by value sets and inter-procedural taint across a firmware image are not built; their measured precision is below what a linter can ship by default.

**Each mitigation has binary evidence, but flags and evidence differ.** The mitigation reference assembled for these plans lists, per format and architecture, the section, note, load-config field, import or instruction that proves each mitigation, from compiler manuals, ABI specifications, Microsoft Learn, Apple and Android documentation, the [OpenSSF Compiler Options Hardening Guide](https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html), and the source of checksec, `hardening-check`, BinSkim and winchecksec. Building the corpus confirmed what it predicts: `-fcf-protection` and `-mbranch-protection=standard` executables carry `endbr64` and `bti` instructions but no property note when the C library's start files lack it; musl has no FORTIFY; and zig's mingw-w64 cannot link `-mguard=cf`. A checker must report what the binary has, not what the build asked for.

**blint has a substrate to build on, with known gaps.** It discovers functions from unwind tables and `.pdata`, builds a per-function CFG, and runs a fixed-point interpreter over registers and stack slots (`blint/lib/absint.py`) for stack strings and call-site arguments. But it works on text from nyxstone with a comma-splitting operand parser, its values are a flat constant lattice, its memory model covers frame bytes only, calls do not affect memory, call-site arguments exist only for x86-64 and AArch64, the CFG is wrong on ARM32, RISC-V and PowerPC, calls through `.plt.sec` stay unnamed on CET-enabled x86-64 builds, only the first slice of a universal Mach-O is disassembled, and there is no DWARF reader, no SARIF output and no finding shape that can carry a trace.

## Scope

In scope, for ELF, PE (native, the native parts of mixed-mode .NET, drivers), Mach-O (including universal and arm64e), WebAssembly, and the native code inside Android and iOS apps:

- facts: mitigations and their per-function coverage, build records, sanitizers and checks left in shipped code, language breakdown and cross-language calls;
- findings: memory-safety defects that the machine code proves, with a trace, a CWE, a confidence and a stable id;
- architectures in this order: x86-64 and AArch64, then i386 and ARM32/Thumb, then RISC-V 64, MIPS and PowerPC 64 LE; s390x and others get facts only;
- outputs: blint's JSON, SARIF 2.1.0, the Python API, and the fields dep-scan reads for its memory-safety plan (D5 hardening posture, [dep-scan#617](https://github.com/owasp-dep-scan/dep-scan/issues/617); D6 correlation, [dep-scan#618](https://github.com/owasp-dep-scan/dep-scan/issues/618)).

Out of scope: dynamic analysis, fuzzing and symbolic execution; decompilation; a model of the operating system or of a whole firmware image; inter-procedural taint from network input to sinks across processes; generic value-set buffer-overlap detection; .NET IL; any LLM in the analysis path; and a new dependency on Ghidra, angr, Binary Ninja or a GPL library.

## How the analysis is built

```
parse (LIEF, wasm-tools)  ->  discover functions (symbols, unwind, .pdata, prologues)
   ->  decode instructions (nyxstone fork, into blint's own operand model)
   ->  CFG per function (per-architecture terminators, delay slots, jump tables)
   ->  name calls (PLT and .plt.sec, stubs, IAT, delay imports, blintdb for static code)
   ->  engine: regions + offsets, bounded value sets, frame objects, API summaries,
       bottom-up function summaries, budgets and "not assessed" records
   ->  detectors (rules as conditions over engine facts)   +   facts (mitigations, coverage, languages)
   ->  findings and facts in JSON, SARIF and blint.api; debug info adds source lines when present
```

nyxstone stays the only decoder, through the AppThreat fork published as `appthreat-nyxstone`, which returns structured instructions and ships wheels; blint's operand model is filled from that result, with its text parsers kept as the fallback for upstream nyxstone ([decisions/0005](decisions/0005-blint-structured-decoder.md)). The rules for what a detector may report are in [decisions/0006](decisions/0006-blint-memsafe-precision-first.md).

## The plans

| plan | epic | what |
| --- | --- | --- |
| [blint-memsafe-foundation.md](blint-memsafe-foundation.md) | [blint#292](https://github.com/owasp-dep-scan/blint/issues/292) | structured decoding, CFG and ABI on every architecture, call naming, debug info, the finding model and SARIF, universal Mach-O |
| [blint-memsafe-facts.md](blint-memsafe-facts.md) | [blint#293](https://github.com/owasp-dep-scan/blint/issues/293) | build records, per-function mitigation coverage, branch protection and CFI on every ELF, sanitizers and traps in shipped code, PE and Mach-O hardening rules, language breakdown, WebAssembly posture, and the fact errors the probes found |
| [blint-memsafe-engine.md](blint-memsafe-engine.md) | [blint#294](https://github.com/owasp-dep-scan/blint/issues/294) | the memory model and value domain, frame objects, the fixed point with call effects, API summaries, function summaries, architecture coverage |
| [blint-memsafe-detectors.md](blint-memsafe-detectors.md) | [blint#295](https://github.com/owasp-dep-scan/blint/issues/295) | the detector families in precision order, and their coverage against ten other analysers |
| [blint-memsafe-formats.md](blint-memsafe-formats.md) | [blint#296](https://github.com/owasp-dep-scan/blint/issues/296) | WebAssembly, Rust/Go/Swift boundaries, statically linked and stripped code, platform specifics, UEFI modules |
| [blint-memsafe-evaluation.md](blint-memsafe-evaluation.md) | [blint#297](https://github.com/owasp-dep-scan/blint/issues/297) | the corpus in blint, corpus gates, precision review on real binaries, budgets, documentation, dep-scan contract and the release |

All issues are in blint's `v4.2.0` milestone and on the [OWASP dep-scan roadmap](https://github.com/orgs/owasp-dep-scan/projects/1) with Area "Memory safety".

## Order of work

```
wave 0  evaluation D1 (corpus and scorer in blint) | foundation D6 (finding model, SARIF) | foundation D5 (debug info)
        | facts D8 (the RELRO, FORTIFY and PE canary errors the probes found)
wave 1  facts D1-D5 | foundation D1 (decoder) | foundation D3 (call naming) | foundation D2 for x86-64 and AArch64
wave 2  engine D1-D4 on x86-64 and AArch64 | foundation D2 and D4 for i386 and ARM32 | facts D6-D7 | foundation D7
wave 3  detectors D1, D2, D4 | engine D5 | formats D2 | evaluation D2 (gates)
wave 4  detectors D3, D5, D7, D8, D9, D10 | engine D6 (i386, ARM32, then RISC-V, MIPS, PowerPC) | formats D3, D4
wave 5  detectors D6, D11, D12 | formats D1 (WebAssembly) | evaluation D3, D4
wave 6  evaluation D5 (documentation, dep-scan contract, blint 4.2.0)
later   formats D5 (UEFI modules, after blint#264)
```

Facts come first because they are precise, cheap and independent of the engine, and dep-scan's hardening posture work waits on them. The finding model and the corpus come before any detector, so that the first detector is measured on the day it lands.

## Targets and how work is checked

Every deliverable is gated by blint's tests and, where it changes analysis results, by the corpus. The rules are in [decisions/0006](decisions/0006-blint-memsafe-precision-first.md); in short:

1. A detector ships on by default only when its precision on the corpus is at least 90% (labelled findings over all its findings) on Juliet and the hand-written fixtures, stripped and unstripped, at `-O0` and `-O2`, on every architecture it claims, and when a hand-read sample of its findings on the precision arms is at least 90% correct. Below that it ships off by default and says so in its rule metadata.
2. A finding on a negative control (a `@nofinding` line or a Juliet `good` function) fails the pull request, whatever the recall gain.
3. A failure must not look like a clean result. A function the engine could not analyse (no CFG, budget, unknown architecture, decoder error) is recorded as not assessed, with the reason, never as zero findings. An unknown architecture never falls back to another architecture's model.
4. Recall is reported, per CWE and per `needs` capability, but never traded for precision.
5. When the scorer is wrong, fix the scorer, never the product to fit it.

Corpus runs happen on the maintainers' laptop or Mac mini when needed, never in CI, and favour quick iterations: one build or the subset while working, the full corpus only for a default-on proposal, at the end of an epic and before the 4.2.0 release. Each pull request that changes analysis results states the before and after numbers of the corpus gates for the formats and architectures it touches, from `tests/scripts/memsafe_score.py` (evaluation D1), and lists every new finding on a precision arm with a one-line verdict.

## How agents pick up work

Each deliverable is a sub-issue of its plan's epic. Issues ready for an agent have Status Ready and the `needs agent` label; an issue blocked by another lists it under "Blocked by" and stays in Backlog until that clears. An implementation agent takes one issue, reads its plan section and this overview, works on a branch named after the issue (for example `memsafe/foundation-decoder`), and opens one pull request against `main` that closes it. A reviewing agent re-runs every claim in the pull request, runs the corpus gates itself, checks the three properties in dep-scan's [How work is checked](depscan-v7-overview.md#how-work-is-checked), and refactors on the same branch or sends the work back. A maintainer approves and the merge queue merges. Pull requests carry the `ai-auto` label and follow the organization's [contributing guide](../CONTRIBUTING.md).

blint-specific rules for agents, in addition to blint's `AGENTS.md`:

- Iterate on the smallest input that shows the behaviour: one fixture, one architecture, one test module with `--no-cov`, under `timeout`. Run the full test suite once, at the end, and the full corpus only when the issue asks for it.
- Write the negative control before the detector. A detector without a correct look-alike in the corpus that it stays silent on is not reviewable.
- No rule decides from a function's name. Behaviour comes from imports, symbols that name library functions, API summaries, inferred function summaries and debug information.
- Keep intermediate analysis state out of the metadata JSON; `--disassemble` output is already 24 to 26 MB for 1 to 1.5 MB inputs.
- Check Windows path handling in every file-system change and every test, as `AGENTS.md` asks.

## Corpus

The ground truth lives outside blint's git history, described by [blint-memsafe.corpus.json](blint-memsafe.corpus.json). It is a local checkout that maintainers build with its own scripts and is not published; blint's tests carry a small tier-1 subset (evaluation D1). It has six tiers:

| Tier | Content | Labels |
| --- | --- | --- |
| 1 | 61 hand-written C and C++ fixtures (49 from the atom and chen memory-safety corpus and 12 binary-shaped ones) built by zig, GCC 14, Xcode clang and the Android NDK for 26 targets at `-O0` and `-O2`, plus a hardened `-O2` build for 7 targets: 3,530 binaries and a stripped twin of each | `@expect`/`@nofinding` lines carried to addresses through each build's DWARF; labels the optimiser removed are marked absent |
| 1m | one probe program built 219 ways, once per mitigation setting | facts observed with LLVM's tools, beside the flags that asked for them |
| 1l | Rust and Go fixtures (FFI copies, raw-pointer writes, cgo), 17 builds for Linux, Windows, macOS and WebAssembly, optimised and unoptimised | as tier 1 |
| 2 | a stratified sample of NIST Juliet C/C++ 1.3: 468 single-file cases over 20 CWEs, without the cases the SARD 1.3.1 errata and the Frama-C SATE VI patches correct, built for 12 targets at `-O0` and `-O2` (11,232 binaries) | `bad` and `good` functions |
| 3 | ten CVEs in zlib, lz4, expat, OpenSSL, curl, libpng, cJSON, libtiff and stb_image, built at the vulnerable and the fixed commit for 7 targets (280 builds) | the vulnerable lines derived from the upstream fix; the fixed build is a negative control |
| 4 | 63 packages (1,116 binaries) with published debug symbols where they exist: Debian trixie for five architectures, Alpine, Fedora (with annobin notes in its debuginfo), Git for Windows with PDBs, Windows DLLs and Homebrew bottles | none; findings are read by hand |

Scores come from one scorer for all tiers. It maps a finding's address to source lines through the build's line table, including inlined calls, so a finding in a stripped binary is scored against its unstripped twin.

## Risks and open questions

- **Optimised code moves and deletes defects.** At clang `-O2` about a third of the hand-written labels have no instruction at all (clang removed a dead `malloc`, `memset` and mismatched `free`), against an eighth at GCC `-O2`. The truth marks them absent rather than missed, and recall is reported per optimisation level.
- **The text parsers miss a form.** blint's parsers may not understand a rare encoding (newer AArch64 extensions, RISC-V vendor extensions). A function with an instruction that is not parsed is not assessed, and the corpus report in foundation D1 lists every such form.
- **Cost on large binaries.** Function-level budgets and a per-binary budget bound the work, and the evaluation plan measures that the budgets hold on large real binaries without timing runs.
- **Statically linked, stripped code** has no import names, so API summaries do not apply until the library functions are identified (formats D3). Until then those binaries get facts and only the findings that need no API knowledge.
- **Licences of corpus builds.** The full corpus is for local measurement and is not redistributed. The subset in blint's tests holds the project's own fixtures with the runtime pieces zig and Xcode link into them, as its README lists.

## Research behind these plans

The four reports are kept with the working material for these plans and are summarised above. The sources that carried most weight: the cwe_checker module documentation (Fraunhofer FKIE); BinAbsInspector's technical notes (Tencent KeenLab); [SoK: The Art of War](https://sites.cs.ucsb.edu/~vigna/publications/2016_SP_angrSoK.pdf) (IEEE S&P 2016); [Arbiter](https://www.usenix.org/conference/usenixsecurity22/presentation/vadayath) (USENIX Security 2022); [Operation Mango](https://www.usenix.org/system/files/usenixsecurity24-gibbs.pdf) (USENIX Security 2024); [Analyzing Memory Accesses in x86 Executables](https://research.cs.wisc.edu/wpis/papers/cc04.pdf) (CC 2004); [BASICS](https://arxiv.org/abs/2511.19670) (Computers & Security 2025); glibc's [Source Fortification](https://sourceware.org/glibc/manual/latest/html_node/Source-Fortification.html); the [annobin and annocheck tests](https://sourceware.org/annobin/annobin.html/The-tests.html); the [BinSkim rules](https://github.com/microsoft/binskim/blob/main/docs/BinSkimRules.md); the Arm [SYSV ABI for AArch64](https://github.com/ARM-software/abi-aa/blob/main/sysvabi64/sysvabi64.rst) and [MemTag ABI](https://github.com/ARM-software/abi-aa/blob/main/memtagabielf64/memtagabielf64.rst); the [RISC-V ELF psABI](https://github.com/riscv-non-isa/riscv-elf-psabi-doc/blob/master/riscv-elf.adoc); Clang's [UBSan](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html), [bounds safety](https://clang.llvm.org/docs/BoundsSafety/BoundsSafety.html) and [libc++ hardening](https://libcxx.llvm.org/Hardening.html) documentation; Apple's [Memory Integrity Enforcement](https://security.apple.com/blog/memory-integrity-enforcement/); and the nyxstone repository, with capstone and pypcode considered as test oracles.

## Changes to the plans

None yet.

## Outcome

Filled in when the work ends.
