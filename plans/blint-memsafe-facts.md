# blint memory safety: facts and mitigation coverage

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/293 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | [blint-memsafe.corpus.json](blint-memsafe.corpus.json), tier 1m (mitigation probes), tier 1l and tier 4 |

## Why

Facts about how a binary was built are the most precise memory-safety information blint can give, and the first thing dep-scan's hardening posture work ([dep-scan#617](https://github.com/owasp-dep-scan/dep-scan/issues/617)) and its exploitability Barrier axis read. blint at `main` 40d2592 already covers more than its public rule list suggests: PIE, NX, writable and executable segments, RELRO, canaries for ELF, Mach-O and PE, FORTIFY with the glibc, musl and bionic outcomes, RPATH, x86 CET bits for every x86 ELF, stack-clash protection under `--disassemble`, sanitizer runtimes and Clang CFI for every ELF, the PE `DllCharacteristics` and `GuardFlags` (CFG, XFG, RFG, retpoline, CastGuard, SafeSEH, GS, CET compatibility, export suppression), Mach-O hardened runtime and arm64e, and on Android BTI, PAC, GCS, MTE, shadow call stack and 16 KB pages.

Three things are missing. blint reports presence, not coverage: "the binary links `__stack_chk_fail`" does not say whether the function that copies network input into a stack buffer has a canary. Several mitigations leave little trace in code (FORTIFY level 3, `-ftrivial-auto-var-init`, `-fstrict-flex-arrays`, `_GLIBCXX_ASSERTIONS`, GCC's `-fhardened`) and can only be proven from build records. And blint says nothing about the share of a binary written in a memory-safe language, which is what the 2023 and 2025 CISA and NSA guidance asks producers to measure.

The mitigation probes in the corpus (tier 1m) show why every fact must come from the binary and not from what a build is assumed to do: an executable built with `-fcf-protection=full` or `-mbranch-protection=standard` has `endbr64` or `bti` in its functions but no property note when the C library's start files were built without one, because the linker ANDs the property over every input; `-D_FORTIFY_SOURCE=3` against musl produces no `__*_chk` call at all.

Comparing blint's current facts with the observed facts of the 217 probe binaries (`tools/compare_facts.py` in the corpus) shows they agree on canary, PIE, NX, sanitizers and CET for every ELF and on canary and PIE for every Mach-O, with two errors: blint reports partial RELRO for every binary linked with `-z norelro` (11 binaries), because `parse_relro` in `blint/lib/binary_common.py` tests the result of LIEF's `get(GNU_RELRO)` against `lief.lief_errors` and LIEF 1.0 returns `None`; and it reports FORTIFY for a binary that links zig's ThreadSanitizer runtime, whose `__*_chk` interceptors are defined, not imported. It also reports no canary and no FORTIFY for mingw-w64 PE builds, whose `__stack_chk_fail` and `__*_chk` functions are linked in statically from `libssp`: the probe's `canary-strong` build calls `__stack_chk_fail` five times and its `baseline` build never, but both contain the function.

## Scope

Facts only. None of these deliverables produces a defect finding, and none raises a finding's confidence ([decisions/0006](decisions/0006-blint-memsafe-precision-first.md)). Where a fact becomes a hardening check (a rule in `blint/data/rules.yml`), the check states the evidence it read.

## Deliverables

### D1. Build records

Read the records that compilers and linkers leave: annobin notes (`.gnu.build.attributes` OPEN and FUNC notes, string notes in newer annobin; FORTIFY level, stack protector mode, stack clash, CF protection, PIC/PIE, `_GLIBCXX_ASSERTIONS`, auto var init, flex-array strictness, optimisation level), `.GCC.command.line` from `-frecord-gcc-switches` and `-frecord-command-line`, `DW_AT_producer` switches and `DW_AT_language` per compile unit (through foundation D5), the `.comment` section, and Go build info settings (`CGO_ENABLED`, `-race`, `-msan`, `-asan`, `-buildmode`), which blint already parses. Report them per compile unit and summarise per binary, and say for each mitigation whether the answer came from a record, from code, or could not be determined.

Done when the tier-1m GCC builds report the FORTIFY level, stack protector mode, stack clash and `-fhardened` from their DWARF producer strings, when the Fedora 43 coreutils debuginfo files from the precision arms (Fedora keeps the annobin notes there, not in the shipped binaries) report the same facts as `annocheck` for the tests both cover (the pull request lists the comparison), and when a binary with no records says "not determined" rather than "off".

### D2. Per-function mitigation coverage

Report, per binary and per function, the ratios that move a report from "the flag was on somewhere" to "this much of the risky code is protected":

| Ratio | Protected | Out of |
| --- | --- | --- |
| canary | functions with a guard load and a failure call | functions whose frame holds an array or whose frame address escapes, using the compiler's own `-fstack-protector-strong` rule |
| FORTIFY | calls to `__*_chk` | calls to the fortifiable functions, fortified or not |
| landing pads | functions that start with `endbr64`, `endbr32`, `bti c`/`bti jc` or RISC-V `lpad` | address-taken and exported functions |
| return protection | non-leaf functions with PAC sign and authenticate pairs, a shadow call stack (`x18`), or PowerPC `hashst`/`hashchk` | non-leaf functions |
| CFG | indirect calls through the guard dispatch pointer | all indirect calls in PE images |
| stack clash | large-frame functions with probes | functions whose frame exceeds the probe interval |

Report the unprotected risky functions by name. A coverage ratio needs `--disassemble`; without it the fact is "not determined".

Done when, on tier 1m, the canary ratio is 0 for the `baseline` builds and matches the number of functions with arrays for `canary-strong`, the FORTIFY ratio is 0 for the `baseline` builds and above 0 for `fortify-1` to `fortify-3` on glibc, the landing-pad ratio is above 0 for the `cet-full` and `branch-protection-standard` builds even where their property note is missing, and the stack-clash ratio separates `stack-clash` from `baseline` on x86-64 and AArch64.

### D3. Branch protection and CFI facts for every ELF

Move the AArch64 GNU property decoding (BTI, PAC, GCS) out of the Android-only path so that Linux and other arm64 ELF files get it; read the PAuth ABI marking (`GNU_PROPERTY_AARCH64_FEATURE_PAUTH`) and the generic MemTag dynamic tags (`DT_AARCH64_MEMTAG_MODE`, `DT_AARCH64_MEMTAG_HEAP`, `DT_AARCH64_MEMTAG_STACK`) beside the Android memtag note; read the RISC-V CFI property (`GNU_PROPERTY_RISCV_FEATURE_1_AND`, Zicfilp and Zicfiss bits); and report kCFI from its checks before indirect calls. For each, report the note and the instruction evidence separately, because one can exist without the other.

Done when every tier-1m AArch64 build reports BTI and PAC from the note and from instructions, and the `branch-protection-standard` executable reports instructions without the note, while `branch-protection-forced` reports both; when the Android `memtag-sync` and `memtag-async` builds report their mode; and when `kcfi` builds report kCFI and `baseline` builds do not.

### D4. Sanitizers and checks left in shipped code

Add a check that a release binary contains a sanitizer runtime or instrumentation (ASan, HWASan, MSan, TSan, UBSan with its runtime, coverage and libFuzzer markers), because a shipped sanitizer widens the attack surface and points to a debug build. Decode the checks whose trap encodes their kind (x86 `ud1l kind(%eax),%eax`, AArch64 `brk #0x55kk` for UBSan and `-fbounds-safety`, `brk #0x8xxx` for kCFI) and report bounds-check and overflow-check density per function. Report C++ standard library hardening (`std::__glibcxx_assert_fail` for `_GLIBCXX_ASSERTIONS`, libc++ hardening mode traps and verbose-abort calls) and `-ftrivial-auto-var-init` where the code shows it, each as "likely" when the evidence is a pattern rather than a record.

Done when the tier-1m `asan`, `msan`, `tsan` and `ubsan-runtime` builds fire the shipped-sanitizer check, `ubsan-trap` and `bounds-trap` builds report trap-based checks with their kinds on x86-64 and AArch64, `libcxx-hardening-fast` and `glibcxx-assertions` builds report library hardening and their `-none` twins do not, and no `baseline` build reports any of these.

### D5. PE, Mach-O and Android hardening rules

Turn facts that blint already parses into rules, and add the missing ones: PE CET shadow stack compatibility (`CETCOMPAT`), `/guard:ehcont`, and the XFG and CastGuard bits as reported properties (Microsoft Learn documents neither; say so in the rule text); Mach-O typed allocation (`_malloc_type_*` imports), the hardened-process and checked-allocation entitlements that opt into Memory Integrity Enforcement, and hardened runtime exception entitlements that weaken W^X (`allow-jit`, `allow-unsigned-executable-memory`, `disable-executable-page-protection`); and the Android 16 KB rule that the end of RELRO is 16 KB aligned, beside the page-size check blint already has.

Done when each rule fires on a test binary that has the property and not on its twin without it, when the Mach-O entitlement rules are tested on signed tier-1m builds, and when `docs/RULES.md` lists every new rule with its evidence and source.

### D6. Languages, cross-language calls and allocators

Report a language breakdown per binary: code bytes and functions attributed to C, C++, Rust, Go, Swift, Zig, D, Nim and .NET, from symbol mangling (Itanium `_Z`, MSVC `?`, Rust legacy and v0, Swift `$s`, D `_D`), runtime markers (Go build info and pclntab, Swift sections, Rust panic and allocator shims), and `DW_AT_language` when present. Report the calls that cross from a memory-safe language into C or C++ (Rust `extern "C"` imports, cgo's `crosscall2` and `_cgo_` symbols, Swift calls into C), which is the most a binary can say about `unsafe` regions, since compilers write no marker for them. Report Rust overflow-check and bounds-check presence and Go's race, MSan and ASan settings. Identify a bundled allocator (Scudo, hardened_malloc, PartitionAlloc, mimalloc, jemalloc, tcmalloc) from its exports and strings.

Done when the tier-1l Rust and Go builds report their languages with C shares from the C code they link, list the `strcpy` and `memcpy` calls from Rust and the cgo call into C as cross-language calls, and when a Rust binary from the precision arms built with overflow checks reports them and one built without does not.

### D7. WebAssembly posture

Report what a WebAssembly module's build shows about memory safety: whether the shadow stack is placed before data (wasm-ld `--stack-first`), whether a stack protector, UBSan traps or Emscripten's `SAFE_HEAP` and stack-overflow checks are present, multiple memories, memory64 and bulk-memory use, and the `producers` section's languages and tools. WebAssembly has no NX inside linear memory and no ASLR; the documentation says what that means for a memory-safety defect inside a module, citing [Everything Old is New Again: Binary Security of WebAssembly](https://www.usenix.org/conference/usenixsecurity20/presentation/lehmann) (USENIX Security 2020).

Done when the tier-1m WebAssembly builds report their stack protector and trap settings and the tier-1 WebAssembly builds report stack placement, and when `docs/METADATA.md` documents each new field.

### D8. Correct the facts the probes show wrong

Fix `parse_relro` so a binary without a `GNU_RELRO` segment reports no RELRO with every LIEF version blint supports; count a FORTIFY function only when the program imports or calls it, not when a statically linked runtime defines it; and report a canary and FORTIFY for PE builds whose functions call a statically linked `__stack_chk_fail` or `__*_chk` function, counting calls rather than the functions' presence (the per-function evidence from D2 is the long-term answer; this deliverable reports the binary-level fact). Add the corpus comparison of blint's facts with the observed facts as a test over the probe binaries.

Done when `tools/compare_facts.py` reports no disagreement on the tier-1m probes, when a regression test with a `-z norelro` binary and one with a statically linked sanitizer runtime is in blint's tests, and when the mingw `canary-strong` and `fortify-2` builds report a canary and FORTIFY and their `baseline` and `aslr-dep` twins do not.

## Risks and open questions

- Coverage ratios depend on the CFG and function discovery. A ratio is reported only for functions the foundation plan's CFG handles; others count as not determined, and the ratio says how many.
- Some evidence is a pattern, not a record (auto var init, libc++ traps). Those facts carry "likely" and are never used as rules without a record behind them.
