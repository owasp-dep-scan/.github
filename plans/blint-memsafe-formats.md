# blint memory safety: formats, platforms and languages

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/296 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | [blint-memsafe.corpus.json](blint-memsafe.corpus.json), tiers 1, 1l, 3 and 4 |

## Why

The engine and detectors are written once, but each format and platform changes what a call, a library function and a memory-safe region look like. WebAssembly is a stack machine with one linear memory and no native instructions; blint does not disassemble it today and gets only wasm-tools' report. Rust, Go and Swift code is memory-safe by default, so a finding inside it needs different handling from one in C. Statically linked and stripped binaries have no import names, so API summaries cannot apply until the library functions are identified. Windows, Apple and Android each have their own C runtimes, allocator families and stub forms. And UEFI firmware modules (planned separately in [blint-uefi-firmware-images.md](blint-uefi-firmware-images.md)) have an API of their own.

## Scope

Format and platform work that the engine and detectors need to reach every format blint parses. Facts about languages and their boundaries are in [blint-memsafe-facts.md](blint-memsafe-facts.md) D6; this plan uses them.

## Deliverables

### D1. WebAssembly analysis

Feed the structured instruction stream that wasm-tools already gives blint (`functions[].instructions` with offsets, opcodes and immediates) into the engine through a front end for the WebAssembly stack machine: locals and the operand stack as registers, linear memory as the data region, the shadow stack as the frame (the `__stack_pointer` global that clang and Rust use, with its adjustments in the prologue), `memory.copy` and `memory.fill` as copies, and imported functions named by their module and field (`env.memcpy`, `wasi_snapshot_preview1.fd_read`) or, when the C library is linked in, by the name section or blintdb. Findings carry the function index and the instruction's code-section offset, which is what the corpus truth and SARIF use.

Done when the tier-1 WebAssembly builds produce the same detector results as the x86-64 builds for every label present in both (the pull request lists any difference with its reason), when every good twin stays silent, and when a module with no name section is analysed by function index.

### D2. Memory-safe languages and their boundaries

Use the language breakdown (facts D6) in the detectors: code attributed to Rust, Go or Swift is analysed, but a finding inside it is reported only when it involves a call across the language boundary or a raw-pointer operation that the language's own checks did not cover (a store with no preceding bounds-check branch to the language's panic or trap function). Report findings in C code linked into a Rust or Go binary like any other C code, and name the crossing in the trace when the defect is reached from the memory-safe side (Rust `extern "C"` calls, cgo through `crosscall2`, Swift calls into C).

Done when the tier-1l Rust `bad_ffi_strcpy`, `bad_ffi_memcpy_const` and `bad_unchecked_index`, and the Go cgo `copy_name` and `badUnsafeAdd`, are found with the crossing in their trace where there is one, in every build where the truth marks them present (the optimised Rust and Go builds delete the `TABLE` and `unsafe.Add` stores, so those two are checked on the unoptimised builds); when `good_checked_index`, `good_safe_index` and Go's `goodIndex` stay silent; and when a Rust and a Go binary from the precision arms produce no finding inside safe code (each finding is read by hand and listed in the pull request).

### D3. Statically linked and stripped code

Identify C runtime and library functions in statically linked, stripped binaries so their API summaries apply: match function bodies against blintdb's function hashes and against a signature set built from the corpus's own library builds (glibc, musl, bionic, mingw-w64, wasi-libc), keyed by architecture, compiler and optimisation level, and record the confidence of each match. A function identified with low confidence gets no summary.

Done when the tier-1 builds linked statically (added to the corpus for this deliverable, x86-64 and AArch64, musl and glibc) name at least 90% of the library functions the fixtures call, with no wrong name on a function called by a fixture, and when the detector results on those builds match the dynamically linked builds for every label present in both.

### D4. Platform specifics

Handle what each platform does differently: PE security-cookie checks (`__security_check_cookie`, `__GSHandlerCheck`), structured exception handling and unwind data from `.pdata`, MSVC CRT and UCRT allocation families, `_s` secure CRT functions and their size arguments, and the driver entry points blint's IOCTL analysis already finds (`blint/lib/driver_ioctl.py`) as input sources; Mach-O arm64e authenticated stubs and pointers, Objective-C message sends (`objc_msgSend` with a known selector) and the Swift runtime's allocation calls; Android bionic's FORTIFY variants and its `__memcpy_chk` forms; and iOS apps' encrypted slices, reported as not assessed.

Done when the tier-1 Windows, macOS (arm64, arm64e and x86-64) and Android builds give detector results equal to the Linux builds of the same compiler family for every label present in both, when a PE driver from the precision arms with an IOCTL handler reports its input buffer as an input source in traces, and when an encrypted iOS slice is recorded as not assessed.

### D5. UEFI modules

After blint can unpack firmware images ([blint#264](https://github.com/owasp-dep-scan/blint/issues/264)), analyse EDK II modules: describe the boot services and library functions they call through tables (`gBS->AllocatePool`, `FreePool`, `CopyMem`, `SetMem`, `gBS->CopyMem`) in the API summaries by recovering the table offsets EDK II defines, and treat network packet buffers in the network stack modules as input sources. This is Horizon Later and starts after the firmware plan's D1 and D2.

Done when the `UefiPxeBcDxe` module from an EDK II build before the fix for CVE-2026-97631 reports the copy of an ICMP error message into its fixed field, and the same module from a build after the fix does not.

## Risks and open questions

- Identifying statically linked library functions depends on compiler and version. The signature set is versioned with the corpus and matches are reported with their confidence.
- WebAssembly modules built by Emscripten, wasi-sdk, Rust and Go lay out memory differently. D1 covers clang's and Rust's layout first and reports others as not assessed until measured.
