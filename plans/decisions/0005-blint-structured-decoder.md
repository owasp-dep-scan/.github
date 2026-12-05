# 0005. An operand model over nyxstone for blint's memory-safety analysis

Status: accepted, 2026-12-03; amended the same day to name the AppThreat fork of nyxstone as the decoder (see Amendment), and on 2026-12-05 to move the fork to LLVM 23 only. Plans: [blint-memsafe-overview.md](../blint-memsafe-overview.md), [blint-memsafe-foundation.md](../blint-memsafe-foundation.md).

## Context

blint disassembles with nyxstone, which returns each instruction as an address, its bytes and its text. Everything that reads instructions today (the CFG, the call graph, stack strings, call-site arguments, the IOCTL and PE driver analyses) parses that text with per-architecture regular expressions and a comma-splitting operand parser. x86 memory operands with an index register are rejected, and register reads and writes come from a text heuristic. `AGENTS.md` records the limit: nyxstone "provides disassembly text, but not structured operand/register metadata".

Memory-safety analysis needs, for every instruction, the memory operand as base, index, scale, displacement and access width, the registers read and written including implicit ones, writeback, and whether the instruction is a call, a return, a conditional branch or a trap.

The options compared for these plans were capstone, pypcode, pyvex, and blint's own parsers over nyxstone's text. The maintainers do not want a second decoder in blint: two decoders can disagree on instruction boundaries, double the native dependencies blint ships in its binaries and containers, and split the analyses between two views of the same code. pyvex is also GPL-2.0-or-later, and pypcode has no musllinux wheels.

## Decision

blint adds no decoder. The memory-safety analysis reads nyxstone's output through an operand model that blint owns, in `blint/lib/memsafe/isa/`: one parser per instruction set that turns nyxstone's text (LLVM's own syntax, so stable across LLVM releases for the forms compilers emit) into memory operands, registers read and written, immediates and an instruction kind, and one semantics table per instruction set for what the text does not state, such as implicit register reads and writes, flags, and which mnemonics are calls, returns, branches and traps.

The model is checked against the corpus. Tests and corpus benchmarks may compare it with capstone, pypcode or `llvm-objdump` as an independent oracle, installed only in the `dev` group or in the corpus scripts' own environment, and skipped where the oracle is not installed. Every instruction form the tier-1 builds of an instruction set contain is either parsed into the model or counted and reported as not parsed, with its mnemonic and operand pattern. A function containing an instruction that is not parsed is not assessed, with the reason `unsupported-instruction`; the analysis never guesses an operand.

Existing analyses keep their own text parsing. They move onto the operand model only when a deliverable needs them to, one at a time, with their tests unchanged.

WebAssembly keeps using the structured instruction stream that wasm-tools already gives blint.

capstone, pypcode and pyvex are not runtime dependencies of blint, are not in any extra that users install, and no code under `blint/` imports them. Adding one as a runtime dependency needs a new decision.

## Consequences

blint owns the parsers and the semantics tables, which is more code than calling a library, and every new instruction set or extension is a table to write. In exchange there is one decoder, one view of each function, no new native dependency in the binaries and containers, and a coverage report that says exactly which instruction forms the analysis understands. The `pip install blint[extended]` instruction in the README, which names an extra that `pyproject.toml` does not define, is fixed separately from this decision.

## Amendment: the AppThreat fork of nyxstone

A spike built a fork of nyxstone that keeps the `llvm::MCInst` upstream discards after printing and returns it as a structured instruction: the opcode, the flags from `MCInstrDesc` and `MCInstrAnalysis`, typed operands, registers read and written with implicit ones and their families, branch targets, the ARM condition and IT position, delay slots, and memory accesses decomposed per architecture. Over 3.1 million corpus instructions on six architecture families, 16 stayed incomplete, and branch, `adrp`, `adr` and `auipc` targets matched `llvm-objdump` on every instruction checked. The same fork builds wheels with LLVM linked statically for Linux (glibc and musl), macOS and Windows, which removes the LLVM build steps from seven blint workflows and gives blint disassembly on Windows for the first time. Upstream has one active maintainer and has not merged large outside pull requests, so the structured API cannot wait for an upstream release.

nyxstone remains blint's only decoder, and the decoder blint depends on is the fork at `AppThreat/nyxstone`. It is published on PyPI as `appthreat-nyxstone` and keeps the import name `nyxstone`, so blint changes one dependency line and no import; the fork replaces upstream `nyxstone` in blint's dependency tree and the two are not installed together. The Python binding uses nanobind and is built against the stable ABI, so one wheel per platform covers every CPython from 3.12 on; CPython 3.10 and 3.11, which blint still supports, get version-specific wheels. The fork links LLVM 23 and supports no other release: its build gates, its CI and its wheels use LLVM 23 only. It moved from LLVM 20 in version 0.3.0, after a comparison of the two on blint's tier-1 corpus showed no regression in the disassembly text, the structured result, the crypto instruction probes or blint's test suite. Over LLVM 18 it decodes the EVEX SM4 instructions, the AArch64 SVE AES2 instructions and the s390x z17 CPACF option forms, and LLVM 21 to 23 add the PowerPC `xxaes*` and `xxgfmul128*` instructions, which the cryptography plan ([blint-crypto-inventory.md](../blint-crypto-inventory.md)) needs.

The operand model in `blint/lib/memsafe/isa/` stays as the interface the analyses read. Once the wheels are published it is filled from the structured result, and the text parsers stay only as the fallback for an installation that still has upstream `nyxstone`, until that fallback is removed. Small, generic parts of the fork, such as the musl `PAGE_SIZE` rename and the architecture-neutral structured result, are offered upstream when convenient. AppThreat owns the move to each new LLVM major release, which the spike put at half a day to a day for the structured decoder; a move replaces the release, it does not add one.

Everything else in this decision stands: capstone, pypcode and pyvex stay test oracles only, and adding any other decoder still needs a new decision.
