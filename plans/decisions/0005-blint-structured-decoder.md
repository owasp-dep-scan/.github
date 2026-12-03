# 0005. An operand model over nyxstone for blint's memory-safety analysis

Status: accepted, 2026-12-03. Plans: [blint-memsafe-overview.md](../blint-memsafe-overview.md), [blint-memsafe-foundation.md](../blint-memsafe-foundation.md).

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
