# 0005. A structured instruction decoder for blint's memory-safety analysis

Status: proposed, 2026-12-02. Plans: [blint-memsafe-overview.md](../blint-memsafe-overview.md), [blint-memsafe-foundation.md](../blint-memsafe-foundation.md).

## Context

blint disassembles with nyxstone, which returns each instruction as an address, its bytes and its text. Everything that reads instructions today (the CFG, the call graph, stack strings, call-site arguments, the IOCTL and PE driver analyses) parses that text with per-architecture regular expressions and a comma-splitting operand parser. x86 memory operands with an index register are rejected, and register reads and writes come from a text heuristic. `AGENTS.md` records the limit: nyxstone "provides disassembly text, but not structured operand/register metadata".

Memory-safety analysis needs, for every instruction, the memory operand as base, index, scale, displacement and access width, the registers read and written including implicit ones, writeback, and whether the instruction is a call, a return, a conditional branch or a trap. Writing and maintaining text parsers for that on x86-64, i386, AArch64, ARM32/Thumb, RISC-V, MIPS and PowerPC would be the largest and least reliable part of the work.

The options compared for these plans:

| Option | Gives | Architectures | Licence | Packaging |
| --- | --- | --- | --- | --- |
| capstone 5.x | operands as structures, per-operand access flags, implicit register reads and writes, instruction groups | x86 (16/32/64), ARM, Thumb, AArch64, MIPS, PowerPC, RISC-V, SystemZ, SPARC, WebAssembly | BSD-3-Clause | wheels of 1.2 to 2.2 MB, including musllinux and i686, Python 3.8 and later |
| pypcode 3.x / 4.x | Ghidra SLEIGH decoding and P-Code semantics | the widest set, no WebAssembly | BSD-2-Clause, SLEIGH files Apache-2.0 | wheels of 14 to 15 MB, no musllinux; 4.x needs Python 3.12 |
| pyvex | VEX IR | x86, ARM, AArch64, MIPS, PowerPC, s390x, RISC-V 64 | VEX is GPL-2.0-or-later | small wheels |
| text parsers over nyxstone | what we write | what we write | MIT | none |

## Decision

blint adds capstone (`capstone>=5.0.6,<6`) as the structured decoder for the memory-safety analysis and for any new code that needs operands. It is installed with nyxstone in the same optional extra, which becomes a real `[project.optional-dependencies]` extra named `extended`, so `pip install blint[extended]` installs both (today the README names that extra but `pyproject.toml` defines it only as a Poetry group).

nyxstone keeps producing the listings that existing reviews, metrics, stack strings and blintdb hashes read. Existing analyses move to the structured decoder only when a deliverable needs them to, one at a time, with their tests unchanged.

pypcode is not a dependency. If a later plan needs instruction semantics that capstone's operand and register information cannot give, it may add pypcode as a separate optional extra, used only when installed. pyvex is not used, because VEX is GPL-2.0-or-later and blint is MIT. Ghidra, angr and Binary Ninja are not options for an offline, pure-Python linter.

WebAssembly keeps using the structured instruction stream that wasm-tools already gives blint.

## Consequences

The memory-safety analysis has one decoder per instruction set with a documented operand model, so architecture support is a matter of semantics tables rather than text parsing. A function decoded by both libraries can disagree at instruction boundaries in data-in-code regions; the analysis uses capstone for the whole function and records a disagreement it detects as not assessed. capstone 6 changes its Python API; moving to it is a separate change with its own tests. The release notes of the first release with this extra say how to install it.
