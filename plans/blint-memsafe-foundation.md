# blint memory safety: foundation

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/292 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | [blint-memsafe.corpus.json](blint-memsafe.corpus.json), tiers 1, 1m and 2 |

## Why

The memory-safety engine and its detectors need instructions they can read without guessing, a control-flow graph that is right on every architecture they claim, the name of every library function a call reaches, the calling convention of each platform, source lines when a binary has debug information, and a finding that can carry a trace. blint has parts of each (see [the overview](blint-memsafe-overview.md#what-the-research-says)), but the audit of `main` 40d2592 found these concrete gaps:

- `blint/lib/disassembler.py` parses nyxstone's text with a comma splitter (`_split_instruction_operands`), and `_parse_x86_memory_operand_base_disp` rejects any operand with an index register.
- `blint/lib/cfg.py` `classify_terminator` has tables for AArch64 and MIPS and treats everything else as x86. On ARM32 every function comes out as one block with no edges (17 of 17 functions in `tests/data/android/liba13rt_thumb_armeabi-v7a.so`); RISC-V `jal` is read as a conditional jump; PowerPC branches end nothing. MIPS delay slots are not modelled and no architecture resolves jump tables.
- `blint/lib/absint.py` `argument_registers` knows only x86-64 (SysV and Win64) and AArch64; `model_for_target` falls back to the x86-64 model for MIPS, RISC-V and PowerPC without saying so.
- `_elf_plt_stub_names` reads only `.plt`, so on CET-enabled x86-64 builds, whose calls go through `.plt.sec`, calls to `memcpy`, `malloc` and `free` stay unnamed (seven call sites in the `gcc-stack-clash-off` test binary).
- Only slice 0 of a universal Mach-O is disassembled (`binary_macho.py` `fat.at(0)`), so the arm64e code in `/bin/ls` is not analysed.
- blint reads no DWARF or PDB contents, and LIEF's free build has no DWARF support (`lief.dwarf.load()` returns `None`).
- Findings carry no structured evidence (a check's evidence is folded into its title), reviews are capped at five per rule and their ids ignore evidence, and there is no SARIF output.

## Scope

Shared infrastructure for the other memory-safety plans, built so that existing features keep their output. Existing analyses move to the new pieces only when a deliverable needs it, with their tests unchanged.

## Deliverables

### D1. Structured instruction decoding

Build the operand model over nyxstone's output ([decisions/0005](decisions/0005-blint-structured-decoder.md)); blint adds no other decoder. The text parsers described here were built first; the amendment to decision 0005 fills the same model from the AppThreat fork's structured instructions once its wheels are published, and keeps the parsers as the fallback. Add `blint/lib/memsafe/isa/` with one parser and one semantics table per instruction set (x86 for 32 and 64 bits, AArch64, ARM32 with Thumb and Thumb-2, RISC-V 64 with the compressed extension, MIPS32/64 little and big endian, PowerPC 64 LE). Each turns nyxstone's text for an instruction into one operand model: registers read and written (implicit ones from the semantics table, with sub-registers mapped to their family), memory accesses as base, index, scale, displacement, width and direction, writeback and post-index forms, immediates, and a kind (call, return, conditional or unconditional branch with target, indirect branch, trap, no-return call). ARM32 uses the per-function Thumb/ARM mode blint already decides; MIPS records the delay slot. An instruction the parser does not understand is marked as not parsed, never guessed. Fix the `pip install blint[extended]` mismatch in `README.md` and `docs/DISASSEMBLE.md` without pulling nyxstone into the CI jobs that install without it.

Done when a table-driven test parses, for every listed instruction set, the load, store, call, return, branch, stack-adjust and trap forms that the tier-1 corpus binaries contain (taken from the corpus, not invented), with the expected operand model; when a corpus script reports, per architecture, every instruction form in the tier-1 `plain-O2` builds as parsed or not parsed (with mnemonic and operand pattern and a count), and the not-parsed list is empty for the forms the engine needs; and when a data-in-code negative control is not turned into instructions. The script may compare the model with capstone or `llvm-objdump` as an oracle, installed outside blint's runtime dependencies.

### D2. Correct CFGs on every architecture

Give `cfg.py` terminator and branch-target rules for ARM32 and Thumb (`b`, `bl`, `bx`, `blx`, `cbz`, `cbnz`, `pop {..., pc}`, `ldr pc`, `tbb`, `tbh`, IT blocks), RISC-V (`jal` with `x0` versus `ra`, `jalr`, the `b*` family, compressed forms), PowerPC (`b`, `bl`, `bc`, `bclr`, `bcctr`), and s390x; model MIPS delay slots (the slot belongs to the block of its branch, and `jr $ra` is a return while `jr $t9` is a tail call); treat calls to known no-return functions (`abort`, `exit`, `__stack_chk_fail`, `__chk_fail`, `__assert_fail`, `__cxa_throw`, `_Unwind_Resume`, `ExitProcess`, the UBSan and bounds-check traps) as block ends without fall-through; and resolve jump tables on x86-64, AArch64 and ARM32 (bounded index, table base in a read-only section, entries that land inside the function), recording an unresolved one as indirect rather than guessing.

Done when the CFGs of the tier-1 `plain-O0` and `plain-O2` builds for x86-64, AArch64, ARM32, i386, RISC-V, MIPS and PowerPC have no function with a block count of one that contains a conditional branch, when every switch in `src/binary/bin07_compiler_idioms.c` has its case blocks connected on x86-64, AArch64 and ARM32, when the callgraph KPI baseline in `tests/data/callgraph-kpi` for RISC-V has non-zero call edges, and when the x86-64 and AArch64 KPI numbers do not get worse.

### D3. Names for every call to a library function

Name the target of every call that reaches an imported or library function: ELF PLT forms on every architecture (`.plt`, `.plt.sec`, `.plt.got`, the ARM, AArch64, RISC-V, MIPS lazy stubs and `.MIPS.stubs`, PowerPC 64 `glink` and TOC calls), calls through the GOT without a PLT (`-fno-plt`), Mach-O `__stubs` and `__auth_stubs` (arm64e), PE import address table thunks, delay-load imports and `__imp_` calls, and the FORTIFY `__*_chk` variants. Keep the symbol versions (`memcpy@GLIBC_2.14`) and the library each import resolves to, so platform-specific summaries apply (glibc, musl, bionic, Apple libSystem, msvcrt, ucrt).

Done when every call to an imported function in the tier-1 builds of every target is named (measured against the unstripped binary's relocations and imports), including the hardened builds whose libc calls are `__*_chk` calls and the CET-enabled builds whose calls go through `.plt.sec`, and when stripping a binary changes no name.

### D4. One table of calling conventions

Replace the per-model register tuples with one ABI table: argument registers and stack-argument rules, return registers, caller-saved and callee-saved sets, the stack pointer and frame pointer, and variadic rules, for SysV x86-64, Win64, i386 cdecl, stdcall and fastcall, AAPCS32 (hard and soft float), AAPCS64 and the Apple arm64 variadic convention, RISC-V LP64D, MIPS o32 and n64, and PowerPC 64 ELFv2. `blint/lib/absint.py` and the new engine both read it. An architecture with no entry is reported as `abi_not_modelled` and is never analysed with another architecture's model.

Done when call-site argument recovery gives the same results as today on x86-64 and AArch64, gains i386 and ARM32, and the tier-1 corpus shows the expected argument values (the constant sizes in `bin01_libc_call_sizes.c`) at the `memcpy`, `snprintf`, `read` and `fgets` call sites on every architecture in the table.

### D5. Debug information

Add a reader for DWARF line tables, subprogram and inlined-subroutine ranges, local variables with their frame locations and types (array extents in particular), and the `DW_AT_language` and `DW_AT_producer` of each compile unit. Read it with pyelftools from section bytes that LIEF already returns, so one reader serves ELF (including `.zdebug` and `SHF_COMPRESSED` sections), Mach-O (the binary or its `.dSYM`), PE built with DWARF, and WebAssembly custom sections, and follow `.gnu_debuglink` and build-id paths to separate debug files when the user passes a debug directory. PDB contents are later work; this deliverable reads only what the CodeView record already names.

Use it in three places: source file and line in findings when debug information is present; variable extents as a second source of frame-object sizes for the engine (never the only one, because most binaries are stripped); and language and producer per compile unit for the facts plan.

Done when, for every tier-1 build, the reader's address-to-line mapping agrees with `llvm-dwarfdump` on every labelled line (the corpus truth files are the reference), when compressed ELF debug sections and dSYM bundles are read, and when a binary without debug information produces no error and no source positions.

### D6. The finding model, the command line, the API and SARIF

Define the memory-safety finding: rule id (`BLINT-MS-<FAMILY>-<NNN>`), CWE, title, severity, confidence, the binary (path, sha256, format, architecture, slice), the function (name if known, start address), the instruction address, the source position when debug information has it, and a trace of steps (address, function, role such as `buffer-origin`, `extent`, `length`, `sink`, `free`, `use`, and the instruction text). Keep a separate per-binary coverage record: functions analysed, and functions not assessed with a reason. Give each finding a stable `finding_id` from `blint/lib/finding_ids.py` over the rule, the binary's sha256 and the trace locations, and a line-free fingerprint that survives a rebuild of the same code at another address (function identity plus the instruction's offset within it), for baselines and `blint diff`.

Add `--memory-safety` (which turns on disassembly), `--memory-safety-rules default|all|<ids>`, `--min-confidence`, and budgets through options and environment variables. Write findings to `<name>-memory-safety.json` and not into the metadata JSON, with no per-rule cap. Add a SARIF 2.1.0 writer for findings and checks, with rule metadata (CWE taxonomy, default enablement, precision note), a binary artifact location with `address` objects, a source region when debug information gives one, the trace as a code flow, and the fingerprint under `partialFingerprints`. Expose the same through `blint.api.analyze(..., memory_safety=True)` with typed results.

Done when a hand-made finding round-trips through JSON, SARIF (validated against the SARIF 2.1.0 schema) and the API with the same id; when two builds of the same fixture at different addresses give the same fingerprint for the same defect; when the coverage record of a binary with an unknown architecture says not assessed rather than reporting nothing; and when `docs/API.md` documents the new fields.

### D7. Every slice of a universal Mach-O, and ARM64EC

Disassemble and analyse every slice of a universal Mach-O, each with its own architecture, functions, facts and findings (findings carry the slice), within the per-binary budget. Decode the x64 code inside ARM64EC and ARM64X PE images as x86-64 and the native code as AArch64, using the CHPE metadata to tell them apart, instead of decoding everything as AArch64.

Done when `/bin/ls` style universal binaries in the corpus report facts for both slices and findings with their slice, and when an ARM64EC test binary's x64 functions decode as x86-64.

## Risks and open questions

- blint's parsers may not understand rare encodings (newer AArch64 extensions, RISC-V vendor extensions). The D1 corpus report lists them; a function containing one is not assessed.
- PDB reading has no maintained pure-Python library under a compatible licence. If Windows findings need source positions from PDBs, a later plan decides between a minimal reader of the line and symbol streams and an optional extra.
