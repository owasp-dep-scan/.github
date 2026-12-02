# blint memory safety: detectors

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/295 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | [blint-memsafe.corpus.json](blint-memsafe.corpus.json), tiers 1, 1l, 2, 3 and 4 |

## Why

These are the defect findings: memory-safety bugs that the machine code proves, reported with a trace. They are ordered by the precision the research expects and by how much of the engine they need, so that the most precise families ship first and every family is measured against the corpus before it is enabled ([decisions/0006](decisions/0006-blint-memsafe-precision-first.md)).

## Scope

Rules over the engine's facts ([blint-memsafe-engine.md](blint-memsafe-engine.md)), in the finding model of foundation D6. Every rule has an id, a CWE, a default confidence, a default enablement, and a fixture with its negative controls in the tier-1 corpus. A family's rules are one deliverable because they share the engine facts they read and their negative controls.

| Rule | What it reports | CWE | Default confidence |
| --- | --- | --- | --- |
| `BLINT-MS-COPY-001` | A copy or format call whose constant length exceeds the destination's proven extent, including a FORTIFY call whose constant length exceeds its constant object size | 121, 122, 787 | high |
| `BLINT-MS-COPY-002` | A size argument larger than the destination's proven extent (`snprintf`, `fgets`, `read`, `recv`, `strncpy`, `strncat` with the whole buffer size) | 121, 787 | high |
| `BLINT-MS-COPY-003` | An unbounded copy (`strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf("%s")`, `gets`) into a fixed frame or data object from a source that is not a constant that fits | 120 | medium |
| `BLINT-MS-COPY-004` | A copy length taken from the source's length (`strncpy(d, s, strlen(s))`) | 805 | medium |
| `BLINT-MS-API-001` | A call to an inherently dangerous function (`gets`); a review, counted apart from detector precision | 242 | info |
| `BLINT-MS-HEAP-001` | A use of a pointer after it was freed on every path to the use | 416 | high |
| `BLINT-MS-HEAP-002` | A second free of a pointer freed on every path to it | 415 | high |
| `BLINT-MS-HEAP-003` | A free of a frame or data address | 590 | high |
| `BLINT-MS-HEAP-004` | A free of an allocation's address plus a non-zero offset | 761 | high |
| `BLINT-MS-HEAP-005` | A deallocation from a different family than the allocation (`new[]` with `delete`, `malloc` with `delete`, `new` with `free`, `HeapAlloc` with `free`) | 762 | high |
| `BLINT-MS-HEAP-006` | `p = realloc(p, n)` where `p` is the only reference | 401 | medium |
| `BLINT-MS-NULL-001` | An allocation result dereferenced before any comparison with zero | 690 | medium |
| `BLINT-MS-FMT-001` | A format argument that comes from a parameter of an exported function, from an input source, or from writable memory, at a format-taking call or a function summarised as passing a format | 134 | medium |
| `BLINT-MS-INT-001` | An allocation size computed by multiplication, shift or addition on a parameter with no overflow check on the path, where the same size reaches a copy | 190, 680 | medium |
| `BLINT-MS-INT-002` | A signed length that passes a one-sided check and reaches a size argument | 195 | medium |
| `BLINT-MS-INT-003` | A length truncated to a narrower type for an allocation and used at full width for the copy | 197 | medium |
| `BLINT-MS-IDX-001` | A store or load at a frame or data object with an index whose value range exceeds the object | 129, 787, 125 | medium |
| `BLINT-MS-IDX-002` | A loop whose bound lets the index reach one past the object | 193 | low |
| `BLINT-MS-STACK-001` | `alloca` or a variable-length array sized by a parameter or input with no upper bound on the path | 789, 770 | medium |
| `BLINT-MS-API-002` | A call to a function on the Microsoft SDL banned list (`banned.h`, required and recommended tiers kept apart); a review, counted apart from detector precision | 676 | info |
| `BLINT-MS-STR-001` | An allocation sized by a string's length with no room for the terminator, that then receives a copy of the same string | 131 | high |
| `BLINT-MS-STR-002` | A buffer filled by a call that does not guarantee termination (`strncpy` with the whole size, `read`, `recv`, `readlink`) and then used as a string with no terminating store in between | 170 | medium |
| `BLINT-MS-SIZE-001` | A size equal to the pointer width given to a copy, fill or allocation whose destination is proven larger than a pointer | 467 | medium |
| `BLINT-MS-COPY-005` | A copy or formatted write whose source and destination overlap in one object, for functions whose contract forbids it (`memcpy`, `strcpy`, `sprintf(buf, "%s", buf)`) | 475 | high |
| `BLINT-MS-RET-001` | The result of `snprintf` used as an offset or remaining size without a comparison with the buffer size | 787 | high |
| `BLINT-MS-RET-002` | The result of `read`, `recv`, `readlink` or `fread` used as a length, index or offset without a check for failure or a full buffer | 252 | medium |
| `BLINT-MS-UNINIT-001` | A frame slot read before any store to it on every path, when its address never escapes before the read | 457, 908 | low |
| `BLINT-MS-UNINIT-002` | An output argument of `sscanf` or `scanf` read when the call's result was never tested | 457 | medium |
| `BLINT-MS-NULL-002` | The result of a library function that returns NULL on failure (`getenv`, `fopen`, `strdup`, `strchr`, `realpath`, `dlopen`) used before a comparison with zero | 690 | medium |
| `BLINT-MS-NULL-003` | The result of `mmap` compared with NULL instead of `MAP_FAILED` and then used | 253 | high |
| `BLINT-MS-STACK-002` | A frame address returned, stored outside the frame, or passed to `putenv` | 562, 825 | high |
| `BLINT-MS-STACK-003` | A dynamic stack allocation inside a loop whose stack pointer is not restored on each iteration | 770 | high |
| `BLINT-MS-FD-001` | A `FILE` used or closed again after `fclose` on every path | 416, 415 | high |
| `BLINT-MS-FD-002` | A descriptor used or closed again after `close` on every path | 672, 1341 | medium |
| `BLINT-MS-HEAP-007` | A `realloc` whose size can be zero, after which the old pointer is still used or freed | 416, 415 | medium |
| `BLINT-MS-HEAP-008` | An allocation result discarded, or (off by default) an allocation that reaches no store, return, call or free on some path to a return | 401 | high for the discarded result, low otherwise |
| `BLINT-MS-IDX-003` | A load or store at an offset at or past the constant size of the heap allocation its pointer came from | 122, 787, 125 | high |
| `BLINT-MS-IDX-004` | A signed index from input or a return value checked only from above before it addresses an object | 129, 839 | medium |
| `BLINT-MS-INT-004` | A heap allocation size derived from input with no upper bound on the path | 789 | medium |
| `BLINT-MS-FMT-002` | A printf-style call with a constant format that needs more arguments than the call sets up | 685 | low |
| `BLINT-MS-PTR-001` | A load, store or indirect call whose address was read from input without a check against a known object | 822 | low |
| `BLINT-MS-PTR-002` | A subtraction of pointers into different objects whose result is used as a length or index | 469 | medium |

## Coverage against other analysers

The rule list was checked against the memory-safety checks of ten other analysers, read from their public documentation and check lists and described here in blint's own terms: no code, rule text or test data was taken from them. They are [cwe_checker](https://github.com/fkie-cad/cwe_checker), [BinAbsInspector](https://github.com/KeenSecurityLab/BinAbsInspector), the [BAP toolkit](https://github.com/BinaryAnalysisPlatform/bap-toolkit) with its Primus checks and Saluki, [Arbiter](https://github.com/jkrshnmenon/arbiter), the [Clang Static Analyzer](https://clang.llvm.org/docs/analyzer/checkers.html), [GCC -fanalyzer](https://gcc.gnu.org/onlinedocs/gcc/Static-Analyzer-Options.html), the [CodeQL C/C++ queries](https://github.com/github/codeql/tree/main/cpp/ql/src/Security/CWE), [cppcheck](https://github.com/danmar/cppcheck), the Microsoft SDL banned functions list ([banned.h](https://github.com/x509cert/banned/blob/master/banned.h)) and [BinSkim](https://github.com/microsoft/binskim/blob/main/docs/BinSkimRules.md). The four binary analysers are the direct comparison; the source analysers show which defect classes are common enough to have a dedicated check, and their binary-visible subset was kept.

Of 224 checks (closely related checks of one tool counted once), 51 were covered by the first rule list, 73 partly and 95 not at all; 5 are mitigation checks that belong to [the facts plan](blint-memsafe-facts.md). The rules from `BLINT-MS-API-002` down in the table above close 58 of the 95. The other 37 are left out: they need source types or macros that a binary does not keep (`sizeof` on an array parameter, signed shifts in source types), they are not memory safety (TOCTOU, `chroot`, `umask`, command injection), or their outcome cannot be decided from code alone (whether a removed `memset` cleared a secret, which compilers are allowed to remove; a NULL check after a dereference, which the optimiser deletes). The largest gap against cwe_checker, BinAbsInspector and GCC was a constant offset past a constant heap allocation, now `BLINT-MS-IDX-003`. `BLINT-MS-NULL-003` has no equivalent in any of the ten.

Where a tool has an equivalent check, its findings on the corpus may be used to cross-check blint's during review, never as ground truth.

## Deliverables

### D1. Provable copy overflows

`BLINT-MS-COPY-001` and `BLINT-MS-COPY-002`. Use the destination's extent from engine D2 only when it is proven (two sources agree), and otherwise the saved-register bound, so a finding never rests on a guessed boundary. Recognise copies the compiler inlined (vector moves, `rep movsb`, `ldp`/`stp` sequences) as copies of their total width. Treat a FORTIFY call with a constant length larger than its constant object size as a defect the compiler could see and left to abort at run time.

Done when, on tier 1, the labelled `stack-buffer-overflow` and `size-exceeds-buffer` cases in `src/binary/bin01_libc_call_sizes.c`, `bin06_wrappers_alloca.c` (with engine D5) and the Rust `bad_ffi_memcpy_const` are found on x86-64 and AArch64 at `-O0` and `-O2`, stripped and unstripped, in the plain and hardened builds; every `good_*` twin and `bin07_compiler_idioms.c` stay silent; and precision on tiers 1 and 2 is at least 90%.

### D2. Unbounded copies and dangerous APIs

`BLINT-MS-COPY-003`, `BLINT-MS-COPY-004`, `BLINT-MS-API-001` and `BLINT-MS-API-002`. A copy from a source whose length is a constant string that fits the destination is not reported (`strcpy(buf, "fits")`). `BLINT-MS-API-001` and `BLINT-MS-API-002` are reviews and their results are excluded from detector precision; the banned-list review keeps Microsoft's required and recommended tiers apart and names the list's version.

Done when the labelled unbounded-copy cases in `bin01_libc_call_sizes.c`, the Rust `bad_ffi_strcpy` and the Go cgo `copy_name` are found, `good_strcpy_literal` stays silent, and precision on Juliet CWE-121 and CWE-122 (the `strcpy`, `strcat` and `sprintf` functional variants) is reported separately from the other copy rules.

### D3. Heap state

`BLINT-MS-HEAP-001` to `BLINT-MS-HEAP-004` and `BLINT-MS-HEAP-006`. Use must-information only: a pointer freed on some paths only, or reset to NULL after the free, is not reported. Treat `realloc` as moving, not freeing, the old pointer unless its result is NULL-checked and the old pointer is then used. A free through a function summary (engine D5) counts only when the summary says every path frees.

Done when the labelled cases in `src/binary/bin04_heap_state.c`, `src/c/cwe415_double_free.c`, `cwe416_use_after_free.c`, `cwe590_free_stack_storage.c` and `cwe761_free_mid_pointer.c` that are present in a build (the truth files mark the ones the optimiser removed) are found; `good_free_reset` and `good_free_disjoint` stay silent at every optimisation level; and precision on Juliet CWE-415, 416, 590 and 761 is at least 90%.

### D4. Allocator family mismatches

`BLINT-MS-HEAP-005`. Families come from the API summaries (engine D4) and their mangled C++ names on Itanium and MSVC ABIs, including sized and aligned `operator delete` forms. A custom allocator in the binary is a family only when a function summary shows it returns an allocation; header-prefixed allocators (`return p + 16`) are their own family, so `free()` of their result is reported and their own free function is not.

Done when the labelled cases in `src/binary/bin08_cpp_families.cpp`, `src/cpp/cwe762_mismatched_family.cpp` and `src/c/cwe761_header_prefixed_allocator.c` that are present in a build are found on every target that builds them (ELF, PE and Mach-O), the matched pairs stay silent, and precision on Juliet CWE-762 is at least 90%.

### D5. Unchecked allocations and format strings

`BLINT-MS-NULL-001` and `BLINT-MS-FMT-001`. A NULL check counts only when the branch compares the allocation result itself with zero. A format argument loaded from a constant table in read-only data, or chosen between constants, is not reported (`good_printf_const_table`, `good_printf_const_select`). A format that reaches a function summarised as passing its parameter to `vfprintf` is reported at the caller.

Done when the labelled cases in `bin02_format_strings.c`, `bin04_heap_state.c` and `src/c/cwe134_format_string.c` are found, their good twins stay silent, and precision on Juliet CWE-134 and CWE-690 is at least 90%. The research measured 8% precision for format-string reports on real binaries in Arbiter; the hand-read sample from the precision arms decides whether this rule is on by default.

### D6. Integer sizes, indexes and stack allocations

`BLINT-MS-INT-001` to `BLINT-MS-INT-003`, `BLINT-MS-IDX-001`, `BLINT-MS-IDX-002` and `BLINT-MS-STACK-001`. These need value ranges and narrowing on conditions (engine D1) and ship disabled until their gates pass. An allocation through `calloc`, or after a `__builtin_mul_overflow` check (a branch on the overflow flag or on a widened product), is not reported.

Done when the labelled cases in `bin03_integer_sizes.c`, `bin05_index_bounds.c` and `bin06_wrappers_alloca.c` are found at `-O0` on x86-64 and AArch64, every good twin stays silent at `-O0` and `-O2`, and each rule's precision and recall on tiers 1 and 2 are recorded per optimisation level, with the rule enabled by default only if it meets the bar in decisions/0006.

### D7. Defects through helper functions

Report the families above when the defect crosses a function boundary through a summary: a copy wrapper called with a length larger than the caller's buffer, a free through a destroy function followed by a use, a format passed through a logging wrapper, an allocation wrapper whose result is used unchecked. The trace names both functions.

Done when the `needs=interproc` labels in `src/binary` and the destroy-function, scope-cleanup and reference-release fixtures in `src/c` that are present in a build are found, their good twins stay silent, and the per-capability scores (`tools/score.py --by needs`) are recorded.

### D8. Strings, sizes and overlapping copies

`BLINT-MS-STR-001`, `BLINT-MS-STR-002`, `BLINT-MS-SIZE-001` and `BLINT-MS-COPY-005`. They read the same call models and extents as D1. `BLINT-MS-SIZE-001` fires only when the destination is proven larger than a pointer, because copying one pointer or one 64-bit value is the common correct use of the same constant. `BLINT-MS-STR-002` accepts termination by a store of zero, by a zeroing `memset` or initialiser before the fill, and by a function summarised as terminating its argument.

Done when the labelled cases in `src/binary/bin09_sizes_and_termination.c` and the overlapping `sprintf` in `bin12_contracts_and_input.c` are found where present, `good_clear_pointer_slot`, `good_strncpy_terminated`, `good_read_terminated`, `good_strlen_plus_one` and `good_overlapping_memmove` stay silent, and precision on tiers 1 and 2 meets decisions/0006.

### D9. Return values and library contracts

`BLINT-MS-RET-001`, `BLINT-MS-RET-002`, `BLINT-MS-UNINIT-002`, `BLINT-MS-NULL-002`, `BLINT-MS-NULL-003` and `BLINT-MS-FMT-002`. The return contracts (which value means failure, which result can equal the buffer size, which functions return NULL) come from the API summaries (engine D4). A check counts when the result itself, or a value derived from it without loss, is compared on the path; a check inside a function summarised as validating its argument counts too. `BLINT-MS-FMT-002` counts only argument registers and stack slots written in the call's own block, and treats anything ambiguous as no finding.

Done when the labelled cases in `bin10_returns_and_lifetimes.c` (the `read` and `snprintf` results) and `bin12_contracts_and_input.c` (`sscanf`, `getenv`, `mmap`, the short format) are found where present, every good twin stays silent, and precision on Juliet CWE-252, CWE-690 and CWE-685 cases in the sample is recorded.

### D10. Stack lifetimes and uninitialised reads

`BLINT-MS-STACK-002`, `BLINT-MS-STACK-003` and `BLINT-MS-UNINIT-001`. A frame address that reaches the return register, a store whose address is not in the frame, or the argument of `putenv` is an escape; a frame address passed to a callee that a summary shows does not keep it is not. `BLINT-MS-STACK-003` tells `alloca` in a loop from a variable-length array by the stack pointer restore on the loop's back edge. `BLINT-MS-UNINIT-001` covers scalar frame slots whose address never escapes before the read, ships disabled, and is measured before any change to that.

Done when `bad_return_stack_buffer`, `bad_store_stack_address`, `bad_putenv_stack`, `bad_alloca_in_loop` and `bad_uninitialised_read` are found where present, their good twins (including `good_putenv_heap` and the variable-length arrays in `bin06_wrappers_alloca.c`) stay silent, and precision on Juliet CWE-457 and the `src/c/cwe562_return_stack_address.c` fixture is recorded.

### D11. Files, descriptors, `realloc` and leaks

`BLINT-MS-FD-001`, `BLINT-MS-FD-002`, `BLINT-MS-HEAP-007` and `BLINT-MS-HEAP-008`. These reuse D3's must-analysis with other resource pairs: `fopen`/`fclose` (a double `fclose` is a double free inside the C library), `open`/`socket`/`close` for descriptors, and `realloc` with a size whose range includes zero. `BLINT-MS-FD-002` is reported at a lower severity, because a reused descriptor number usually means an operation on the wrong file rather than memory corruption. `BLINT-MS-HEAP-008` reports a discarded allocation result by default; the general leak ships disabled.

Done when the labelled cases in `bin11_descriptors_and_pointers.c` and `bin12_contracts_and_input.c` (use and double close of a `FILE` and a descriptor, `realloc` to zero, the discarded and the leaked allocation) are found where present, `good_read_then_close`, `good_close_once`, `good_fprintf_before_fclose`, `good_free_on_error` and `good_returned_allocation` stay silent, and precision on Juliet CWE-401, CWE-415 and CWE-416 is not lowered by the new pairs.

### D12. Heap bounds and values from input

`BLINT-MS-IDX-003`, `BLINT-MS-IDX-004`, `BLINT-MS-INT-004`, `BLINT-MS-PTR-001` and `BLINT-MS-PTR-002`. `BLINT-MS-IDX-003` applies `BLINT-MS-IDX-001` to heap objects whose size the allocation call makes constant or bounded. The others need the engine's input-source flag (engine D1): a value is from input when it comes from the bytes a `read`, `recv` or `fread` filled, or from a parameter of an exported function, through loads, shifts, byte swaps and arithmetic. `BLINT-MS-PTR-001` must stay silent on code that turns an input offset into a pointer after checking it against an object, and ships disabled until measured.

Done when `bad_constant_offset_past_heap`, `bad_size_from_input`, `bad_pointer_from_input` and the signed-index cases in `bin05_index_bounds.c` are found where present, `good_constant_offset_in_heap`, `good_size_from_input_bounded` and `good_offset_from_input` stay silent, and precision on Juliet CWE-122, CWE-129 and CWE-789 and on the tier-3 CVE pairs (fixed builds silent) is recorded.

## Risks and open questions

- Recall on Juliet's data-flow variants (`_31` and above, which pass values through several functions or globals) will be low until engine D5 and D7 are complete. The scores are reported per flow variant so this is visible.
- The corpus truth marks labels the optimiser removed as absent, but an optimiser can also turn a defect into different code (GCC turns some returns of a stack address into returning NULL). Such a case is reviewed by hand and its label annotated in the corpus, rather than the detector being taught the transformed shape.
