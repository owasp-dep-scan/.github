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

## Deliverables

### D1. Provable copy overflows

`BLINT-MS-COPY-001` and `BLINT-MS-COPY-002`. Use the destination's extent from engine D2 only when it is proven (two sources agree), and otherwise the saved-register bound, so a finding never rests on a guessed boundary. Recognise copies the compiler inlined (vector moves, `rep movsb`, `ldp`/`stp` sequences) as copies of their total width. Treat a FORTIFY call with a constant length larger than its constant object size as a defect the compiler could see and left to abort at run time.

Done when, on tier 1, the labelled `stack-buffer-overflow` and `size-exceeds-buffer` cases in `src/binary/bin01_libc_call_sizes.c`, `bin06_wrappers_alloca.c` (with engine D5) and the Rust `bad_ffi_memcpy_const` are found on x86-64 and AArch64 at `-O0` and `-O2`, stripped and unstripped, in the plain and hardened builds; every `good_*` twin and `bin07_compiler_idioms.c` stay silent; and precision on tiers 1 and 2 is at least 90%.

### D2. Unbounded copies and dangerous APIs

`BLINT-MS-COPY-003`, `BLINT-MS-COPY-004` and `BLINT-MS-API-001`. A copy from a source whose length is a constant string that fits the destination is not reported (`strcpy(buf, "fits")`). `BLINT-MS-API-001` is a review and its results are excluded from detector precision.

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

## Risks and open questions

- Recall on Juliet's data-flow variants (`_31` and above, which pass values through several functions or globals) will be low until engine D5 and D7 are complete. The scores are reported per flow variant so this is visible.
- The corpus truth marks labels the optimiser removed as absent, but an optimiser can also turn a defect into different code (GCC turns some returns of a stack address into returning NULL). Such a case is reviewed by hand and its label annotated in the corpus, rather than the detector being taught the transformed shape.
