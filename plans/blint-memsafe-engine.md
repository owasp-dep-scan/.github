# blint memory safety: the analysis engine

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/294 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | [blint-memsafe.corpus.json](blint-memsafe.corpus.json), tiers 1, 1l and 2 |

## Why

Every detector in [blint-memsafe-detectors.md](blint-memsafe-detectors.md) asks the same questions of a function: which object does this pointer point into, how large is that object, what values can this length take, has this pointer been freed on every path to here, and what does the function called here do to its arguments. blint's existing interpreter (`blint/lib/absint.py`) cannot answer them. It keeps flat constants (two paths that disagree make a value unknown), models only frame bytes, ignores stores through other pointers, does not let calls affect memory, has no widening, and exports a stack address passed to a call as `None` even though it knows it internally. It is tuned for recovering strings and constant call arguments, and those features must keep working.

The research for these plans points to a well-understood design that fits a pure-Python analyser: memory divided into regions, a pointer as a region plus an offset, offsets and lengths as small bounded sets of values that widen to intervals and then to unknown, and an abstract location for every object in a frame or a data section ([Balakrishnan and Reps, CC 2004](https://research.cs.wisc.edu/wpis/papers/cc04.pdf); BinAbsInspector's [technical notes](https://github.com/KeenSecurityLab/BinAbsInspector/wiki/Technical-Details)). cwe_checker's documentation shows where that design loses precision: one bound for a whole frame, the smallest bound when unsure, `realloc` treated as a free, path-insensitive use after free. The engine avoids each of these by construction.

## Scope

A new package, `blint/lib/memsafe/`, that reads the structured decoder's operand model (foundation D1), the CFG (foundation D2), call names (foundation D3) and the ABI table (foundation D4), and produces per-function facts for the detectors. It does not change what `absint.py` reports. Moving stack strings and call-site arguments onto the engine is left for a later plan, if it pays off.

## Approach

- **Regions.** A value that is an address names its region: the current frame (relative to the entry stack pointer), a data or bss object, a heap object identified by its allocation site, the object a parameter points to, a string in read-only data, or unknown. Offsets within a region are tracked separately from the region, so `buf + 16` and `buf + n` are the same object.
- **Values.** Integers and offsets are sets of at most eight constants, widened to an interval (with a stride when one is evident) and then to unknown. Each value carries two flags: derived from a parameter, and derived from a known input source (the result of `read`, `recv`, `fgets` or a parameter of an exported function).
- **Conditions.** A conditional branch on a value narrows it on each edge (`n <= 16` on the taken edge), including the unsigned and signed forms, so a one-sided check on a signed length is visible as one.
- **Must and may.** Heap state (allocated, freed, possibly freed) is tracked per allocation site and per register or frame slot that holds the pointer. A defect that needs "on every path" uses must-information only.
- **Budgets.** Every function has an instruction budget and a visit budget, and every binary a time budget. Exhausting one records the function as not assessed with the reason.

## Deliverables

### D1. Memory model and value domain

Implement the region, offset and value domain above, with join, widening and narrowing by conditions, and the abstract state (registers, frame slots keyed by entry-relative offset and width, data-object slots, heap-object slots, sub-register writes and their extension semantics). Loads and stores through a pointer with an unknown region invalidate only what aliasing rules allow: a store through an unknown pointer may change any heap or data slot but not the frame below the current stack pointer.

Done when unit tests cover each domain operation, including widening on a loop counter and narrowing on signed and unsigned comparisons, and when the engine, run on the tier-1 `src/binary` fixtures for x86-64 and AArch64 at `-O0` and `-O2`, recovers at every labelled `memcpy`, `snprintf`, `read`, `fgets` and `strncat` call the destination's region and offset and the length's value set, checked against the source by hand and recorded in the test.

### D2. Frame objects and data objects

Recover the frame of each function: its size from the prologue and the unwind CFA, the area for saved registers and the return address, and the local objects within it, as abstract locations bounded by the accesses the function makes (a base address that is taken, indexed or passed to a call starts an object that extends to the next such base or to the saved-register area). When DWARF gives local variables with frame locations and array types, use them, and record which source the bound came from. Recover the extent of data and bss objects from symbol sizes when the symbol table is present and from relocations and access patterns when it is not. Track `alloca` and variable-length arrays as frame objects whose size is a value.

The bound used to prove an overflow is the object's extent when two independent sources agree (accesses and debug information, or accesses and a constant passed with the object to a library function), and otherwise the distance to the saved registers, so that a finding never depends on a guessed object boundary.

Done when, on the tier-1 `src/binary` fixtures for x86-64, AArch64, ARM32 and i386 at `-O0` and `-O2`, the recovered extent of every labelled stack and global buffer equals the source's `sizeof`, or is reported as "saved-register bound" with the actual distance, and no recovered extent is smaller than the real object.

### D3. The fixed point with call effects

Run the analysis over each function's CFG with a worklist in reverse post-order, widening at loop heads, and replay the converged state at each instruction for the detectors. At a call, clobber the caller-saved registers from the ABI table, apply the callee's summary (an API summary from D4 or a function summary from D5), and otherwise assume the callee may write through any pointer argument and anything reachable from it. Calls to no-return functions end their path. Record per function whether it converged, the number of visits, and any budget hit.

Done when every function of the tier-1 x86-64 and AArch64 builds converges within the default budgets or is recorded as not assessed with a reason, when a test shows a callee's write through a pointer to the caller's frame invalidating the slots it may change (a case `absint.py` gets wrong today), and when the engine's output is the same on two runs over the same input.

### D4. API summaries

Add a data file, `blint/data/memsafe/apis.yml`, that describes library functions by name and platform family (glibc, musl, bionic, Apple libSystem, msvcrt, ucrt, mingw-w64, and the C++ runtime): argument roles (destination, source, length, count, element size, format and its first variadic argument, file descriptor, allocation size, pointer to free), the relation between them (copies `length` bytes from `source` to `destination`; writes at most `size - 1` characters and a terminator; reads until a NUL), return value semantics (the allocation that may be NULL, the pointer that `realloc` may move, the destination returned by `strcpy`), allocation and deallocation families that pair with each other (`malloc`/`free`, `new`/`delete`, `new[]`/`delete[]`, `HeapAlloc`/`HeapFree`, `CoTaskMemAlloc`/`CoTaskMemFree`, `g_malloc`/`g_free`), the FORTIFY variants and the index of their object-size argument, and no-return functions. Each entry cites the manual page or header that defines it. The engine reads the file; detectors never hard-code function names.

Done when the file covers every library function called in the tier-1 corpus on every platform, when a test checks each entry's argument count against the platform's header prototype in the corpus build, and when adding an entry requires no code change.

### D5. Function summaries

Compute summaries for functions in the binary, bottom-up over the call graph with strongly connected components iterated to a bound: which parameters a function writes through and by how much (a length that is another parameter, a constant, or unknown), which parameters it frees on every path, which it frees on some path, whether it returns a new allocation and of which family, whether it passes a parameter on as a format, and whether it never returns. A summary is used only when the function was fully analysed; otherwise calls to it get the conservative call effect. Summaries are computed from code, never from a function's name.

Done when the wrappers in `src/binary/bin06_wrappers_alloca.c` and `src/binary/bin02_format_strings.c` are summarised as a write of their length parameter through their first parameter and as a format-passing function, when the destroy functions in `src/c/cwe416_destroy_function.c` are summarised as freeing their argument on every path at `-O0` and `-O2`, and when a function that frees only when a counter reaches zero is summarised as freeing on some path only.

### D6. Architectures beyond x86-64 and AArch64

Extend the engine's instruction semantics to i386 (stack arguments, `push`/`pop` effects, the PIC base register), ARM32 and Thumb (conditional execution and IT blocks, `ldm`/`stm`, literal pools, the PC as a base), RISC-V 64 (`auipc` pairs, compressed instructions), MIPS (delay slots, `$gp`-relative calls through `$t9`), and PowerPC 64 LE (the TOC, `mflr`/`mtlr`, update forms). Each architecture is enabled only when D1 to D3's tests pass for it on the tier-1 corpus; until then it is reported as not modelled.

Done when the D1 to D3 acceptance tests pass for i386 and ARM32, and then separately for RISC-V 64, MIPS and PowerPC 64 LE, with the corpus gates of [the evaluation plan](blint-memsafe-evaluation.md) recorded per architecture.

## Risks and open questions

- Pure Python over every instruction of a large binary is slow. The budgets bound it, functions are independent within a bottom-up level and can run in blint's existing process pool, and the evaluation plan checks that the budgets hold on large real binaries.
- Region analysis has no answer for pointers loaded from heap objects whose contents were never written in the function. They stay unknown, and a detector that needs them does not fire.
- Compiler idioms (inlined `memcpy` as vector moves or `rep movsb`, structure copies, `memset` loops) must read as writes of the right width to the right object. The `bin07_compiler_idioms.c` fixture is the negative control for this and must stay silent.
