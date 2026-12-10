# Slice 18 (2026-12-09 19:07 – 2026-12-10 03:07 EST): the Thumb C library and Mach-O C

**Goal.**
- After slice 17, every x86 fixture (ELF, MinGW PE, MSVC x64 and x86) prints every function as stock 12.2 does, the
  MinGW PE residue being stock's own variation.
- The non-x86 coverage is much thinner:
  - `elf/funcs-thumb-O0` (440 functions, most of them a statically linked C library): only the 7 user functions
    and `sincosl` are compared with stock's C;
  - `elf/funcs-thumb-O2` has no C golden at all;
  - the four Mach-O builds (`macho/funcs-{x86_64,arm64}-{O0,O2}`) have analysis goldens but no C goldens, and no C
    comparison.
- The statically linked library is real, compiler-written code nobody hand-picked, so it is the best source of
  residue left in the repository.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–17:
- Opus plans and reviews.
- One Sonnet subagent per task works in its own worktree on `port/s18-<id>-<slug>`.
- At most 2 concurrent builds (75 GB free; a worktree's `target/` is about 30 GB). Check `df` first.
- Each brief states the base commit (b05796281 plus this plan's commit).
- Agents commit as they go, stop starting new work at 01:07, rebase onto the current main, and run the full suite
  once.
- No agent kills processes by image name; kill by PID only.
- Pins are only ever tightened. A timing test that fails under load is reported, not changed.
- Each cause is confirmed against stock (a stock headless run, its dumps, or the 12.2 source) before it is fixed.
- The two tasks share the decompiler and may find the same cause. Each reports a cause it finds in shared code
  (`ghidra-rs/src/decompiler/`, `decomp_interface.rs`) to the coordinator before fixing it, so only one fixes it.

## Starting point (main @ b05796281)

See slice 17's "Final" table.

## Round 1 (parallel)

- **T1 · Thumb: all of `funcs-thumb-O0` against stock, and a `funcs-thumb-O2` C golden.**
  - Compare all 440 functions of `funcs-thumb-O0`, not only the user functions; record total, exact and
    normalised counts as floors.
  - Generate `funcs-thumb-O2.ghidra-c` with the stock machinery (`scripts/fixtures/gen_decompiler_golden.sh` /
    `gen_golden.sh`) and compare it the same way.
  - Bucket the differences by cause, fix the largest buckets with unit tests, and pin what is exact.
- **M1 · Mach-O C goldens and comparison.**
  - Generate `.ghidra-c` goldens for `macho/funcs-{x86_64,arm64}-{O0,O2}` with the stock machinery.
  - Add C comparisons in `ghidra-ui-model/tests/decompiler_c_output.rs` (import via the Mach-O loader).
  - Fix what differs, with unit tests; pin the counts.

## Progress

| task | merge | effect |
|---|---|---|
| M1 | 9487a3a76 | Stock C goldens for `macho/funcs-{x86_64,arm64}-{O0,O2}` (`gen_decompiler_golden.sh` takes the Mach-O names and a `GHIDRA_HOME_DIR` override) and C comparisons through our Mach-O loader: our import finds stock's functions, and all 26 print exactly as stock's (7 / 6 / 7 / 6), pinned as floors equal to the totals plus every name must-match. No code changed: the fixtures are small (no libc), so they carried no residue. Suite 39,559 passed. |
| T1 | 53864314f | All 440 functions of `funcs-thumb-O0` compared with stock: 213 → **396** exact (and normalised); a `funcs-thumb-O2` stock C golden, 9 / 9. Causes, each confirmed by a stock dump: (1) DWARF STORAGE-mode functions keep custom storage with an unknown convention, and Call Convention ID skips them (87 functions; `FunctionStore::has_custom_variable_storage`, `FuncProto::mark_custom_storage`); (2) DWARF expression operands print their sign, `DW_OP_breg13: +8` (12); (3) the DWARF importer reads the members of plain structures, `populateStubStruct` (about 82; bit-fields, base classes and declarations stay name-only); (4) and enumerators, `populateStubEnum` (4; same-named enum merging not ported). (3) and (4) have no importer unit test, only the fixture floor. Left (44): `f80` in `q0:10` (about 20), `f16` casts (about 12), and six smaller ones in `docs/decompiler-shapes.md` `## T1`. Suite 39,563 passed; its one failure was T1's untracked probe `t1_probe`, moved out. |
| A1 | 92a06ec45 | AArch64 `shapes`, `features`, `classes` at O0 / O2 built with Zig, stock analysis and C goldens, comparisons pinned. C exact: `shapes` 40 / 40 both, `features` 56 / 56 both, `classes` 173 / 210 and 24 / 53. Analysis exact for `shapes`/`features` but `.dynamic` data rows (0,0,2) at O0; `classes` far from exact (data, frames, signatures). Causes, from the 12.2 Java: DWARF `__thiscall` drops the explicit `this` and names parameters `param_<formalIndex+1>`; `DemangledFunction.isParameterMismatch` counts the `this` auto-parameter (`getParameterCount`), so the GNU demangler no longer overwrites DWARF signatures (signature rows 616 → 295 and 410 → 144; mechanism inferred from results); `ElfHeader.getTypeSuffix` comes from the handling extension (`Elf64_Dyn_AARCH64`). Left: DWARF structures with base classes, enums, global variables (the largest bucket), about 140 missing COMPUTED_JUMP references in large libc++ functions, `tpidr_el0`, frames. Suite 39,580 passed; its one failure was A1's untracked scratch test `a1_dbg`, removed. |
| T2 | 4461eda09 | Thumb residue. `funcs-thumb-O0` C 396 → 417 / 440 exact. Causes, from the 12.2 Java: `MappedEntry.encode` sends a logical size only for an `AbstractFloatDataType`, so a parameter typed by a DWARF typedef of a float (`f16`, `f32`) keeps its plain register instead of a float-extension join (`FuncProto::unjoin_float_extensions`; about 20 functions printed `SUB42((float)x,0)` instead of `(u16)x`); the hidden return pointer is named `__return_storage_ptr__` (+1). Pins: Thumb O0 floors 396 → 417, new `THUMB_LIBRARY_MUST_MATCH` (half-float functions). Left: about 19 `f80` functions where stock keeps one `in_q0` and ours splits it into `in_s0..` (cause not found; needs a stock p-code diff), an extra "Unknown calling convention" warning on four `__aeabi_fix*ti`, local types in two functions. The hidden-return rename test is weak (no real hidden-return case in the toy model). Suite 39,582 passed, 0 failed. |

## Round 2

- **A1 · AArch64: the richer fixtures.** M1 found the Mach-O builds exact but small. AArch64 so far has only
  `funcs` (11 functions). Build `shapes.c`, `features.c` and `classes.cpp` for `aarch64-linux-gnu` at O0 and O2
  with the installed Zig (as `elf/build.sh` builds `funcs-aarch64-*`), generate stock's analysis and C goldens,
  add the analysis and C comparisons the x86-64 builds have, and fix what differs. T1 owns the DWARF
  custom-storage cause.
- **T2 · Thumb residue: `f80` in `q0:10` and `f16` casts** (T1's two largest leftover buckets, shared decompiler
  code; T2 owns them).
- **A2 · AArch64 `classes`: DWARF structures with base classes and other members not yet imported** (A1's largest
  leftover; the DWARF importer only).
