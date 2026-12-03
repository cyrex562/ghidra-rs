# Slice 6 (2026-12-02 22:15 – 2026-12-03 06:15 EST): C output parity with stock Ghidra

**Goal.** Make the decompiler's C output and recovered signatures match stock Ghidra 12.2 on real
binaries, not just on the C++ datatests: every ELF funcs-O0 function byte-identical, the PE
Parameter ID gap closed, program data types reaching the decompiler, and more stock C goldens.

**Process.** As in slices 1–5: Opus plans and reviews; each task is one Sonnet subagent in its
own worktree on `port/s6-<id>-<slug>` cut from `main`; Opus reviews against the C++/Java source,
merges into `main`, runs the full suite (`bash scripts/test_windows.sh --workspace --exclude
ghidra-qt -j 4 --no-fail-fast`), pushes. At most 4 concurrent agent builds. Clear each worktree's
`target/` once its branch merges. Shape decisions in `docs/decompiler-shapes.md` before the code
(merge conflicts there with `merge_shapes.py`). No `todo!`/`unimplemented!`/placeholder bodies,
no `TODO` comments.

## Starting point (main @ 9beaad19)

ELF funcs-O0 C golden: 10/14 functions identical. Datatests: 493/571 stringmatches, 178/178
decompile. PE Parameter ID commits 453/503 stock signatures (50 left alone).

## Round 1 (parallel)

- **C1 · ELF funcs-O0 C golden 14/14** — the remaining differences: library prototypes on calls
  (`printf`, `exit` from `generic_clib_64.gdt`, applied by `ApplyDataArchiveAnalyzer`, not yet
  seen by the decompiler), program stack-variable symbols in the local scope, GOT pointer names
  (`PTR___gmon_start___…`), `_start`'s third stack parameter.
- **F1 · float/register parameter recovery** — the 50 PE O0 functions Parameter ID leaves alone
  (`in_XMM*`, `in_RCX` inputs not recovered as parameters). Diagnose against the C++ and port
  what is missing; raise the PE frames pin.
- **I1 · datatests short of stock** — flow inlining (`option inline`), `union_datatype`,
  `stackstring`/`heapstring`, `pointerrel`, `revisit` (`print raw`).
- **G2 · ELF funcs-O2 stock C golden** — generate with the Ghidra 12.2 distribution headless,
  pin what is identical, fix core differences (not C1's causes).

## Round 2 (candidates)

- **D1 · program data types in the decompiler** — signatures with named structs/typedefs by
  value, `<data_organization>`/`<enum>` decoding in Architecture (needs a fixture with structs).
- **G3 · funcs-O0-g (DWARF) and PE stock C goldens** — after C1 (local names/types overlap).
- **Q1 · speed** — Parameter ID (~2 min per PE import, debug) and switch analysis (~17 s).
- Analyzer classes left partly ported in slice 5 (manifest TODO).

## Progress

(updated as tasks merge)

- G2 merged (20c9c282): stock C golden for ELF funcs-O2, 10/14 identical; `main`/`fact` pick the
  other no-exit arm as the `if` body (→ S3).
- C1 merged (9aaded8f): GOT pointers named after their imports and sized by the program; funcs-O0
  11/14. `main`/`die` differ by stock's variadic call-site overrides (FormatStringAnalyzer → V1);
  library prototypes were already applied.
- F1 merged: Parameter ID's decompiler sends no syntax tree (Java's `toggleSyntaxTree(false)`), so
  no `in_` inputs are seen; PE O0/O2 commit all 503 signatures, 492 identical to stock.
- I1 merged (27185aea): flow in-lining, edits after a decompile, local-frame spacebase symbols,
  architecture strings in the printer, ECMAScript patterns; stringmatches 493 → 558/571.
- S3 merged (54e11646): `orig_src` is a 2026-07-01 pre-release snapshot; the 12.2 release ships its
  own, newer C++ (64 files differ). `BlockIfNoExit`/`preferComplement` ported from the release; the
  datatests read the release's newer copies. funcs-O2 `main`/`fact` match.
- V1 merged (d70bf330): Variadic Function Signature Override (default on in the 12.2 release, off in
  `orig_src`), call-site prototype overrides into the decompiler; `die`/`main` match.
- R1 merged: processor spec and compiler-spec global ranges in the data-test world, iop raw printing;
  stringmatches 558 → 571/571.
- P3 merged (507f7cf9): stack parameter references from the release's `ActionInputPrototype`/varmap;
  ELF funcs-O0 and funcs-O2 C **14/14 identical to stock** each.
- U1b + U1a merged (9f6a392c): rules, jump tables, subflow, printc, database, types, addresses brought up
  to the release C++; datatest stringmatches 575/575 (incl. the release-only `ifnoexit.xml`).
- G4 merged: stock C goldens for AArch64 O0/O2, DWARF O0-g, thumb user functions; program stack locals
  sent to the decompiler (`<localdb>`), DWARF unresolved-local comments, `UnknownProtoModel`.
- G3 merged (10159284): stock C goldens for PE funcs-O0/O2 (503 functions each); goto labels from the
  program; data-organization sizes only where Java sends them.

## Final (06:10 EST)

Stock-C parity (functions byte-identical to Ghidra 12.2's decompiler):

| fixture | start of slice | end |
|---|---|---|
| ELF x86-64 funcs-O0 | 10/14 | **14/14** |
| ELF x86-64 funcs-O2 | — | **14/14** |
| ELF x86-64 funcs-O0-g (DWARF) | — | 13/14 |
| ELF AArch64 O0 / O2 | — | **11/11** / 10/11 |
| ELF thumb O0 (user functions) | — | 5/7 |
| PE funcs-O0.exe / O2.exe | — | 262/503, 261/503 |
| C++ datatest stringmatches | 493/571 | **575/575** |
| PE Parameter ID signatures identical | 453/503 | 492/503 (none left alone) |

Key finding: `orig_src` is a 2026-07-01 pre-release snapshot. The 12.2 release ships its own C++
(`tools/ghidra-dist/.../decompile/cpp`, 64 files differ) and Java (`*-src.zip`); stock behaviour follows
the release (e.g. `BlockIfNoExit`, `ActionInputPrototype` stack refs, FormatStringAnalyzer default on).

Next (slice 7) candidates:
1. U1c merged after close (e6a083a8): the rest of the release C++ (coreaction, funcdata*, override, fspec,
   heritage, flow, add-tree `nearestArrayedComponent`); left: `decodeFlowOverride`, spacebase scope ids.
2. PE C differences (G3 buckets): variable naming/merging (191), register return values / SSE constant
   folding (81), `SUB`/`CONCAT` piece extraction (73), prototype/return type (71), stack array layout.
3. Read-only constant folding stock does not do (aarch64-O2 `fact`, thumb), `_func_int_int *` named
   code types (program-side data type store), thumb `sincosl` "join without pieces".
4. Java side: diff the release `*-src.zip` against `orig_src` for ported classes (analyzers, loaders).
5. Decide whether to update `orig_src` to the 12.2 release tag (user decision).

For review:
- `orig_src` vs release: ports now follow the release where they differ; `datatests.rs` reads the
  release's newer datatest copies.
- U1b: `opCollapseIndirectsForCopy` sizes the front `SUBPIECE` with `bytesBefore` (release passes
  `bytesAfter`, 0 without a back piece); `RuleIndirectCollapse` tests replaced by tests of its release
  replacement (`RuleAliasUpdate`), two old cases without counterpart.
- P3: the `updateInputNoTypes` test case was removed with the function (absent from the release).
- G3: the PE goldens are generated with the window's `DecompileOptions`; the ELF goldens with a bare
  `DecompInterface` (C++ defaults). Regenerating ELF with options would change `_init`/`_start`.
- Agents twice re-ported work already on main (P3/G4 stack parameter, G3/G4 stack locals) because
  their worktrees started from an older commit; main kept one copy each.
