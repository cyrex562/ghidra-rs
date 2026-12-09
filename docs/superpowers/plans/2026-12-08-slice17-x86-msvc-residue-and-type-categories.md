# Slice 17 (2026-12-08 22:20 – 2026-12-09 06:20 EST): the x86 MSVC residue, data type categories, the Gnu demangler tests

**Goal.**
- After slice 16:
  - every x64 MSVC build is exact;
  - the six x86 MSVC builds are close: `funcs` exact; `features` one frame row each, C 96 / 96 and 86 / 87;
    `classes` O0 one signature row, C 254 / 257; O2 two call rows, C 99 / 100.
- What is left on x86 (W1's cause table in `docs/decompiler-shapes.md`, read off the diffs, not confirmed):
  - x87 local layout: stock's frames have 16-byte `float10` slots (`features` O0 `004020b0`, O2 `004016f0`; O2
    `LocalSize` 460, ours 444);
  - Function ID: the `FID_conflict:` function takes its parameter types from the matched entry (`classes` O0 `004030d0`;
    C `4030d0`, `401d90`, `401dc0`);
  - computed calls: stock records `COMPUTED_CALL` references at `classes` O2 `00401e8e` and `00401e97` that we do not;
  - local declaration order in `classes` O2 C `401820`, with one extra `undefined1` local in ours.
- D2 left the program's data type store keyed by name only, with no categories. Java's `findDataType` and the
  `/Demangler/...` types can therefore not resolve as in Java.
- `GnuDemanglerTest` and `GnuDemanglerParserTest` are not ported.

**Schedule change.** The session running the slice ended at about 22:30 with X1 and X2 interrupted (their
work uncommitted, nothing lost). The slice resumed at 06:25 on 2026-12-09 and now runs to 14:20 EST; agents stop
starting new work at 12:20. X1 and X2 had both ported `getFunctionPurge` (the purge read from the function store) in
`symbolic_propogator.rs`; X2 owns it, X1 drops its copy.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–16:
- Opus plans and reviews.
- One Sonnet subagent per task works in its own worktree on `port/s17-<id>-<slug>`.
- At most 2 concurrent builds this slice (66 GB free; a worktree's `target/` is about 30 GB). Check `df` first.
- Each brief states the base commit.
- Agents stop starting new work at 04:20, rebase onto the current main, and run the full suite once.
- No agent kills processes by image name, because other worktrees run the same test executables. Kill by PID only.
- Pins are only ever tightened. A timing test that fails under load is reported, not changed.

## Starting point (main @ 46a0dad92)

See slice 16's "Final" table (`2026-12-08-slice16-msvc-residue-and-32-bit-msvc.md`).

## Round 1 (parallel)

- **X1 · x86 decompiler-side residue: `float10` local slots and local order.**
  - Confirm each cause with stock first: run stock headless (`scripts/fixtures/gen_golden.sh` machinery) on the build
    with single analyzers switched off, and diff our state against stock's.
  - `features` O0 `004020b0` / O2 `004016f0` frames and C `4016f0`; `classes` O2 C `401820`.
  - Fix with unit tests; tighten the pins in `features_fixture.rs`, `classes_fixture.rs`, `decompiler_c_output.rs`.
- **X2 · x86 analysis-side residue: Function ID parameter types and computed calls.**
  - The same confirmation first.
  - `classes` O0 `004030d0` signature and C `4030d0`, `401d90`, `401dc0`; `classes` O2 calls `00401e8e -> 00401d20`
    and `00401e97 -> 004017e0`.
  - Fix with unit tests; tighten the pins.

## Round 2 (planned)

- **C1 · categories in the program's data type store**, so `findDataType` and the `/Demangler/...` types resolve as
  in Java (D2's leftover).
- **G2 · `GnuDemanglerTest` and `GnuDemanglerParserTest`** ported against the 12.2 Java, fixing what they find.

## Progress

| task | merge | effect |
|---|---|---|
| X1 | 04b7035e4 | `features-msvc32` O0/O2 frames (0,0,1) → exact and O2 C 86 → 87 / 87; `classes-msvc32` O2 calls (2,0) → exact and C 99 → 100 / 100. Causes, checked against a stock 12.2 dump of frames, stack references and instructions (not by switching analyzers off): (1) the stack depth was lost after a callee with a known purge, because `SymbolicPropogator.getFunctionPurge` always answered unknown (X2's commit, carried here unchanged; it also closes the two COMPUTED_CALL rows); (2) a function in custom storage clears only its own return across a call (`getReturnVarnode`; the `float10` return in ST0 is why stock's callee is custom), `CommittedStorage.custom`; (3) the decompiler is sent the callee's extrapop, purge plus stack shift (`FunctionPrototype.grabFromFunction`), which removed `401820`'s extra locals and argument. Suite 39,339 passed. |
| X2 | 9405dcf4d | `classes-msvc32` O0 signatures (0,0,1) → exact and C 254 → 257 / 257, so every x86 MSVC build now prints all its functions as stock does. Causes: (1) the two COMPUTED_CALL rows were the unknown purge (`getFunctionPurge`, confirmed by stock runs and a trace of our propagator; X1 carried the commit); (2) `004030d0`: of the mangled labels Function ID leaves, the last must win, but `isDefinedFunctionDataTypes` read the first signature's default-named parameters as IMPORTED where stock's `ParameterDB.setName` gives them `DEFAULT` (confirmed against stock and the Java); (3) `401d90`: a parameter with no storage sends the decompiler a partial prototype whose user-named parameters are name-locked (`LocalSymbolMap.grabFromFunction`), so `this` keeps its name (read from the Java and measured; no stock experiment, no dedicated unit test, covered by the C pin); (4) `401dc0`'s extra `DAT_00408000 ^ ...` argument was the missing extrapop (X1's fix), not the callee's prototype. Suite 39,340 passed; its one failure was X2's untracked scratch binary `x2_probe` (needs env vars), moved out of the worktree and not committed. |
| C1 | ff27e1ee4 | The program's named type store files each type under its category path (`CategorizedTypes<T>` in `named_type_store.rs`, keyed by category and name, `/` for the root). `DemangledDataType.findDataType` ports Java's loop over `findDataTypes` (root and namespace category rules), so a demangler type from an earlier resolve is found, not recreated, and the same name in two categories is two types. `maybeCreateClassStructure` finds or makes the class structure in its namespace's category (`findExistingClassStruct` / `createPlaceholderClassStruct`), and the `this` pointer takes that category. DWARF, data archives, the demangler and `create_data` record the categories Java gives them. No pin moved. Left: `.conflict` names, the decompiler core still names types by bare name (Java uses type ids), `getPreferredRootNamespaceCategoryPath` treated as unset. Suite 39,348 passed. |
