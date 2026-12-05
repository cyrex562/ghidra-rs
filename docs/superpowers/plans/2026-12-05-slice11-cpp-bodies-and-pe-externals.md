# Slice 11 (2026-12-05 18:45 – 2026-12-06 02:45 EST): C++ bodies, PE externals, slice 10's review debt

**Goal.**
- Slice 10 made the `classes` ELF names and signatures exact and closed the PE call references.
- What is left:
  - C bodies: 108 of 183 (ELF O0) and 17 of 33 (O2) still differ.
  - PE: 8 external functions, behind about 34 / 30 C diffs.
  - The slice 10 review items.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–10: Opus plans and reviews; one Sonnet subagent per task works in its
own worktree on `port/s11-<id>-<slug>`; at most 4 concurrent builds. Each brief states the base commit.
Agents stop starting new work at 00:45 and run the full suite once.

## Starting point (main @ dfa6db487)

| fixture | slice 10 end |
|---|---|
| `funcs` ELF (all builds) | all |
| `funcs` PE O0 / O2 (of 503) | 496 / 497 |
| `shapes` ELF O0 / O2 (of 43) | 43 / 43 |
| `shapes` PE O0 / O2 (of 532) | 525 / 517 |
| `classes` ELF O0 / O2 C | 75 of 183 / 16 of 33 |
| `classes` PE O0 / O2 C | 1367 of 1467 / 1226 of 1322 |
| `classes` ELF O0 frames / signatures differing | 5 / 5 |
| `classes` data (missing, extra, differ) ELF O0 / O2 / PE O0 / PE O2 | (4,1,18) / (1,0,17) / (0,0,2) / (0,0,5) |

Full suite 38,967 passed.

## Round 1 (parallel)

- **K1 · C++ class bodies (ELF).**
  - Triage the 108 / 17 differing `classes` ELF C functions by the cause of the first differing line.
  - Then complete the partial `Demangled*` classes the largest buckets need:
    - `DemangledFunction`: the class structure as a real data type, and `this` typed as a pointer to it;
    - `DemangledDataType`: real `DataType` objects, function-pointer types;
    - `DemangledVariable`: typed data (`CreateDataCmd`);
    - `DemangledString`: `CreateStringCmd`.
- **X1 · PE external functions.**
  - Find which stock analysis creates an external function for the 8 imports called through their IAT slot
    (`GetLastError`, `Sleep`, critical sections, `_aligned_free`, `GetSystemTimePreciseAsFileTime`,
    `RtlCaptureContext`), and port it.
  - The `_RTL_RUN_ONCE` redefinition failures (2 decompiles).
  - The 2 / 5 PE cells typed `pointer` in stock and `undefined *` here.
- **T1 · decompiler residue.**
  - The 5 template functions that Call Convention ID marks `__stdcall` where stock leaves `unknown`.
  - The `risky` decompiler panic (BTreeMap range).
  - `table_lookup` (shapes ELF), if time allows.
- **M2 · slice 10 review debt.**
  - P5: data mutability is cleared with the data; the ELF GOT is marked constant.
  - R4: `addDataReferences` for arrays and nested structures.
  - E2: a pointer-typedef's offset reference as a real offset reference.
  - ELF C4: the `.data.rel.ro` relocation fixup.
  - The stale `InjectPayloadCallother` placeholder.

## Progress

| task | merge | effect |
|---|---|---|
