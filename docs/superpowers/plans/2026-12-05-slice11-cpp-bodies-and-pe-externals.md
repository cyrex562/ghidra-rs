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
| T1 | 467fb659a | Call Convention ID skips `std::` functions (`isInStdNamespace`): classes ELF O0 frames/signatures (0,0,5) → (0,0,0). The `risky` "panic" was the import-time demangler asking for a reversed listing range (`DemangledAddressTable` length -1); reversed ranges are now empty, as in Java. `table_lookup` was already exact. |
| K1 | cac1598aa | A function's scope comes from its symbol's namespace; `this` is a typed pointer to the class structure (made when the demangler applies a member function and when convention analysis makes a `__thiscall`); demangled placeholder types resolve into the program's types; external locations have namespaces; `CreateStringCmd` ported (DONE). Classes ELF C 75 → 167 of 183 (O0), 16 → 33 of 33 (O2). 16 O0 functions left (type-id order, a by-value lambda, heritage warnings, vtable `&DAT_` operands). |
| M2 | f30a59510 | Data mutability is a setting of the data, cleared with it; ELF initialized `.got*` blocks read-only and the indirect-linkage pointer constant (`processGOTSections`); `addDataReferences` over arrays, nested structures and typedefs; pointer typedefs with an offset get offset references; `InjectPayloadJava` extends the real `InjectPayloadCallother` (placeholder removed). No pin moved. ELF C4 needed nothing: the fixtures are `-no-pie` with no `R_X86_64_RELATIVE`. One test now asserts the `.got.plt` cell read-only (as Java) and `.data` writable. |
| X1 | 129b1b6f1 | Stock creates the 8 PE external functions through `CreateFunctionCmd`'s external branch (`ExternalLocation.createFunction`, reached from `OperandReferenceAnalyzer` → `FunctionAnalyzer`); ported. The decompiler's pointee-by-name reuses an existing struct or union (`_RTL_RUN_ONCE`, 2 failures → 0). Classes PE signatures (8,0,54)/(8,0,50) → (0,0,45)/(0,0,41); C 1367 → 1398 of 1467 (O0), 1226 → 1256 of 1322 (O2). The 2 / 5 `pointer` cells are diagnosed (analyzer order), not fixed. |
| S2 | 59205264a | Of the six PE "switch" functions, three were P1 (RCX/XMM0) or X1's externals; the other three had a switch variable that was never narrowed: `ActionDeadCode` now consumes a BRANCHIND input by the jump table's `getSwitchVarConsume()` as the C++ does. No count moved: those three still differ by a one-byte load typed as a size-1 pointer (`(undefined1 *)0x6e`), traced to `ActionInferTypes`' first `write_back`, not found. No new unit test (covered by the C comparisons). |
| K2 | b4e8c05ee | `ActionRestartGroup` drops the restarted analysis's warnings (`clearAnalysis`); parameters with no storage (zero-length structure, default type, its typedef) and those after them are unassigned as in `ParamListStandard.assignAddress`; a class structure replaces a placeholder typedef of `undefined`; `DemangledAddressTable.create_pointers` clears the ELF sized `undefined1[56]` at a vtable. Classes ELF O0 C 167 → **183 of 183**, data (4,1,18) → (0,0,18). Typed demangled data (`DemangledVariable`/`DemangledDataType`) not done: only the unported Microsoft demangler reaches it. |

## Final

| fixture | slice start | slice end |
|---|---|---|
| `funcs` ELF (all builds) | all | all |
| `funcs` PE O0 / O2 (of 503) | 496 / 497 | 496 / 497 |
| `shapes` ELF O0 / O2 (of 43) | 43 / 43 | 43 / 43 |
| `shapes` PE O0 / O2 (of 532) | 525 / 517 | 525 / 517 |
| `classes` ELF O0 / O2 C | 75 of 183 / 16 of 33 | **183 of 183 / 33 of 33** |
| `classes` PE O0 / O2 C | 1367 of 1467 / 1226 of 1322 | **1398 / 1256** |
| `classes` ELF O0 frames / signatures differing | 5 / 5 | **0 / 0** |
| `classes` PE signatures (missing, extra, differ) O0 / O2 | (8,0,54) / (8,0,50) | (0,0,45) / (0,0,41) |
| `classes` data (missing, extra, differ) ELF O0 / O2 / PE O0 / PE O2 | (4,1,18) / (1,0,17) / (0,0,2) / (0,0,5) | (0,0,18) / (1,0,17) / (0,0,2) / (0,0,5) |

Every merge was the exact tree its agent's green full suite ran on (each branch was based on the main it merged
into). Last: K2 on 59205264a, 0 failed.

### Review items
- **T1:** none beyond the fix; `DemangledAddressTable`'s initial length was corrected to 0 by K1.
- **K1:** `CreateStringCmd`'s clear modes map onto three listing entry points rather than `DataUtilities.createData`.
- **M2:** not ported: the EXTERNAL-block branch of `addOffsetMemReference`, `DynamicDataType` components in
  `addDataReferences`, `processDynamicPLTGOT`, `ConstantPropagationAnalyzer.markDataAsConstant`. One test's assertion
  changed (the `.got.plt` cell is read-only, as Java makes it; `.data` stays writable).
- **X1:** `incomplete_named` (decompiler pointee by name) has no unit test of its own; covered by two MUST_MATCH functions.
- **S2:** the `ActionDeadCode` jump-table consume fix has no unit test; it moved no count. S2 ran `taskkill /F /IM` on a
  test executable by name, which can kill another worktree's run.
- **K2:** typed demangled data stays a name (`DemangledVariable`, `DemangledDataType` TODO).
- The 4 `default_transaction_coalescer` tests did not flake this slice.

### Next slice
- PE: the one-byte load typed as a size-1 pointer (`(undefined1 *)0x6e`; S2's trace in `ActionInferTypes`).
- PE: typedef-pointer names in Parameter ID signatures (`LPCRITICAL_SECTION`, `PSRWLOCK`; 45 / 41 rows); candidate:
  `get_typedef`'s "existing type" error swallowed by `.unwrap_or(base)`.
- PE: the 2 / 5 `pointer` cells (analyzer order between the reference analyzers and Create Address Tables).
- `classes` ELF data: 18 / 17 differing rows.
- The `funcs` PE residue (7 / 6) and `shapes` PE (7 / 15), the RCX/XMM0 stock nondeterminism excepted.
- A broader fixture (another real program) now that `classes` ELF is exact.
