# Slice 15 (2026-12-08 08:00 – 16:00 EST): Function ID, an MSVC C++ fixture, RTTI

**Goal.**
- After slice 14:
  - the four MSVC C builds import;
  - every C function that still differs from stock is a CRT function stock names by Function ID (`snprintf`,
    `vsnprintf`, `_vfprintf_l`) or a caller of one.
- Function ID is the database lookup by hashes of a function body. 25 of its 73 classes are ported (the `FidDB`
  model, hash and match types). The `.fidbf` file, its tables, the hasher, the seeker and the analyzer are TODO.
- No MSVC C++ binary has been measured, so the Microsoft demangler (slice 14) has only run on unit tests and C names.
- This slice:
  - ports Function ID end to end;
  - adds an MSVC-built `classes.cpp` fixture and triages it;
  - ports what that triage shows is the largest gap, expected to be RTTI.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Function ID databases** are read from the distribution at run time (`ghidra_distribution()`,
`$GHIDRA_RS_GHIDRA_DIST`): `Ghidra/Features/FunctionID/data/*.fidbf`, 10–41 MB each. They are not copied into the
repository.

**Process.** The same as in slices 1–14:
- Opus plans and reviews.
- One Sonnet subagent per task works in its own worktree on `port/s15-<id>-<slug>`.
- At most 3 concurrent builds: C: has about 83 GB free, and a worktree's `target/` is about 30 GB.
- Each brief states the base commit.
- Agents stop starting new work at 14:00, rebase onto the current main, and run the full suite once.
- No agent kills processes by image name, because other worktrees run the same test executables. Kill by PID only.

## Starting point (main @ fab7b518d)

See slice 14's "Final" table (`2026-12-07-slice14-msvc-and-the-microsoft-demangler.md`).

## Round 1 (parallel)

- **D1 · the Function ID database.**
  - Open the shipped `.fidbf` files read-only and answer `FidDB` queries from them.
  - Port `PackedDatabase` (the unpacking and read-only open that `FidFile` needs), `FidFile`, `FidFileManager`
    (the built-in files from the distribution), and `FunctionsTable` / `LibrariesTable` / `StringsTable`.
  - Replace the `FidFile` / table placeholders in `feature/seam_stubs.rs`.
  - Parity is checked against stock: for chosen full hashes, the libraries and function records the 12.2 jar returns.
- **H1 · the Function ID hasher.**
  - Port `FunctionBodyFunctionExtentGenerator` and `MessageDigestFidHasher`, together with whatever `FidHasherFactory`
    still lacks.
  - Parity is checked against stock: for every function of `features-msvc-O0.exe` and `-O2.exe`, our `FidHashQuad`
    (code unit size, full hash, specific hash addend, specific hash) must equal what stock computes.
- **X1 · an MSVC C++ fixture.**
  - Build `elf/classes.cpp` with `cl` (`/Od` and `/O2`, `/MD`, `/EHsc`, RTTI on, `/DEBUG:NONE`) into
    `classes-msvc-O0/O2.exe`.
  - Produce stock goldens and pinned tests, and triage the differences by cause.
  - Fix import and analysis failures (crashes, missing functions) with unit tests. RTTI and Function ID are left to
    their own tasks and only counted.

## Round 2 (planned)

- **F2 · the Function ID analyzer** (after D1 and H1): `FidProgramSeeker`, `FidAnalyzer`, `ApplyFidEntriesCommand`,
  `MatchNameAnalysis`, `NameVersions`, `FidServiceUtil`; measure the four MSVC C builds.
- **R1 · RTTI** (after X1's triage): `RTTI0`–`RTTI4DataType`, `Rtti1`–`Rtti4Model`, `VfTableModel`, `RttiUtil`,
  `RttiAnalyzer`; measure `classes-msvc`.

## Progress

| task | merge | effect |
|---|---|---|
| D1 | c65017d15 | The shipped `.fidbf` files are plain buffer files that the existing `ReadOnlyDatabase` reads, so `PackedDatabase` / `BufferMgr` were not needed (stay TODO). Ported `FunctionsTable`, `LibrariesTable`, `StringsTable` (DONE), `FidFile` / `FidFileManager` (stay TODO: no preference persistence, change listeners or packed-file update), `FidFilter`, `FidProgramID`; placeholders removed. Oracle `scripts/fixtures/fid_oracle/` (12.2 jar over all 10 files): 399 rows — libraries, `canProcess`, 66 hash queries (196 records, in order), 44 signed at-or-after probes; `ghidra-rs/tests/fid_parity.rs` matches all. Name-regex search uses the `regex` crate (no look-around). D1's run on its own tree had one timing failure (`rows_stay_fast_over_a_million_rows`, under load from a concurrent build); merged together with H1 instead. |
| H1 | c65017d15 | `FunctionBodyFunctionExtentGenerator`, `MessageDigestFidHasher` (DONE), and the masks-only recording of `SleighDebugLogger` (stays TODO) feeding `getInstructionMask` / `getOperandValueMask`. Hashes equal stock on every function: `features-msvc-O0` 122 / 122 (45 too short on both sides), `-O2` 117 / 117 (oracle `scripts/fixtures/fid_hash_oracle/`, goldens `*.ghidra-fid-hashes.tsv`). The one cause found: stock's `InstructionDB.getOperandType` ORs in ADDRESS when the operand's primary reference goes to memory, stack or external, so `lea rcx,[addr]` is not a counted scalar. Rebased onto D1 by the coordinator (conflicts in `seam_stubs.rs`, `fid_service.rs`; the parity test's stand-in manager replaced by `FidFileManager::for_distribution(None)`); suite 39,186 passed on that tree. |
| X1 | 02994594f | `classes.cpp` built with `cl` 19.51 (`/EHsc /GR /Od|/O2 /MD`, no PDB) into `classes-msvc-O0/O2.exe`; stock goldens 298 / 136 functions, 254 / 92 C files; stock deterministic across runs. Imports and analyses with no crash; calls exact. C exact 190 / 254 (O0), 69 / 92 (O2). Triage by stock with analyzers off: with RTTI and Function ID both off, stock's functions, calls, data, frames and signatures equal ours. RTTI: 3 / 8 functions, 69 data rows missing, 20 extra, 25 changed (both builds), C files 21 / 22. Function ID: 17 / 1 functions, C files 39 / 0; both: 4 / 1. Fixed: the constant propagator replaces a CALL with a call fixup by the fixup's p-code (`SymbolicPropogator.checkForCallFixup`, real `InjectPayloadSleigh.inject/getPcode`), which also took `features-msvc-O2` frames (0,0,1) → (0,0,0). The C-level split is by first differing lines, not by per-analyzer stock C goldens. Rebased by the coordinator onto D1+H1 (clean); suite 39,197 passed on that tree. |
| F2 | 69dbb9975 | `FidAnalyzer` ("Function ID", default on, before FUNCTION_ID_ANALYSIS), `ApplyFidEntriesCommand`, `FidProgramSeeker`, `MatchNameAnalysis`, `NameVersions`, `FidServiceUtil`, `FIDFixedSizeMRUCachingFactory`, `SetLabelPrimaryCmd` (DONE) and the `DemanglerUtil.demangle(Program, String)` overload (row stays TODO); the `FidSearchResult` / `FidProgramSeeker` placeholders removed. Hasher and service calls take `&ProgramDB`. Every MSVC C build is now exact in functions, frames and signatures and prints every function as stock: `features-msvc` O0 84 → 91 / 91, O2 84 → 87 / 87, `funcs-msvc-O0` 42 → 44 / 44. `classes-msvc-O0` C 190 → 208. Deviations (in `docs/decompiler-shapes.md`, "F2"): a match whose record has no library is skipped where Java throws; skippers other than x86 are passed to `FidService::new` (no class searcher). The coordinator re-ran the suite on F2's exact tree (no log found from the agent's own run): 39,256 passed. |
| R1 | ca0e6cb5b | `RttiAnalyzer` ("Windows x86 PE RTTI Analyzer", before REFERENCE_ANALYSIS), `TypeDescriptorModel`, `Rtti1`–`Rtti4Model`, `VfTableModel`, `RttiUtil`, the abstract create-data models and the six background commands (17 rows DONE). `EHDataTypeUtilities`, `MSDataTypeUtils`, `ProgramMemoryUtil` partly ported (stay TODO); `RTTI0`–`RTTI4DataType` (deprecated, off the analysis path) not ported. On its own: `classes-msvc` data exact (69 missing, 20 extra, 25 changed → 0 in both builds), O2 C 69 → 91. The coordinator rebased it onto F2 (conflicts in the `classes` pins, the C floors and the doc) and measured the combined tree: `classes-msvc-O2` exact in every analysis and 92 / 92 C; `-O0` exact apart from 14 signature rows (not FID, not RTTI; untraced), C 232 / 254. Suite 39,269 passed on that tree. |

## Final

| fixture | slice start | slice end |
|---|---|---|
| `features` MSVC O0 / O2 C (of 91 / 87) | 84 / 84 | **91 / 87 (all)** |
| `funcs` MSVC O0 / O2 C (of 44 / 43) | 42 / 43 | **44 / 43 (all)** |
| `classes` MSVC O0 / O2 C (of 254 / 92) | not built | **232 / 92** |
| `classes` MSVC analysis vs stock | not built | O2 exact; O0 exact but 14 signature rows |
| Function ID hashes (`features-msvc` O0 / O2) | not ported | **122 / 122, 117 / 117** |
| Function ID database queries (`fid-oracle.tsv`, 10 files) | not ported | **399 / 399 rows** |
| other fixtures (ELF, MinGW PE) | as slice 14 | unchanged |

Every merge was the exact tree a green full suite ran on: D1+H1 39,186, X1 39,197, F2 39,256, F2+R1 39,269 passed, 0
failed. H1 was rebased onto D1 and R1 onto F2 by the coordinator and re-run there.

### Review items
- **Timing tests under load.** `code_unit_listing::tests::rows_stay_fast_over_a_million_rows` (40 ms debug budget)
  failed once on D1's own tree while another worktree was building; it has passed in every other run. Also seen in
  earlier slices: `util::async_debouncer::tests::bypass_settles_immediately_without_waiting_for_a_window` (20 ms).
  Neither was changed; both are worth a look by a human (a budget sized for an idle machine).
- **D1:** `FidFile` / `FidFileManager` stay TODO: no preference persistence of user-added or inactive files, no
  change listeners, no `createNewFidDatabase`. `PackedDatabase` / `BufferMgr` were not needed for the shipped files.
- **F2:** its report gave suite totals but no log path; the coordinator re-ran the suite on the same commit before
  merging. Function ID's effect on the MinGW and ELF fixtures is nil; the explanation (the shipped databases cover only
  Visual Studio libraries) was not checked against stock.
- **R1:** `findTypeInfoVftableLabel` reproduces Java's effective never-finds-a-label behaviour. The vftable's
  `pointer` type is a dynamically sized pointer, because a sized one is named `pointer64` and stock's is not. The
  digit-table string slice 14 noted is no longer defined once RTTI runs; the mechanism was not isolated.
- No agent killed processes by image name this slice.

### Next slice
See `2026-12-08-slice16-msvc-residue-and-32-bit-msvc.md`: the 14 `classes-msvc-O0` signature rows and 22 C files, x86
MSVC fixtures, the MinGW PE residue.
