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
