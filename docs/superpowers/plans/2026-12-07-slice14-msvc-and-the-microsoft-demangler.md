# Slice 14 (2026-12-07 21:30 – 2026-12-08 05:30 EST): an MSVC fixture, the Microsoft demangler, the `classes` PE portable residue

**Goal.**
- After slice 13:
  - every ELF fixture and `features` ELF prints C identical to stock Ghidra 12.2;
  - `classes` PE has 3 portable causes left (the rest is stock's P1 variation).
- Every PE fixture so far was built by MinGW (`zig cc -target x86_64-windows-gnu`). Windows binaries in the wild are
  mostly MSVC-built, with Microsoft-mangled C++ names, and the Microsoft demangler is 12 of 150 classes ported.
- This slice:
  - closes the `classes` PE portable causes;
  - ports the Microsoft demangler;
  - measures an MSVC-built fixture.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–13: Opus plans and reviews; one Sonnet subagent per task works in its
own worktree on `port/s14-<id>-<slug>`; at most 3 concurrent builds (C: has about 88 GB free; a worktree's
`target/` is about 30 GB). Each brief states the base commit.
Agents stop starting new work at 03:30, rebase onto the current main, and run the full suite once.
No agent kills processes by image name (other worktrees run the same test executables); kill by PID only.

## Starting point (main @ f49beeb31)

See slice 13's "Final" table (`2026-12-07-slice13-pe-classes-residue-and-features-buckets.md`).

## Round 1 (parallel)

- **Q2 · `classes` PE portable residue** (`docs/decompiler-shapes.md` "Q1", "What is left").
  - The `&DAT` pointer compare: 2 / 2 functions. Ours types the symbol `undefined8`, stock `ushort *`. Find what
    applies that type in stock.
  - The `PEXCEPTION_ROUTINE` variable name base: 1 / 1.
  - The `ABS` merge: 0 / 1.
- **M1 · the Microsoft demangler** (`mdemangler`, 138 TODO rows → `demangler/`).
  - Port bottom-up so `MicrosoftDemangler` demangles MSVC symbols as 12.2 does.
  - Parity tests are drawn from Ghidra's own `MDMangBaseTest` vectors.
- **G8 · an MSVC fixture.**
  - Build `features.c` and `funcs.c` with MSVC `cl.exe` (`/Od`, `/O2`, `/MD`, no PDB).
  - Produce stock goldens and pinned tests, and triage by cause. Measurement only.

- **G9 · `LoadConfigDirectory` and the first MSVC measurement** (round 2, from G8's finding). Port
  `LoadConfigDirectory.toDataType` / `CodeIntegrity.toDataType`, make the four MSVC builds import, replace the
  failure pin with real pins, triage.

## Progress

| task | merge | effect |
|---|---|---|
| G8 | d5b469ea4 | `features.c` and `funcs.c` built with MSVC `cl` 19.51 (`/Od`, `/O2`, `/MD`, `/DEBUG:NONE`, no PDB; GNU `__attribute__` mapped to `__declspec(noinline)` by a force-included `msvc_compat.h`, so `funcs.c` `die()` loses `noreturn`). Stock goldens: 122 / 117 functions (`features`), 70 / 69 (`funcs`); stock fails no function. **Every MSVC PE fails to import in ours**: `LoadConfigDirectory::to_data_type` (and `CodeIntegrity`) return `Unsupported`; MSVC images carry `IMAGE_LOAD_CONFIG_DIRECTORY64`, MinGW images do not. The failure and the golden sizes are pinned. G8's port of `toDataType` was blocked by the permission classifier as outside its measurement-only brief; it became G9. Suite 39,021 passed on the merged tree. |
