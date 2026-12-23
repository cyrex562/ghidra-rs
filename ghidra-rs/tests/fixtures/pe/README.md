# PE fixtures

`funcs-O0.exe` and `funcs-O2.exe` are x86-64 PE builds of `../elf/funcs.c` (the same program as the ELF
fixtures) made by `build.sh` with Zig's bundled clang and MinGW-w64. Each carries about 500 functions,
mostly MinGW CRT startup code, because the program is linked statically against the CRT objects.

The `*.ghidra-functions.tsv`, `*.ghidra-calls.tsv`, `*.ghidra-data.tsv`, `*.ghidra-frames.tsv` and
`*.ghidra-signatures.tsv` goldens are what stock Ghidra reports after its default analysis
(`scripts/fixtures/gen_golden.sh`).

## Decompiler goldens

`<name>.exe.ghidra-decompiler.tsv` and `<name>.exe.ghidra-c/<entry>_<function>.c` come from
`scripts/fixtures/gen_decompiler_golden.sh funcs-O0.exe funcs-O2.exe`: every non-thunk, non-external function
of the program (503 per build, each with its C file, none fails) is run through stock Ghidra 12.2's
`DecompInterface.decompileFunction` in headless mode after default analysis, and
`getDecompiledFunction().getC()` (the decompiler window's text) is kept with LF line ends. The decompiler is
set up with `DecompileOptions`' defaults, as the decompiler window does (the ELF goldens are made by a bare
`DecompInterface`, which sends no options; see `docs/decompiler-shapes.md`, "G3"). All functions are kept
(about 1 MB of C per build). The files are generated, never edited by hand.

Run it from a checkout (not a junction) of the repository, or give the real location of `tools/`:

    TOOLS_DIR=<real path of tools> bash scripts/fixtures/gen_decompiler_golden.sh funcs-O0.exe funcs-O2.exe

`ghidra-ui-model`'s `decompiler_c_output` tests (`pe_o0_c_against_the_stock_decompiler_window`,
`pe_o2_c_against_the_stock_decompiler_window`) compare the C of the Rust `DecompInterface` with these files.

## `shapes-O0.exe`, `shapes-O2.exe` (slice 8, task G5)

x86-64 PE builds of `../elf/shapes.c` (36 user functions, one C shape each; see `../elf/README.md`), made by `build.sh` with
`zig cc -target x86_64-windows-gnu` (zig 0.17.0), `-O0` and `-O2`. Their five analysis goldens come from
`FIXTURE_DIR=pe TOOLS_DIR=<tools dir> scripts/fixtures/gen_golden.sh shapes-O0.exe shapes-O2.exe`, the C goldens
(`*.ghidra-decompiler.tsv`, `*.ghidra-c/`) from `scripts/fixtures/gen_decompiler_golden.sh shapes-O0.exe shapes-O2.exe`.

## `classes-O0.exe`, `classes-O2.exe` (slice 10, task G6)

x86-64 PE builds of `../elf/classes.cpp` (the C++ fixture; see `../elf/README.md`), made by `build.sh` with `zig c++ -target x86_64-windows-gnu`
(zig 0.17.0, libc++ and the MinGW runtime linked statically, about 470 KB each), `-O0` and `-O2`. Goldens: `FIXTURE_DIR=pe TOOLS_DIR=<tools dir>
scripts/fixtures/gen_golden.sh classes-O0.exe classes-O2.exe` (five analysis TSVs) and `scripts/fixtures/gen_decompiler_golden.sh classes-O0.exe
classes-O2.exe` (`*.ghidra-decompiler.tsv`, `*.ghidra-c/`). Pinned by `ghidra-ui-model/tests/classes_fixture.rs` and `decompiler_c_output`;
see `docs/decompiler-shapes.md`, "G6".

## `features-msvc-O0.exe`, `features-msvc-O2.exe`, `funcs-msvc-O0.exe`, `funcs-msvc-O2.exe` (slice 14, task G8)

The first non-MinGW PE fixtures: `../elf/features.c` and `../elf/funcs.c` built by `build_msvc.cmd` with MSVC (`cl` 19.51.36260 for x64, Visual Studio 18
Professional, via `vcvars64.bat`): `/Od` or `/O2`, `/MD` (dynamic CRT, 10-20 KB images), `/link /DEBUG:NONE`, no `/Zi`, so no PDB and no PDB path in the image (checked: no
`.pdb` string). Both sources use GNU `__attribute__((noinline[, noreturn]))`; the shared `.c` files are not edited and `msvc_compat.h` (force-included with `/FI`)
maps every `__attribute__(x)` to `__declspec(noinline)`, so `die()` in `funcs.c` loses `noreturn`. The user functions have no symbols (stripped), so the goldens name them `FUN_<address>`.
Goldens as for the other PE fixtures (`FIXTURE_DIR=pe TOOLS_DIR=<tools> scripts/fixtures/gen_golden.sh <names>`, `scripts/fixtures/gen_decompiler_golden.sh <names>`).
Pinned by `ghidra-ui-model/tests/features_fixture.rs` and `decompiler_c_output.rs`; see `docs/decompiler-shapes.md`, "G8".

## `classes-msvc-O0.exe`, `classes-msvc-O2.exe` (slice 15, task X1)

The first MSVC C++ fixtures: `../elf/classes.cpp` (virtual dispatch, inheritance, `std::string`, exceptions, RTTI; not edited) built by `build_msvc.cmd` with the same `cl` (19.51.36260 for x64) as the
C builds above plus `/EHsc /GR` (C++ exceptions and RTTI on): `/Od` or `/O2`, `/MD`, `/link /DEBUG:NONE`, no PDB. 34816 bytes (`-O0`) and 21504 bytes (`-O2`) with 298 and 136 functions in the golden; the user
functions are stripped, so the goldens name them `FUN_<address>`. `msvc_compat.h` is unchanged.
Goldens as for the other PE fixtures (`FIXTURE_DIR=pe TOOLS_DIR=<tools> scripts/fixtures/gen_golden.sh classes-msvc-O0.exe classes-msvc-O2.exe`, then `scripts/fixtures/gen_decompiler_golden.sh` with the same names).
Pinned by `ghidra-ui-model/tests/classes_fixture.rs` and `decompiler_c_output.rs`; see `docs/decompiler-shapes.md`, "X1".

## `shapes-O2.obj`, `shapes-x86-O2.obj` (slice 24 round 10, task C)

COFF relocatable objects: `../elf/shapes.c` (not edited) built by `build.sh` with `zig cc -target x86_64-windows-gnu -O2 -c` and `-target x86-windows-gnu -O2 -c` (33091 and 38701 bytes; 9 and 8 sections).
zig's `-msvc` targets ship no C headers (`stdio.h` not found), so these are MinGW-ABI objects, not MSVC `/GL` output. They carry `.debug$S`/`.debug$T`, so stock Ghidra 12.2 picks
"MS Common Object File Format (COFF)" (compiler spec `windows`). Stock fake-links the sections (all at address 0) from `0x2000` (`.text` lands at `0x7800`), skips the section symbols (so a relocation against a section
symbol fails with "missing required symbol", 141 of them in the x86-64 object) and puts the undefined symbols in 8-byte slots of an EXTERNAL block. Goldens as for the other PE fixtures
(`FIXTURE_DIR=pe TOOLS_DIR=<tools> scripts/fixtures/gen_golden.sh shapes-O2.obj shapes-x86-O2.obj`, then `scripts/fixtures/gen_decompiler_golden.sh` with the same names); generated twice with separate Ghidra homes,
byte-identical. Imported by `program_import::import_coff`; pinned by `program_import::tests::default_analysis_matches_stock_ghidra_on_the_coff_objects` and `decompiler_c_output.rs`.

## Static libraries (`libshapes-x86_64.lib`, `libshapes-x86.lib`; slice 24 round 13, task AR)

Microsoft-format archives (`zig lib`: first and second linker members, the `//` long names member) of two COFF objects each:
`funcs.c` (`funcs.obj`) and `shapes.c` (`shapes_long_name_member.obj`). Opened and imported member by member as the
`.a` archives of `../elf/` are (`scripts/fixtures/gen_archive_golden.sh`; goldens under `<archive>.members/`).

## `funcs-{arm64,armt}-O2.exe`, `shapes-{arm64,armt}-O2.{exe,dll,obj}` (slice 24 round 13, task WA)

Windows on ARM: `../elf/funcs.c` and `../elf/shapes.c` (not edited) built by `build.sh` with `zig cc -target aarch64-windows-gnu` (PE machine `0xaa64`, `AARCH64:LE:64:v8A`) and
`-target thumb-windows-gnu` (ARMNT `0x1c4`, `ARM:LE:32:v8`; zig has no linker for the A32 `arm-windows-gnu` target, and Thumb-2 is the only 32-bit ARM Windows ABI anyway), `-O2 -fno-sanitize=all`:
executables (188928 / 191488 bytes for `funcs-arm64`/`shapes-arm64`, 218112 / 220672 for `funcs-armt`/`shapes-armt`), DLLs (190464 / 219648) and `-c` objects (32898 / 31830; COFF, the
`.opinion` maps machine `0xaa64` to `AARCH64:LE:64:v8A` and `0x1c4` to `ARM:LE:32:v8T`). The images carry a `.pdata` exception directory (`ImageRuntimeFunctionEntries_ARM`: 8-byte
entries, `_IMAGE_RUNTIME_FUNCTION_ENTRY` or, for packed unwind data, `_IMAGE_RUNTIME_FUNCTION_ENTRY_2`) and TLS callbacks. Goldens as for the other PE fixtures
(`FIXTURE_DIR=pe TOOLS_DIR=<tools> scripts/fixtures/gen_golden.sh <names>`, then `scripts/fixtures/gen_decompiler_golden.sh` with the same names); the five goldens of every fixture were
generated twice with separate Ghidra homes, byte-identical. Pinned by `program_import::tests::default_analysis_matches_stock_ghidra_on_the_windows_arm_builds` and `decompiler_c_output.rs`.
