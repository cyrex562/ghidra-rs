#!/usr/bin/env bash
# Rebuilds the checked-in x86-64 PE fixtures from ../elf/funcs.c (the same program as the ELF
# fixtures) with Zig's bundled clang + MinGW-w64 (any OS): `zig cc -target x86_64-windows-gnu`.
# Output: funcs-O0.exe, funcs-O2.exe. Goldens: scripts/fixtures/gen_golden.sh on these files.
set -euo pipefail
cd "$(dirname "$0")"
zig version
zig cc -target x86_64-windows-gnu -O0 -fno-sanitize=all -o funcs-O0.exe ../elf/funcs.c
zig cc -target x86_64-windows-gnu -O2 -fno-sanitize=all -o funcs-O2.exe ../elf/funcs.c
zig cc -target x86_64-windows-gnu -O0 -fno-sanitize=all -o shapes-O0.exe ../elf/shapes.c
zig cc -target x86_64-windows-gnu -O2 -fno-sanitize=all -o shapes-O2.exe ../elf/shapes.c
zig c++ -target x86_64-windows-gnu -O0 -fno-sanitize=all -o classes-O0.exe ../elf/classes.cpp
zig c++ -target x86_64-windows-gnu -O2 -fno-sanitize=all -o classes-O2.exe ../elf/classes.cpp
zig cc -target x86_64-windows-gnu -O0 -fno-sanitize=all -o features-O0.exe ../elf/features.c
zig cc -target x86_64-windows-gnu -O2 -fno-sanitize=all -o features-O2.exe ../elf/features.c
zig cc -target x86_64-windows-gnu -shared -O2 -fno-sanitize=all -o shapes-O2.dll ../elf/shapes.c
zig cc -target x86-windows-gnu -shared -O2 -fno-sanitize=all -o shapes-x86-O2.dll ../elf/shapes.c
# COFF relocatable objects (ET_REL analogue): -c stops before linking. zig's msvc targets ship no C headers, so these are
# the MinGW-ABI objects of the same program, not MSVC /GL output.
zig cc -target x86_64-windows-gnu -O2 -fno-sanitize=all -c -o shapes-O2.obj ../elf/shapes.c
zig cc -target x86-windows-gnu -O2 -fno-sanitize=all -c -o shapes-x86-O2.obj ../elf/shapes.c
rm -f shapes-O2.pdb shapes-x86-O2.pdb shapes.lib shapes-x86.lib
rm -f classes-O0.pdb classes-O2.pdb classes-O0.lib classes-O2.lib
rm -f shapes-O0.pdb shapes-O2.pdb shapes-O0.lib shapes-O2.lib
rm -f funcs-O0.pdb funcs-O2.pdb funcs-O0.lib funcs-O2.lib
rm -f features-O0.pdb features-O2.pdb features-O0.lib features-O2.lib

# Slice 24 round 13, task AR: static libraries in the Microsoft archive format (`.lib`, written by llvm-lib via `zig lib`):
# the two linker members, the `//` long names member, and two COFF object members (funcs.obj, shapes_long_name_member.obj).
# Stock Ghidra opens the `.lib` as a file system and imports each member as its own program under -recursive.
ar_tmp="$(mktemp -d)"
for t in x86_64:x86_64-windows-gnu x86:x86-windows-gnu; do
    name="${t%%:*}"; target="${t#*:}"
    zig cc -target "$target" -O2 -g0 -fno-sanitize=all -c -o "$ar_tmp/funcs.obj" ../elf/funcs.c
    zig cc -target "$target" -O2 -g0 -fno-sanitize=all -c -o "$ar_tmp/shapes_long_name_member.obj" ../elf/shapes.c
    rm -f "libshapes-$name.lib"
    (cd "$ar_tmp" && zig lib "/OUT:$OLDPWD/libshapes-$name.lib" funcs.obj shapes_long_name_member.obj)
done
rm -f "$ar_tmp/funcs.obj" "$ar_tmp/shapes_long_name_member.obj"
rmdir "$ar_tmp"

# Windows on ARM (round 13, task WA): AArch64 (ARM64) and Thumb-2 (ARMNT) PE images and COFF objects. zig has no arm (A32)
# windows linker, so the ARM32 fixtures are thumb-windows-gnu (the only 32-bit ARM Windows ABI anyway).
for a in arm64:aarch64-windows-gnu armt:thumb-windows-gnu; do
  n=${a%%:*}; t=${a#*:}
  zig cc -target $t -O2 -fno-sanitize=all -o funcs-$n-O2.exe ../elf/funcs.c
  zig cc -target $t -O2 -fno-sanitize=all -o shapes-$n-O2.exe ../elf/shapes.c
  zig cc -target $t -shared -O2 -fno-sanitize=all -o shapes-$n-O2.dll ../elf/shapes.c
  zig cc -target $t -O2 -fno-sanitize=all -c -o shapes-$n-O2.obj ../elf/shapes.c
  rm -f funcs-$n-O2.pdb shapes-$n-O2.pdb shapes-$n-O2.lib shapes.lib
done

# Slice 24 round 14, task X7: stackargs.c compiled as C++ into DLLs that export every function by its mangled name, so the
# demangler gives each a signature whose arguments overflow the registers (Win64 passes four in registers, Windows on ARM
# eight).
zig cc -x c++ -target x86_64-windows-gnu -shared -O2 -g0 -fno-sanitize=all -fno-exceptions -fno-rtti -Wl,--export-all-symbols -o stackargs-cxx-O2.dll ../elf/stackargs.c
zig cc -x c++ -target aarch64-windows-gnu -shared -O2 -g0 -fno-sanitize=all -fno-exceptions -fno-rtti -Wl,--export-all-symbols -o stackargs-cxx-arm64-O2.dll ../elf/stackargs.c
rm -f stackargs-cxx-O2.lib stackargs-cxx-arm64-O2.lib stackargs-cxx-O2.pdb stackargs-cxx-arm64-O2.pdb

# Slice 24 round 14, task PD: PE images linked with CodeView debug info (-g -gcodeview), keeping the .pdb that lld-link writes
# next to each image. The PDB path in the debug directory is relative (the output name as given), which is how stock Ghidra's
# PdbUniversalAnalyzer finds the PDB beside the program. Names carry "-pdb" so the plain fixtures above stay PDB-free.
for a in x86_64:x86_64-windows-gnu x86:x86-windows-gnu arm64:aarch64-windows-gnu; do
  n=${a%%:*}; t=${a#*:}
  case $n in x86_64) o=shapes-pdb-O2 ;; *) o=shapes-pdb-$n-O2 ;; esac
  zig cc -target $t -O2 -g -gcodeview -fno-sanitize=all -o $o.exe ../elf/shapes.c
  rm -f $o.lib
done

# Slice 24 round 15, task SQ: the SQLite amalgamation and driver (../elf/sqlite3.c.xz, sqlite-driver.c) as a Windows x86-64 PE,
# -O2 -g0 with the same -D flags as the ELF builds; sqlite-O2.exe. Built in a temporary directory so the linker's .pdb/.lib
# never reach the fixtures directory.
sqlite_tmp="$(mktemp -d)"
xz -dc ../elf/sqlite3.c.xz > "$sqlite_tmp/sqlite3.c"
zig cc -target x86_64-windows-gnu -O2 -g0 -fno-sanitize=all -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=0 \
    -I../elf -I"$sqlite_tmp" -o "$sqlite_tmp/sqlite-O2.exe" ../elf/sqlite-driver.c "$sqlite_tmp/sqlite3.c"
cp "$sqlite_tmp/sqlite-O2.exe" sqlite-O2.exe
rm -f "$sqlite_tmp/sqlite3.c" "$sqlite_tmp/sqlite-O2.exe" "$sqlite_tmp/sqlite-O2.pdb" "$sqlite_tmp/sqlite-O2.lib"
rmdir "$sqlite_tmp"

# Slice 24 round 15, task PX: classes.cpp (C++ classes, vftables, libc++ types) linked with CodeView debug info and its PDB
# (about 3 MB: the libc++ type information the PDB carries).
zig c++ -target x86_64-windows-gnu -O2 -g -gcodeview -fno-sanitize=all -o classes-pdb-O2.exe ../elf/classes.cpp
rm -f classes-pdb-O2.lib
