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
