#!/usr/bin/env bash
# Rebuilds the checked-in Mach-O fixtures from ../elf/funcs.c (the same program as the ELF and PE
# fixtures) with Zig's bundled clang + its own libSystem stubs (any OS, no SDK needed).
# Output: funcs-{x86_64,arm64}-{O0,O2}. Goldens:
#   FIXTURE_DIR=macho scripts/fixtures/gen_golden.sh <names>
set -euo pipefail
cd "$(dirname "$0")"
zig version
for opt in O0 O2; do
  zig cc -target x86_64-macos -$opt -fno-sanitize=all -o funcs-x86_64-$opt ../elf/funcs.c
  zig cc -target aarch64-macos -$opt -fno-sanitize=all -o funcs-arm64-$opt ../elf/funcs.c
done
# shapes.c (both arches, -O0/-O2) and classes.cpp (arm64 -O2; zig c++ links its own libc++ statically). Slice 24 round 8, X.
for opt in O0 O2; do
  zig cc -target x86_64-macos -$opt -g0 -fno-sanitize=all -o shapes-x86_64-$opt ../elf/shapes.c
  zig cc -target aarch64-macos -$opt -g0 -fno-sanitize=all -o shapes-arm64-$opt ../elf/shapes.c
done
zig c++ -target aarch64-macos -O2 -g0 -fno-sanitize=all -o classes-arm64-O2 ../elf/classes.cpp
