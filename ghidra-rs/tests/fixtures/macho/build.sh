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
