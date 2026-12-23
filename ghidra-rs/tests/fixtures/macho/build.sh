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
# Slice 24 round 13, MO: Mach-O breadth. MH_OBJECT shapes-*.o, MH_DYLIB libshapes-*.dylib (shapes.c has a main, kept),
# classes-x86_64-O2, and shapes-universal-O2 (a fat file of the two shapes-*-O2 executables, written by hand because
# neither zig nor this box has lipo: big-endian fat_header + fat_arch, 2^14 alignment as Apple's lipo does).
for t in x86_64:x86_64 aarch64:arm64; do
  z=${t%%:*}; n=${t##*:}
  zig cc -target $z-macos -O2 -g0 -fno-sanitize=all -c -o shapes-$n-O2.o ../elf/shapes.c
  zig cc -target $z-macos -O2 -g0 -fno-sanitize=all -dynamiclib -o libshapes-$n-O2.dylib ../elf/shapes.c
done
zig c++ -target x86_64-macos -O2 -g0 -fno-sanitize=all -o classes-x86_64-O2 ../elf/classes.cpp
python3 - <<'PY'
import struct
ins = ['shapes-x86_64-O2', 'shapes-arm64-O2']
blobs = [open(p, 'rb').read() for p in ins]
align = 14
cur = 8 + 20 * len(ins)
ents, body = [], b''
for b in blobs:
    cpu, sub = struct.unpack('<ii', b[4:12])
    pad = (-cur) % (1 << align)
    cur += pad
    body += b'\0' * pad
    ents.append(struct.pack('>iiIII', cpu, sub, cur, len(b), align))
    body += b
    cur += len(b)
open('shapes-universal-O2', 'wb').write(struct.pack('>II', 0xcafebabe, len(ins)) + b''.join(ents) + body)
PY
