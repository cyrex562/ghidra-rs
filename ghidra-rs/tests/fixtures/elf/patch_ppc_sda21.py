#!/usr/bin/env python3
"""Rewrite every R_PPC_ADDR16_LO relocation of a 32-bit big-endian ELF object to R_PPC_EMB_SDA21 (109),
moving its offset from the instruction's low half-word to the instruction itself (see sda-ppc.s)."""
import struct
import sys

R_PPC_ADDR16_LO, R_PPC_EMB_SDA21 = 4, 109

path = sys.argv[1]
data = bytearray(open(path, "rb").read())
assert data[:4] == b"\x7fELF" and data[4] == 1 and data[5] == 2, "not a 32-bit big-endian ELF"
shoff, shentsize, shnum = struct.unpack_from(">I", data, 0x20)[0], struct.unpack_from(">H", data, 0x2E)[0], struct.unpack_from(">H", data, 0x30)[0]
patched = 0
for i in range(shnum):
    sh = shoff + i * shentsize
    sh_type, _, _, sh_offset, sh_size = struct.unpack_from(">IIIII", data, sh + 4)[0], 0, 0, struct.unpack_from(">I", data, sh + 0x10)[0], struct.unpack_from(">I", data, sh + 0x14)[0]
    if sh_type != 4:  # SHT_RELA
        continue
    for off in range(sh_offset, sh_offset + sh_size, 12):
        r_offset, r_info, r_addend = struct.unpack_from(">IIi", data, off)
        if r_info & 0xFF == R_PPC_ADDR16_LO:
            struct.pack_into(">IIi", data, off, r_offset - 2, (r_info & ~0xFF) | R_PPC_EMB_SDA21, r_addend)
            patched += 1
assert patched, "no R_PPC_ADDR16_LO relocation to rewrite"
open(path, "wb").write(data)
