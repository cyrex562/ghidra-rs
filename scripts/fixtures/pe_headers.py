#!/usr/bin/env python3
"""Dump the PE header fields of a file, independently of the Rust PE parser.

Stdlib only (`struct`). The output is line-oriented `key value...` text that the Rust tests in
`ghidra-rs/src/format/pe/portable_executable.rs` compare against the real parser's results, so
the numbers the tests assert are never hand-typed.

Usage:
    python3 scripts/fixtures/pe_headers.py ghidra-rs/tests/fixtures/pe/funcs-O0.exe \
        > ghidra-rs/tests/fixtures/pe/funcs-O0.exe.headers.txt
"""
import struct
import sys

DATA_DIR_NAMES = [
    "export", "import", "resource", "exception", "security", "basereloc", "debug",
    "architecture", "globalptr", "tls", "load_config", "bound_import", "iat",
    "delay_import", "com_descriptor", "reserved",
]


def align_up(value, alignment):
    """PortableExecutable.computeAlignment."""
    if alignment == 0 or value % alignment == 0:
        return value
    return ((value + alignment) // alignment) * alignment


def main(path):
    with open(path, "rb") as f:
        data = f.read()
    out = []

    def emit(*parts):
        out.append(" ".join(str(p) for p in parts))

    assert data[:2] == b"MZ", "no MZ signature"
    e_lfanew = struct.unpack_from("<i", data, 60)[0]
    emit("file_length", len(data))
    emit("e_lfanew", hex(e_lfanew))
    assert data[e_lfanew:e_lfanew + 4] == b"PE\0\0", "no PE signature"
    emit("nt_signature", hex(struct.unpack_from("<I", data, e_lfanew)[0]))

    fh = e_lfanew + 4
    (machine, nsections, timestamp, ptr_symtab, nsyms, size_opt, characteristics) = \
        struct.unpack_from("<HHIIIHH", data, fh)
    emit("machine", hex(machine))
    emit("number_of_sections", nsections)
    emit("time_date_stamp", hex(timestamp))
    emit("pointer_to_symbol_table", hex(ptr_symtab))
    emit("number_of_symbols", nsyms)
    emit("size_of_optional_header", hex(size_opt))
    emit("characteristics", hex(characteristics))

    oh = fh + 20
    magic = struct.unpack_from("<H", data, oh)[0]
    is64 = magic == 0x20B
    emit("optional_magic", hex(magic))
    emit("is64bit", str(is64).lower())
    major_link, minor_link = struct.unpack_from("<BB", data, oh + 2)
    emit("linker_version", major_link, minor_link)
    size_code, size_init, size_uninit, entry, base_code = struct.unpack_from("<IIIII", data, oh + 4)
    emit("size_of_code", hex(size_code))
    emit("size_of_initialized_data", hex(size_init))
    emit("size_of_uninitialized_data", hex(size_uninit))
    emit("address_of_entry_point", hex(entry))
    emit("base_of_code", hex(base_code))
    if is64:
        image_base = struct.unpack_from("<Q", data, oh + 24)[0]
        p = oh + 32
    else:
        emit("base_of_data", hex(struct.unpack_from("<I", data, oh + 24)[0]))
        image_base = struct.unpack_from("<I", data, oh + 28)[0]
        p = oh + 32
    emit("image_base", hex(image_base))
    section_align, file_align = struct.unpack_from("<II", data, p)
    emit("section_alignment", hex(section_align))
    emit("file_alignment", hex(file_align))
    (os_maj, os_min, img_maj, img_min, sub_maj, sub_min) = struct.unpack_from("<HHHHHH", data, p + 8)
    emit("os_version", os_maj, os_min)
    emit("image_version", img_maj, img_min)
    emit("subsystem_version", sub_maj, sub_min)
    (win32_ver, size_image, size_headers, checksum, subsystem, dll_chars) = \
        struct.unpack_from("<IIIIHH", data, p + 20)
    emit("size_of_image", hex(size_image))
    emit("size_of_headers", hex(size_headers))
    emit("checksum", hex(checksum))
    emit("subsystem", subsystem)
    emit("dll_characteristics", hex(dll_chars))
    q = p + 40
    if is64:
        stack_res, stack_com, heap_res, heap_com = struct.unpack_from("<QQQQ", data, q)
        q += 32
    else:
        stack_res, stack_com, heap_res, heap_com = struct.unpack_from("<IIII", data, q)
        q += 16
    emit("size_of_stack_reserve", hex(stack_res))
    emit("size_of_stack_commit", hex(stack_com))
    emit("size_of_heap_reserve", hex(heap_res))
    emit("size_of_heap_commit", hex(heap_com))
    loader_flags, nrva = struct.unpack_from("<II", data, q)
    emit("loader_flags", hex(loader_flags))
    emit("number_of_rva_and_sizes", nrva)
    dd = q + 8

    dirs = []
    for i in range(nrva):
        rva, size = struct.unpack_from("<II", data, dd + 8 * i)
        dirs.append((rva, size))
        emit("data_directory", i, DATA_DIR_NAMES[i] if i < 16 else "extra", hex(rva), hex(size))

    # Sections.
    sec = oh + size_opt
    sections = []
    for i in range(nsections):
        raw = data[sec + 40 * i: sec + 40 * (i + 1)]
        name = raw[:8].rstrip(b"\0").decode("latin-1")
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", raw, 8)
        chars = struct.unpack_from("<I", raw, 36)[0]
        sections.append((name, va, vsize, rawptr, rawsize))
        # Ghidra: PointerToRawData below 0x200 reads as 0; VirtualSize 0 reads as SizeOfRawData;
        # SizeOfRawData is clamped to the file; VirtualSize is widened up to the next alignment.
        eff_ptr = 0 if rawptr < 0x200 else rawptr
        eff_raw = rawsize
        if eff_ptr >= len(data):
            eff_raw = 0
        elif eff_ptr + eff_raw > len(data):
            eff_raw = len(data) - eff_ptr
        eff_vsize = vsize if vsize != 0 else rawsize
        if va == align_up(va, section_align) and eff_raw > eff_vsize:
            eff_vsize = min(eff_raw, align_up(eff_vsize, section_align))
        emit("section", i, name, hex(va), hex(vsize), hex(eff_vsize), hex(rawptr), hex(rawsize),
             hex(chars))

    def rva_to_off(rva):
        for (name, va, vsize, rawptr, rawsize) in sections:
            size = vsize if vsize else rawsize
            if va <= rva < va + size:
                return rva - va + rawptr
        return None

    def cstr(off):
        end = data.index(b"\0", off)
        return data[off:end].decode("latin-1")

    # Imports.
    rva, size = dirs[1] if nrva > 1 else (0, 0)
    if rva:
        off = rva_to_off(rva)
        n = 0
        while True:
            oft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, off)
            if oft == 0 and ts == 0 and fwd == 0 and name_rva == 0 and ft == 0:
                break
            dll = cstr(rva_to_off(name_rva))
            emit("import_descriptor", n, dll, hex(oft), hex(ts), hex(fwd), hex(name_rva), hex(ft))
            thunk_rva = oft if oft else ft
            idx = 0
            tsize = 8 if is64 else 4
            while True:
                toff = rva_to_off(thunk_rva)
                value = struct.unpack_from("<Q" if is64 else "<I", data, toff)[0]
                if value == 0:
                    break
                ordinal_flag = 1 << (63 if is64 else 31)
                iat_rva = ft + idx * tsize
                if value & ordinal_flag:
                    emit("import", dll, "ordinal", value & 0xFFFF, hex(iat_rva))
                else:
                    hoff = rva_to_off(value & 0x7FFFFFFF)
                    hint = struct.unpack_from("<H", data, hoff)[0]
                    emit("import", dll, cstr(hoff + 2), hint, hex(iat_rva))
                thunk_rva += tsize
                idx += 1
            n += 1
            off += 20
    emit("import_descriptor_count", n if rva else 0)

    # Base relocations.
    rva, size = dirs[5] if nrva > 5 else (0, 0)
    if rva:
        off = rva_to_off(rva)
        end = off + size
        blocks = 0
        total = 0
        types = {}
        while off < end:
            page, bsize = struct.unpack_from("<II", data, off)
            if page == 0 or bsize < 8:
                break
            count = (bsize - 8) // 2
            emit("reloc_block", hex(page), hex(bsize), count)
            for k in range(count):
                word = struct.unpack_from("<H", data, off + 8 + 2 * k)[0]
                types[word >> 12] = types.get(word >> 12, 0) + 1
            blocks += 1
            total += count
            off += bsize
        emit("reloc_blocks", blocks)
        emit("reloc_entries", total)
        for t in sorted(types):
            emit("reloc_type_count", t, types[t])

    # Exception directory (x64 RUNTIME_FUNCTION table).
    rva, size = dirs[3] if nrva > 3 else (0, 0)
    if rva:
        off = rva_to_off(rva)
        count = size // 12
        emit("exception_entries", count)
        for k in range(count):
            begin, end_addr, unwind = struct.unpack_from("<III", data, off + 12 * k)
            emit("runtime_function", k, hex(begin), hex(end_addr), hex(unwind))

    # TLS directory.
    rva, size = dirs[9] if nrva > 9 else (0, 0)
    if rva:
        off = rva_to_off(rva)
        if is64:
            start, end_raw, idx_addr, callbacks, zero_fill, tls_chars = \
                struct.unpack_from("<QQQQII", data, off)
        else:
            start, end_raw, idx_addr, callbacks, zero_fill, tls_chars = \
                struct.unpack_from("<IIIIII", data, off)
        emit("tls", hex(start), hex(end_raw), hex(idx_addr), hex(callbacks), hex(zero_fill),
             hex(tls_chars))

    # Export directory.
    rva, size = dirs[0] if nrva > 0 else (0, 0)
    if rva:
        off = rva_to_off(rva)
        (ec, ets, emaj, emin, ename, ebase, nfun, nnames, afun, anames, aords) = \
            struct.unpack_from("<IIHHIIIIIII", data, off)
        emit("export_directory", cstr(rva_to_off(ename)), ebase, nfun, nnames)

    # Debug directory entry count.
    rva, size = dirs[6] if nrva > 6 else (0, 0)
    if rva:
        emit("debug_entries", size // 28)

    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
