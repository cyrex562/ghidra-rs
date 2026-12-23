#!/usr/bin/env bash
# Rebuilds the checked-in x86-64 ELF fixtures from funcs.c with the local gcc (WSL/Linux).
# From Windows:  wsl.exe -d Ubuntu-26.04 -- bash -lc 'cd /mnt/c/<repo>/ghidra-rs/tests/fixtures/elf && ./build.sh'
# Output: funcs-O0, funcs-O2 (non-PIE), funcs-O0-pie, funcs-O0-stripped (funcs-O0 with symbols removed).
# The AArch64 (funcs-aarch64-O0, -O2) and ARM Thumb (funcs-thumb-O0, -O2) variants are built
# with zig cc when zig is installed.
set -euo pipefail
cd "$(dirname "$0")"
gcc --version | head -1
gcc -O0 -no-pie -o funcs-O0 funcs.c
gcc -O2 -no-pie -o funcs-O2 funcs.c
gcc -O0 -pie -fPIE -o funcs-O0-pie funcs.c
strip -o funcs-O0-stripped funcs-O0
# With DWARF debug info (stock Ghidra's DWARF analyzer applies names, signatures, types):
gcc -O0 -g -no-pie -o funcs-O0-g funcs.c
gcc -O2 -g -no-pie -o funcs-O2-g funcs.c
# AArch64: built with Zig's bundled clang (any OS; the checked-in binaries were built this way,
# zig 0.17.0), no debug info so stock Ghidra's DWARF analyzer has nothing to add.
if command -v zig >/dev/null 2>&1; then
    zig cc -target aarch64-linux-gnu -O0 -g0 -fno-sanitize=all -o funcs-aarch64-O0 funcs.c
    zig cc -target aarch64-linux-gnu -O2 -g0 -fno-sanitize=all -o funcs-aarch64-O2 funcs.c
    # The richer sources for AArch64 (shapes.c, features.c, classes.cpp; zig c++ links its own libc++ statically, so
    # the classes builds carry the whole C++ runtime as real functions).
    for opt in O0 O2; do
        zig cc -target aarch64-linux-gnu -$opt -g0 -fno-sanitize=all -o shapes-aarch64-$opt shapes.c
        zig cc -target aarch64-linux-gnu -$opt -g0 -fno-sanitize=all -o features-aarch64-$opt features.c
        zig c++ -target aarch64-linux-gnu -$opt -g0 -fno-sanitize=all -o classes-aarch64-$opt classes.cpp
    done
    # 32-bit ARM, Thumb-2 code (exercises the TMode context register). zig links its compiler
    # runtime statically, so these are ~1 MB and -O0 has ~450 (real, named) functions.
    zig cc -target arm-linux-gnueabihf -mthumb -O0 -g0 -fno-sanitize=all -o funcs-thumb-O0 funcs.c
    zig cc -target arm-linux-gnueabihf -mthumb -O2 -g0 -fno-sanitize=all -o funcs-thumb-O2 funcs.c
    # 32-bit little-endian MIPS (MIPS32r2, o32 ABI, dynamically linked against glibc; slice 22 M). Delay slots,
    # the gp register and PIC calls through t9.
    for opt in O0 O2; do
        zig cc -target mipsel-linux-gnueabihf -$opt -g0 -fno-sanitize=all -o funcs-mips-$opt funcs.c
        zig cc -target mipsel-linux-gnueabihf -$opt -g0 -fno-sanitize=all -o shapes-mips-$opt shapes.c
    done
    # 64-bit little-endian MIPS (slice 24 round 10, task M): MIPS64r2, n64 ABI, dynamically linked against glibc.
    zig cc -target mips64el-linux-gnuabi64 -O2 -g0 -fno-sanitize=all -o funcs-mips64-O2 funcs.c
    zig cc -target mips64el-linux-gnuabi64 -O2 -g0 -fno-sanitize=all -o shapes-mips64-O2 shapes.c
    # RISC-V 64 (slice 22, task R): funcs.c and shapes.c, dynamically linked against glibc (RVC, lp64d).
    for opt in O0 O2; do
        zig cc -target riscv64-linux-gnu -$opt -g0 -fno-sanitize=all -o funcs-riscv64-$opt funcs.c
        zig cc -target riscv64-linux-gnu -$opt -g0 -fno-sanitize=all -o shapes-riscv64-$opt shapes.c
    done
    # PowerPC 32, big-endian (slice 23, task W): funcs.c and shapes.c, statically linked against musl (zig has no
    # glibc for powerpc; hard-float ABI). The first big-endian fixtures. Language PowerPC:BE:32:default.
    for opt in O0 O2; do
        zig cc -target powerpc-linux-musleabihf -$opt -g0 -fno-sanitize=all -o funcs-ppc-$opt funcs.c
        zig cc -target powerpc-linux-musleabihf -$opt -g0 -fno-sanitize=all -o shapes-ppc-$opt shapes.c
    done
    # PowerPC 64, little-endian ELFv2 (slice 24 round 10, task P): static musl, TOC (r2), global/local entry points.
    # Language PowerPC:LE:64:default.
    # SPARC V9 64-bit, big-endian (slice 24 round 11, task K): dynamically linked against glibc. zig builds libc's
    # non-shared parts and compiler_rt into the executable (~1000 functions) with DWARF; -Wl,-S drops the debug info.
    # Register windows (save/restore), delay slots. Language sparc:BE:64:default.
    zig cc -target sparc64-linux-gnu -O2 -g0 -fno-sanitize=all -Wl,-S -o funcs-sparc64-O2 funcs.c
    zig cc -target sparc64-linux-gnu -O2 -g0 -fno-sanitize=all -Wl,-S -o shapes-sparc64-O2 shapes.c
    zig cc -target powerpc64le-linux-musl -O2 -g0 -fno-sanitize=all -o funcs-ppc64le-O2 funcs.c
    zig cc -target powerpc64le-linux-musl -O2 -g0 -fno-sanitize=all -o shapes-ppc64le-O2 shapes.c
    # LoongArch64 (slice 24 round 11, task L): funcs.c and shapes.c, dynamically linked against glibc (lp64d), plus the
    # shapes.c object (R_LARCH_CALL36, PCALA_HI20/LO12, GOT_PC_HI20/LO12, 32_PCREL, 64). Language Loongarch:LE:64:lp64d.
    zig cc -target loongarch64-linux-gnu -O2 -g0 -fno-sanitize=all -o funcs-loongarch64-O2 funcs.c
    zig cc -target loongarch64-linux-gnu -O2 -g0 -fno-sanitize=all -o shapes-loongarch64-O2 shapes.c
    zig cc -target loongarch64-linux-gnu -c -O2 -g0 -fno-sanitize=all -o shapes-loongarch64-O2.o shapes.c
    # Slice 24 round 11, task B: the big-endian 64-bit pair. MIPS64 big-endian (n64, glibc) and PowerPC 64 big-endian ELFv1
    # (function descriptors in .opd; zig has no glibc for powerpc64, so static musl, and -mabi=elfv1 because the musl
    # target defaults to ELFv2; the linker still stamps e_flags with 2, the .opd section is what marks ELFv1).
    zig cc -target mips64-linux-gnuabi64 -O2 -g0 -fno-sanitize=all -o funcs-mips64be-O2 funcs.c
    zig cc -target mips64-linux-gnuabi64 -O2 -g0 -fno-sanitize=all -o shapes-mips64be-O2 shapes.c
    zig cc -target powerpc64-linux-musl -mabi=elfv1 -O2 -g0 -fno-sanitize=all -o funcs-ppc64-O2 funcs.c
    zig cc -target powerpc64-linux-musl -mabi=elfv1 -O2 -g0 -fno-sanitize=all -o shapes-ppc64-O2 shapes.c
    # Slice 24 round 12, task R: switches.c, dense switches that compile to `lwzx`/`mtctr`/`bctr` jump tables (the path
    # PowerPCAddressAnalyzer.recoverSwitches takes). LLVM builds PowerPC jump tables only from 64 cases by default.
    for opt in O0 O2; do
        zig cc -target powerpc-linux-musleabihf -$opt -g0 -fno-sanitize=all -mllvm -ppc-min-jump-table-entries=4 -o switches-ppc-$opt switches.c
    done
    zig cc -target powerpc64le-linux-musl -O2 -g0 -fno-sanitize=all -mllvm -ppc-min-jump-table-entries=4 -o switches-ppc64le-O2 switches.c
    zig cc -target powerpc64-linux-musl -mabi=elfv1 -O2 -g0 -fno-sanitize=all -mllvm -ppc-min-jump-table-entries=4 -o switches-ppc64-O2 switches.c
    # 32-bit x86, little-endian (slice 24, task I): funcs.c and shapes.c, dynamically linked against glibc
    # (non-PIE ET_EXEC; built with zig 0.14.1 on Linux). PIC thunks, cdecl stack parameters, PLT calls.
    for opt in O0 O2; do
        zig cc -target x86-linux-gnu -$opt -g0 -fno-sanitize=all -o funcs-i386-$opt funcs.c
        zig cc -target x86-linux-gnu -$opt -g0 -fno-sanitize=all -o shapes-i386-$opt shapes.c
    done
else
    echo "zig not found: skipping the AArch64 variants"
fi

# shapes.c: the richer second fixture (about thirty user functions, one shape each).
gcc -O0 -no-pie -o shapes-O0 shapes.c
gcc -O2 -no-pie -o shapes-O2 shapes.c

# Shared libraries (slice 24 round 8, task L): shapes.c as ET_DYN -shared -fPIC (exported dynamic symbols, GOT/PLT
# through relocations, no entry point, .init_array/.fini_array).
gcc -O0 -shared -fPIC -o libshapes-O0.so shapes.c
gcc -O2 -shared -fPIC -o libshapes-O2.so shapes.c
if command -v zig >/dev/null 2>&1; then
    zig cc -target aarch64-linux-gnu -O2 -shared -fPIC -g0 -fno-sanitize=all -o libshapes-aarch64-O2.so shapes.c
fi

# classes.cpp: the C++ fixture (vtables, RTTI, multiple inheritance, templates, exceptions, a little STL),
# dynamically linked against libstdc++.
g++ -O0 -no-pie -o classes-O0 classes.cpp
g++ -O2 -no-pie -o classes-O2 classes.cpp

# features.c: the fourth fixture (float/double and SSE conversions, structures by value, dense and sparse switches,
# setjmp/longjmp, va_list, function-pointer tables, 2-D arrays, static locals, const tables, strings).
gcc -O0 -no-pie -o features-O0 features.c
gcc -O2 -no-pie -o features-O2 features.c

# ET_REL relocatable objects (slice 24 round 8, task O): funcs.c and shapes.c compiled with -c (x86-64 gcc), plus one
# AArch64 object (zig, if installed). Exercises section-by-section loading, relocation at import, undefined symbols.
for opt in O0 O2; do
    gcc -c -$opt -o funcs-$opt.o funcs.c
    gcc -c -$opt -o shapes-$opt.o shapes.c
done
if command -v zig >/dev/null 2>&1; then
    zig cc -target aarch64-linux-gnu -c -O2 -g0 -fno-sanitize=all -o shapes-aarch64-O2.o shapes.c
    # slice 24 round 9, task A: ARM (R_ARM_CALL/JUMP24/GOT_PREL), real Thumb (R_ARM_THM_CALL; zig ignores a bare -mthumb
    # for arm-linux-gnueabihf, so Thumb needs +thumb_mode) and MIPS32 (HI16/LO16, GOT16/CALL16, GPREL32, PC32) objects.
    zig cc -target arm-linux-gnueabihf -mthumb -c -O2 -g0 -fno-sanitize=all -o shapes-arm-O2.o shapes.c
    zig cc -target arm-linux-gnueabihf -mcpu=cortex_a8+thumb_mode -c -O2 -g0 -fno-sanitize=all -o shapes-thumb-O2.o shapes.c
    zig cc -target mipsel-linux-gnueabihf -c -O2 -g0 -fno-sanitize=all -o shapes-mips-O2.o shapes.c
    # Round 10, task M: MIPS64 (n64) object; its relocations are packed (up to three types per entry, r_ssym).
    zig cc -target mips64el-linux-gnuabi64 -c -O2 -g0 -fno-sanitize=all -o shapes-mips64-O2.o shapes.c
    # Round 11, task K: SPARC V9 object (R_SPARC_WDISP30/HI22/LO10/HH22/..., RELA).
    zig cc -target sparc64-linux-gnu -c -O2 -g0 -fno-sanitize=all -o shapes-sparc64-O2.o shapes.c
    # Round 12, task W: 32-bit SPARC (V8, EM_SPARC) object. No linked executable: zig's ld.lld rejects e_machine 2
    # ("unsupported e_machine value: 2"; LLD only links SPARC V9), so only the relocatable object exists.
    zig cc -target sparc-linux-gnu -c -O2 -g0 -fno-sanitize=all -o shapes-sparc-O2.o shapes.c
fi
# Slice 24 round 9, task G: -fPIC object (R_X86_64_REX_GOTPCRELX / GOTPCREL, relaxed at import) and a 32-bit x86
# object (R_386_32/PC32/PLT32/GOTOFF/GOTPC/GOT32X).
gcc -fPIC -c -O2 -o shapes-pic-O2.o shapes.c
if command -v zig >/dev/null 2>&1; then
    zig cc -target x86-linux-gnu -c -O2 -g0 -fno-sanitize=all -o shapes-i386-O2.o shapes.c
fi

# RISC-V 64 and PowerPC 32 (big-endian) objects (slice 24 round 9, task V): the instruction-patching relocations of
# RISC-V (CALL_PLT, PCREL_HI20/LO12, GOT_HI20, ADD/SUB32, 32_PCREL) and PowerPC (REL24, REL32, ADDR16_HA/LO, ADDR32).
if command -v zig >/dev/null 2>&1; then
    zig cc -target riscv64-linux-gnu -c -O2 -g0 -fno-sanitize=all -o shapes-riscv64-O2.o shapes.c
    zig cc -target powerpc-linux-musleabihf -c -O2 -g0 -fno-sanitize=all -o shapes-ppc-O2.o shapes.c
    # Slice 24 round 10, task Q: R_PPC_EMB_SDA21 (small-data accesses off r13/r2). No LLVM front end emits it, so
    # the object is assembled with @l operands and the relocations rewritten (see sda-ppc.s).
    zig cc -target powerpc-linux-musleabihf -c -g0 -o sda-ppc-O2.o sda-ppc.s
    python3 patch_ppc_sda21.py sda-ppc-O2.o
    zig cc -target powerpc64le-linux-musl -c -O2 -g0 -fno-sanitize=all -o shapes-ppc64le-O2.o shapes.c
    # Round 11, task B: the big-endian 64-bit objects (MIPS64 n64 packed relocations; PowerPC 64 ELFv1 with .opd).
    zig cc -target mips64-linux-gnuabi64 -c -O2 -g0 -fno-sanitize=all -o shapes-mips64be-O2.o shapes.c
    zig cc -target powerpc64-linux-musl -mabi=elfv1 -c -O2 -g0 -fno-sanitize=all -o shapes-ppc64-O2.o shapes.c
fi

# Reference data for the end-to-end tests, derived from the toolchain (never typed by hand):
#   funcs-O0.insns.txt  every .text instruction: <addr> <length> <MNEMONIC> <direct branch/call target | ->
#   funcs-O0.funcs.txt  every defined function symbol: <addr> <size> <name>
objdump -d -j .text -M intel -w funcs-O0 | awk -F'\t' '
/^ +[0-9a-f]+:\t/ {
    a = $1; gsub(/[: ]/, "", a)
    n = split($2, bytes, " ")
    split($3, t, " ")
    i = 1
    while (t[i] ~ /^(cs|ds|es|ss|fs|gs|data16|rep|repz|repnz|bnd|notrack|lock)$/) i++
    target = "-"
    if ((t[i] == "call" || t[i] ~ /^j/) && t[i + 1] ~ /^[0-9a-f]+$/) target = t[i + 1]
    printf "%s %d %s %s\n", a, n, toupper(t[i]), target
}' > funcs-O0.insns.txt
readelf -sW funcs-O0 | awk '$4 == "FUNC" && $7 != "UND" { printf "%s %d %s\n", $2, $3, $8 }' > funcs-O0.funcs.txt

ls -l funcs-*

# Slice 24 round 11, task S: SQLite 3.35.x amalgamation (public domain; the libsqlite3-sys 0.23.2 copy) plus a small
# driver, -O2 -g0, dynamically linked against glibc, no extension loading and no threading (a few thousand functions: the
# first fixture of real-world size). sqlite3.c is committed xz-compressed (8.4 MB -> ~1.5 MB) as sqlite3.c.xz and
# unpacked into a temporary directory for the build; sqlite3.h is committed as is.
sqlite_tmp="$(mktemp -d)"
xz -dc sqlite3.c.xz > "$sqlite_tmp/sqlite3.c"
gcc -O2 -g0 -no-pie -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=0 -I. -I"$sqlite_tmp" \
    -o sqlite-O2 sqlite-driver.c "$sqlite_tmp/sqlite3.c" -lm
rm -f "$sqlite_tmp/sqlite3.c"
rmdir "$sqlite_tmp"

# Slice 24 round 12, task A: the same SQLite amalgamation and driver for AArch64 Linux (zig, glibc stubs), -O2 -g0 with the
# same -D flags; sqlite-aarch64-O2.
if command -v zig >/dev/null 2>&1; then
    sqlite_tmp="$(mktemp -d)"
    xz -dc sqlite3.c.xz > "$sqlite_tmp/sqlite3.c"
    zig cc -target aarch64-linux-gnu -O2 -g0 -fno-sanitize=all -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=0 \
        -I. -I"$sqlite_tmp" -o sqlite-aarch64-O2 sqlite-driver.c "$sqlite_tmp/sqlite3.c" -lm
    rm -f "$sqlite_tmp/sqlite3.c"
    rmdir "$sqlite_tmp"
fi

# Slice 24 round 13, task AR: static libraries (Unix `ar` archives, `.a`). Two members each: funcs.c as funcs.o and shapes.c
# as shapes_long_name_member.o (more than 15 characters, so the archive carries a `//` long names table). Stock Ghidra
# opens a `.a` as a file system (CoffArchiveFileSystem) and imports every member as its own program under -recursive.
if command -v zig >/dev/null 2>&1; then
    ar_tmp="$(mktemp -d)"
    for t in x86_64:x86_64-linux-gnu aarch64:aarch64-linux-gnu thumb:arm-linux-gnueabihf:-mcpu=cortex_a8+thumb_mode; do
        name="${t%%:*}"; rest="${t#*:}"; target="${rest%%:*}"; extra=""
        [ "$rest" != "$target" ] && extra="${rest#*:}"
        zig cc -target "$target" $extra -c -O2 -g0 -fno-sanitize=all -o "$ar_tmp/funcs.o" funcs.c
        zig cc -target "$target" $extra -c -O2 -g0 -fno-sanitize=all -o "$ar_tmp/shapes_long_name_member.o" shapes.c
        rm -f "libshapes-$name.a"
        (cd "$ar_tmp" && zig ar rcs "$OLDPWD/libshapes-$name.a" funcs.o shapes_long_name_member.o)
    done
    rm -f "$ar_tmp/funcs.o" "$ar_tmp/shapes_long_name_member.o"
    rmdir "$ar_tmp"
fi

# Slice 24 round 13, task DW: DWARF debug info (-g) builds of shapes.c and classes.cpp, the inputs of the DWARF importer
# parity tests (stock Ghidra's DWARF analyzer names the parameters and locals, types the data and gives the C++ methods
# __thiscall): x86-64 with gcc/g++ (non-PIE, dynamically linked), AArch64 and i386 with zig (glibc; the libc++/libc++abi
# and libunwind that zig links in carry DWARF too, so the classes builds hold a few hundred DWARF functions of their own).
for opt in O0 O2; do
    gcc -$opt -g -no-pie -o shapes-$opt-g shapes.c
    g++ -$opt -g -no-pie -o classes-$opt-g classes.cpp
done
if command -v zig >/dev/null 2>&1; then
    for opt in O0 O2; do
        zig cc -target aarch64-linux-gnu -$opt -g -fno-sanitize=all -o shapes-aarch64-$opt-g shapes.c
        zig cc -target x86-linux-gnu -$opt -g -fno-sanitize=all -o shapes-i386-$opt-g shapes.c
    done
    zig c++ -target aarch64-linux-gnu -O2 -g -fno-sanitize=all -o classes-aarch64-O2-g classes.cpp
    zig c++ -target x86-linux-gnu -O2 -g -fno-sanitize=all -o classes-i386-O2-g classes.cpp
fi

# Slice 24 round 14, task X7: stackargs.c, arguments past the register set of the 64-bit calling conventions, with DWARF
# so stock Ghidra's DWARF analyzer commits the signatures and the model assigns the overflow to the stack; and as C++
# without debug info, where the demangler gives each function the signature ApplyFunctionSignatureCmd applies.
gcc -O2 -g -no-pie -o stackargs-O2-g stackargs.c
gcc -O2 -x c++ -no-pie -g0 -o stackargs-cxx-O2 stackargs.c -lstdc++
if command -v zig >/dev/null 2>&1; then
    zig cc -target aarch64-linux-gnu -O2 -g -fno-sanitize=all -o stackargs-aarch64-O2-g stackargs.c
    zig cc -x c++ -target aarch64-linux-gnu -O2 -g0 -fno-sanitize=all -fno-exceptions -fno-rtti -o stackargs-cxx-aarch64-O2 stackargs.c
fi

# Slice 24 round 14, task A32: 32-bit ARM and i386 breadth. ARM A32 (-marm) executables of funcs.c/shapes.c, REAL Thumb-2
# executables (the user code is compiled with +thumb_mode and linked against zig's ARM-mode crt and compiler_rt: zig
# rejects +thumb_mode for its own compiler_rt, and the funcs-thumb-* builds above are in fact ARM mode), ARM and i386
# shared libraries (PLT/GOT, R_ARM_*/R_386_* dynamic relocations) and features.c/classes.cpp -O2 for ARM A32 and i386.
# -Wl,--gc-sections keeps zig's statically linked compiler runtime from becoming 800 extra functions.
if command -v zig >/dev/null 2>&1; then
    t32_tmp="$(mktemp -d)"
    for opt in O0 O2; do
        zig cc -target arm-linux-gnueabihf -marm -$opt -g0 -fno-sanitize=all -Wl,--gc-sections -o funcs-arm-$opt funcs.c
        zig cc -target arm-linux-gnueabihf -marm -$opt -g0 -fno-sanitize=all -Wl,--gc-sections -o shapes-arm-$opt shapes.c
    done
    for src in funcs shapes; do
        zig cc -target arm-linux-gnueabihf -mcpu=cortex_a8+thumb_mode -c -O2 -g0 -fno-sanitize=all -o "$t32_tmp/$src.o" $src.c
        zig cc -target arm-linux-gnueabihf -Wl,--gc-sections -o $src-thumb2-O2 "$t32_tmp/$src.o"
    done
    zig cc -target arm-linux-gnueabihf -marm -O2 -shared -fPIC -g0 -fno-sanitize=all -Wl,--gc-sections -o libshapes-arm-O2.so shapes.c
    zig cc -target arm-linux-gnueabihf -mcpu=cortex_a8+thumb_mode -fPIC -c -O2 -g0 -fno-sanitize=all -o "$t32_tmp/shapes-pic.o" shapes.c
    zig cc -target arm-linux-gnueabihf -shared -Wl,--gc-sections -o libshapes-thumb2-O2.so "$t32_tmp/shapes-pic.o"
    zig cc -target x86-linux-gnu -O2 -shared -fPIC -g0 -fno-sanitize=all -o libshapes-i386-O2.so shapes.c
    zig cc -target arm-linux-gnueabihf -marm -O2 -g0 -fno-sanitize=all -Wl,--gc-sections -o features-arm-O2 features.c
    zig cc -target x86-linux-gnu -O2 -g0 -fno-sanitize=all -o features-i386-O2 features.c
    zig c++ -target arm-linux-gnueabihf -marm -O2 -g0 -fno-sanitize=all -Wl,--gc-sections -o classes-arm-O2 classes.cpp
    zig c++ -target x86-linux-gnu -O2 -g0 -fno-sanitize=all -o classes-i386-O2 classes.cpp
    rm -f "$t32_tmp/funcs.o" "$t32_tmp/shapes.o" "$t32_tmp/shapes-pic.o"
    rmdir "$t32_tmp"
fi
