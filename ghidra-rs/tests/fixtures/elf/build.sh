#!/usr/bin/env bash
# Rebuilds the checked-in x86-64 ELF fixtures from funcs.c with the local gcc (WSL/Linux).
# From Windows:  wsl.exe -d Ubuntu-26.04 -- bash -lc 'cd /mnt/c/<repo>/ghidra-rs/tests/fixtures/elf && ./build.sh'
# Output: funcs-O0, funcs-O2 (non-PIE), funcs-O0-pie, funcs-O0-stripped (funcs-O0 with symbols removed).
# The AArch64 variant is built only when aarch64-linux-gnu-gcc is installed.
set -euo pipefail
cd "$(dirname "$0")"
gcc --version | head -1
gcc -O0 -no-pie -o funcs-O0 funcs.c
gcc -O2 -no-pie -o funcs-O2 funcs.c
gcc -O0 -pie -fPIE -o funcs-O0-pie funcs.c
strip -o funcs-O0-stripped funcs-O0
if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
    aarch64-linux-gnu-gcc -O0 -no-pie -o funcs-aarch64-O0 funcs.c
else
    echo "aarch64-linux-gnu-gcc not found: skipping the AArch64 variant"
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
