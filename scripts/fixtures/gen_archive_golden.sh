#!/usr/bin/env bash
#
# Generates the goldens for the static-library fixtures (Unix `ar` archives, `.a`, and Microsoft `.lib` archives) from stock
# Ghidra. Ghidra opens such an archive as a file system (CoffArchiveFileSystem: every member but the linker members "/" and the
# long names table "//") and the headless analyzer imports every member as its own program when given `-recursive` (without it
# the archive itself fails to load: "No load spec found"). Each member is analyzed with the default analyzers and exported as
# gen_golden.sh and gen_decompiler_golden.sh do, one file set per member:
#   <dir>/<archive>.ghidra-members.tsv                one row per member (ExportProgramInfo.java), sorted by name
#   <dir>/<archive>.members/<member>.ghidra-{functions,calls,frames,signatures,data}.tsv
#   <dir>/<archive>.members/<member>.ghidra-decompiler.tsv and <member>.ghidra-c/
# (<dir> is tests/fixtures/elf for `.a` and tests/fixtures/pe for `.lib`.)
#
#   scripts/fixtures/gen_archive_golden.sh [archive-file-name ...]
#
# Like gen_golden.sh it needs tools/ghidra-dist and the JDK Ghidra demands; GHIDRA_HOME_DIR and TOOLS_DIR work as there.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOOLS_DIR="${TOOLS_DIR:-$REPO/tools}"
install="$(find "$TOOLS_DIR/ghidra-dist" -maxdepth 1 -type d -name 'ghidra_*_PUBLIC' 2>/dev/null | head -1 || true)"
[ -n "$install" ] || { echo "no Ghidra install -- run scripts/fixtures/setup_ghidra.sh first."; exit 1; }

jdk="$(find "$TOOLS_DIR/jdk" -maxdepth 1 -type d -name 'jdk-*' 2>/dev/null | sort -V | tail -1 || true)"
if [ -n "$jdk" ]; then
  export JAVA_HOME="$jdk"
  export PATH="$jdk/bin:$PATH"
fi

FIXROOT="$REPO/ghidra-rs/tests/fixtures"
names=("$@")
if [ ${#names[@]} -eq 0 ]; then
  names=(libshapes-x86_64.a libshapes-aarch64.a libshapes-thumb.a libshapes-x86_64.lib libshapes-x86.lib)
fi

work="$(mktemp -d)"
trap '[ -z "${KEEP_WORK:-}" ] && rm -rf "$work"' EXIT

ghidra_home="${GHIDRA_HOME_DIR:-$(dirname "$install")/headless-home}"
mkdir -p "$ghidra_home/settings" "$ghidra_home/cache" "$ghidra_home/temp"
export GHIDRA_HEADLESS_JAVA_OPTIONS="-Dapplication.settingsdir=$ghidra_home/settings -Dapplication.cachedir=$ghidra_home/cache -Dapplication.tempdir=$ghidra_home/temp"

for name in "${names[@]}"; do
  echo "== $name"
  case "$name" in
    *.lib) FIX="$FIXROOT/pe" ;;
    *) FIX="$FIXROOT/elf" ;;
  esac
  out="$work/$name.out"
  mkdir -p "$out" "$work/proj-$name"
  : > "$work/$name.members"
  "$install/support/analyzeHeadless" "$work/proj-$name" gen -import "$FIX/$name" -recursive \
      -scriptPath "$REPO/scripts/fixtures" \
      -postScript ExportFunctions.java "$out/{program}.f.tsv" "$out/{program}.c.tsv" "$out/{program}.s.tsv" "$out/{program}.g.tsv" "$out/{program}.d.tsv" \
      -postScript DecompileSignatures.java "$out/{program}.dec.tsv" "$out/{program}.c" options \
      -postScript ExportProgramInfo.java "$work/$name.members" \
      -deleteProject > "$work/$name.log" 2>&1 \
    || { tail -40 "$work/$name.log"; echo "analyzeHeadless failed for $name"; exit 1; }
  [ -s "$work/$name.members" ] || { tail -40 "$work/$name.log"; echo "no members imported from $name"; exit 1; }
  dest="$FIX/$name.members"
  rm -rf "$dest"
  mkdir -p "$dest"
  LC_ALL=C sort "$work/$name.members" | tr -d '\r' > "$FIX/$name.ghidra-members.tsv"
  while IFS=$'\t' read -r member _; do
    for kv in f:functions c:calls s:frames g:signatures d:data dec:decompiler; do
      tr -d '\r' < "$out/$member.${kv%%:*}.tsv" > "$dest/$member.ghidra-${kv#*:}.tsv"
    done
    if [ -d "$out/$member.c" ]; then
      mkdir -p "$dest/$member.ghidra-c"
      for f in "$out/$member.c"/*.c; do
        tr -d '\r' < "$f" > "$dest/$member.ghidra-c/$(basename "$f")"
      done
    fi
    echo "   $member: functions $(grep -vc '^#' "$dest/$member.ghidra-functions.tsv")," \
         "call/jump refs $(grep -vc '^#' "$dest/$member.ghidra-calls.tsv")," \
         "C files $(ls "$dest/$member.ghidra-c" 2>/dev/null | wc -l)"
  done < "$FIX/$name.ghidra-members.tsv"
done
