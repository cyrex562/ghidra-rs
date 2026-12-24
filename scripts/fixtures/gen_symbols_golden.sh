#!/usr/bin/env bash
#
# Generates the Symbol Table window goldens from stock Ghidra: after default auto-analysis, exports the rows the
# Symbol Table shows under its default filter (ExportSymbols.java) to
#   ghidra-rs/tests/fixtures/elf/<name>.ghidra-symbols.tsv         (rows; only for the fixtures named in ROWS)
#   ghidra-rs/tests/fixtures/<dir>/<name>.ghidra-symbol-counts.tsv (the rows' count by Type text)
# Requires tools/ghidra-dist/ghidra_*_PUBLIC (scripts/fixtures/setup_ghidra.sh) and the JDK that release demands (see
# gen_golden.sh). GHIDRA_HOME_DIR overrides the settings directory; TOOLS_DIR where tools/ lives.
#
#   scripts/fixtures/gen_symbols_golden.sh elf:funcs-O2 pe:sqlite-O2.exe ...
#
# A fixture with rows is listed as dir:name:rows (elf:funcs-O2:rows); without :rows only the counts are written.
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

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
ghidra_home="${GHIDRA_HOME_DIR:-$(dirname "$install")/headless-home}"
mkdir -p "$ghidra_home/settings" "$ghidra_home/cache" "$ghidra_home/temp"
export GHIDRA_HEADLESS_JAVA_OPTIONS="-Dapplication.settingsdir=$ghidra_home/settings -Dapplication.cachedir=$ghidra_home/cache -Dapplication.tempdir=$ghidra_home/temp"

for spec in "$@"; do
  IFS=: read -r dir name rows <<<"$spec"
  fix="$REPO/ghidra-rs/tests/fixtures/$dir"
  echo "== $dir/$name"
  proj="$work/proj-$name"
  mkdir -p "$proj"
  rows_out="-"
  [ "${rows:-}" = rows ] && rows_out="$work/$name.s.tsv"
  "$install/support/analyzeHeadless" "$proj" gen -import "$fix/$name" \
      -scriptPath "$REPO/scripts/fixtures" \
      -postScript ExportSymbols.java "$rows_out" "$work/$name.c.tsv" \
      -deleteProject > "$work/$name.log" 2>&1 \
    || { tail -40 "$work/$name.log"; echo "analyzeHeadless failed for $name"; exit 1; }
  [ -s "$work/$name.c.tsv" ] || { tail -40 "$work/$name.log"; echo "no output for $name"; exit 1; }
  tr -d '\r' < "$work/$name.c.tsv" > "$fix/$name.ghidra-symbol-counts.tsv"
  if [ "${rows:-}" = rows ]; then
    tr -d '\r' < "$work/$name.s.tsv" > "$fix/$name.ghidra-symbols.tsv"
  fi
  echo "   total: $(tail -1 "$fix/$name.ghidra-symbol-counts.tsv")"
done
