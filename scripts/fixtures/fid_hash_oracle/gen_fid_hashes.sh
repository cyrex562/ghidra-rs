#!/usr/bin/env bash
#
# Generates the Function ID hash goldens from stock Ghidra: after default auto-analysis, exports
# FidService.hashFunction of every function to
#   ghidra-rs/tests/fixtures/pe/<name>.ghidra-fid-hashes.tsv
# (format documented in ExportFidHashes.java). Rerunning with the same Ghidra and fixtures
# reproduces the files byte for byte.
#
# Requires tools/ghidra-dist/ghidra_*_PUBLIC (scripts/fixtures/setup_ghidra.sh) and JDK 25+, found
# the same way gen_golden.sh finds it.
#
#   scripts/fixtures/fid_hash_oracle/gen_fid_hashes.sh [fixture-name ...]
#
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TOOLS_DIR="${TOOLS_DIR:-$REPO/tools}"
install="$(find "$TOOLS_DIR/ghidra-dist" -maxdepth 1 -type d -name 'ghidra_*_PUBLIC' 2>/dev/null | head -1 || true)"
[ -n "$install" ] || { echo "no Ghidra install -- run scripts/fixtures/setup_ghidra.sh first."; exit 1; }

jdk="$(find "$TOOLS_DIR/jdk" -maxdepth 1 -type d -name 'jdk-*' 2>/dev/null | sort -V | tail -1 || true)"
if [ -n "$jdk" ]; then
  export JAVA_HOME="$jdk"
  export PATH="$jdk/bin:$PATH"
fi

FIX="$REPO/ghidra-rs/tests/fixtures/${FIXTURE_DIR:-pe}"
names=("$@")
if [ ${#names[@]} -eq 0 ]; then
  names=(features-msvc-O0.exe features-msvc-O2.exe)
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Self-contained settings/cache/temp dirs, as gen_golden.sh does.
ghidra_home="$(dirname "$install")/headless-home"
mkdir -p "$ghidra_home/settings" "$ghidra_home/cache" "$ghidra_home/temp"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    conv() { cygpath -m "$1"; }
    run() { cmd //c "$(cygpath -w "$install/support/analyzeHeadless.bat")" "$@"; }
    ;;
  *)
    conv() { printf '%s' "$1"; }
    run() { "$install/support/analyzeHeadless" "$@"; }
    ;;
esac

export GHIDRA_HEADLESS_JAVA_OPTIONS="-Dapplication.settingsdir=$(conv "$ghidra_home/settings") -Dapplication.cachedir=$(conv "$ghidra_home/cache") -Dapplication.tempdir=$(conv "$ghidra_home/temp")"

for name in "${names[@]}"; do
  echo "== $name"
  proj="$work/proj-$name"
  mkdir -p "$proj"
  run "$(conv "$proj")" gen -import "$(conv "$FIX/$name")" \
      -scriptPath "$(conv "$REPO/scripts/fixtures/fid_hash_oracle")" \
      -postScript ExportFidHashes.java "$(conv "$work/$name.h.tsv")" \
      -deleteProject > "$work/$name.log" 2>&1 \
    || { tail -40 "$work/$name.log"; echo "analyzeHeadless failed for $name"; exit 1; }
  [ -s "$work/$name.h.tsv" ] || { tail -40 "$work/$name.log"; echo "no output for $name"; exit 1; }
  tr -d '\r' < "$work/$name.h.tsv" > "$FIX/$name.ghidra-fid-hashes.tsv"
  echo "   functions: $(grep -vc '^#' "$FIX/$name.ghidra-fid-hashes.tsv")," \
       "rejected: $(awk -F'\t' '!/^#/ && $2=="rejected"' "$FIX/$name.ghidra-fid-hashes.tsv" | wc -l)"
done
