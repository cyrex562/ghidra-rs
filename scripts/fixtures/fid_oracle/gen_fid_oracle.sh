#!/usr/bin/env bash
#
# Regenerates ghidra-rs/tests/fixtures/fid/fid-oracle.tsv: what stock Ghidra's Function ID classes
# (FidFileManager, FidFile, FidDB) answer for the shipped Ghidra/Features/FunctionID/data/*.fidbf
# databases. Run by FidOracle.java as a headless post-script (format documented there). The
# output is committed; rerunning with the same Ghidra reproduces it byte for byte.
#
# Requires tools/ghidra-dist/ghidra_*_PUBLIC (scripts/fixtures/setup_ghidra.sh) and the JDK that
# release demands (12.2 needs JDK 25+). The newest tools/jdk/jdk-* is used if present, else
# JAVA_HOME / PATH. Same environment handling as scripts/fixtures/gen_golden.sh.
#
#   scripts/fixtures/fid_oracle/gen_fid_oracle.sh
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

OUT="$REPO/ghidra-rs/tests/fixtures/fid/fid-oracle.tsv"
mkdir -p "$(dirname "$OUT")"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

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

# The post-script needs a program to run against, but not an analyzed one: any small fixture will
# do, imported without analysis.
proj="$work/proj"
mkdir -p "$proj"
run "$(conv "$proj")" fid -import "$(conv "$REPO/ghidra-rs/tests/fixtures/pe/features-msvc-O0.exe")" -noanalysis \
    -scriptPath "$(conv "$REPO/scripts/fixtures/fid_oracle")" \
    -postScript FidOracle.java "$(conv "$work/out.tsv")" \
    -deleteProject > "$work/run.log" 2>&1 \
  || { tail -40 "$work/run.log"; echo "analyzeHeadless failed"; exit 1; }
[ -s "$work/out.tsv" ] || { tail -40 "$work/run.log"; echo "no output"; exit 1; }
tr -d '\r' < "$work/out.tsv" > "$OUT"
echo "wrote $OUT: $(grep -c '^FUNC' "$OUT") function rows, $(grep -c '^LIBRARY' "$OUT") library rows"
