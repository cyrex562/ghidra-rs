#!/usr/bin/env bash
#
# Generates parity goldens for the ELF (and PE) fixtures from stock Ghidra: after default auto-analysis,
# exports the function list and call/jump references to
#   ghidra-rs/tests/fixtures/elf/<name>.ghidra-functions.tsv
#   ghidra-rs/tests/fixtures/elf/<name>.ghidra-calls.tsv
#   ghidra-rs/tests/fixtures/elf/<name>.ghidra-frames.tsv
#   ghidra-rs/tests/fixtures/elf/<name>.ghidra-signatures.tsv
#   ghidra-rs/tests/fixtures/elf/<name>.ghidra-data.tsv
# (format documented in ExportFunctions.java). The outputs are committed; rerunning with the same
# Ghidra and fixtures reproduces them byte for byte, so the script is idempotent.
# The goldens are generated with stock Ghidra 12.2 on Linux (regenerated in slice 24 round 5; the first set came from a
# Windows host, whose MSVC STL `std::sort` tie order and heap-pointer order differed from the Linux build's). Two runs of
# every PE and Mach-O fixture agree byte for byte, including the PE *.ghidra-signatures.tsv rows with source ANALYSIS.
# Two ELF fixtures vary from run to run (the parallel analysis): shapes-mips-O0 (the libgcc functions' functions/calls/
# frames rows and 13 C files) and funcs-riscv64-O0 (a `gp = &__global_pointer_;` line in main's C); for those files keep
# the committed content rather than a regenerated one.
#
# GHIDRA_HOME_DIR overrides the settings directory (default: <dist>/headless-home).
# Requires tools/ghidra-dist/ghidra_*_PUBLIC (scripts/fixtures/setup_ghidra.sh) and the JDK that
# Ghidra release demands (12.2 needs JDK 25+: its jars are Java 25 bytecode and the launcher
# refuses anything older). The newest tools/jdk/jdk-* is used if present, else JAVA_HOME / PATH.
#
#   scripts/fixtures/gen_golden.sh [fixture-name ...]
#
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

min_java="$(sed -n 's/^application.java.min=//p' "$install/Ghidra/application.properties" | tr -d '\r')"
have_java="$(java -version 2>&1 | sed -n 's/.*version "\([0-9]*\).*/\1/p' | head -1)"
if [ -n "$min_java" ] && [ "${have_java:-0}" -lt "$min_java" ]; then
  echo "$(basename "$install") needs JDK $min_java+, found ${have_java:-none}. Put one under tools/jdk/ or on JAVA_HOME."
  exit 1
fi

# FIXTURE_DIR selects the fixture family (default: elf). For the PE fixtures:
#   FIXTURE_DIR=pe scripts/fixtures/gen_golden.sh funcs-O0.exe funcs-O2.exe
FIX="$REPO/ghidra-rs/tests/fixtures/${FIXTURE_DIR:-elf}"
names=("$@")
if [ ${#names[@]} -eq 0 ]; then
  case "${FIXTURE_DIR:-elf}" in
    pe) names=(funcs-O0.exe funcs-O2.exe shapes-O0.exe shapes-O2.exe classes-O0.exe classes-O2.exe features-O0.exe features-O2.exe) ;;
    macho) names=(funcs-x86_64-O0 funcs-x86_64-O2 funcs-arm64-O0 funcs-arm64-O2 shapes-x86_64-O0 shapes-x86_64-O2 shapes-arm64-O0 shapes-arm64-O2 classes-arm64-O2 shapes-x86_64-O2.o shapes-arm64-O2.o libshapes-x86_64-O2.dylib libshapes-arm64-O2.dylib shapes-universal-O2 classes-x86_64-O2) ;;
    *) names=(funcs-O0 funcs-O2 funcs-O0-pie funcs-O0-stripped shapes-O0 shapes-O2 classes-O0 classes-O2 features-O0 features-O2) ;;
  esac
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Give Ghidra its own settings/cache/temp dirs under the (gitignored) dist directory. Its OSGi
# framework (Felix, used to compile the post-script) rejects a settings directory whose canonical
# path differs from its absolute path, which is the case when AppData is redirected (e.g. an MSIX-
# packaged host app virtualizes %APPDATA%). Self-contained dirs also keep runs reproducible.
ghidra_home="${GHIDRA_HOME_DIR:-$(dirname "$install")/headless-home}"
mkdir -p "$ghidra_home/settings" "$ghidra_home/cache" "$ghidra_home/temp"

# Windows paths for the .bat launcher; plain paths elsewhere.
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
      -scriptPath "$(conv "$REPO/scripts/fixtures")" \
      -postScript ExportFunctions.java "$(conv "$work/$name.f.tsv")" "$(conv "$work/$name.c.tsv")" "$(conv "$work/$name.s.tsv")" "$(conv "$work/$name.g.tsv")" "$(conv "$work/$name.d.tsv")" \
      -deleteProject > "$work/$name.log" 2>&1 \
    || { tail -40 "$work/$name.log"; echo "analyzeHeadless failed for $name"; exit 1; }
  [ -s "$work/$name.f.tsv" ] || { tail -40 "$work/$name.log"; echo "no output for $name"; exit 1; }
  # Normalise line endings so goldens are identical across platforms.
  tr -d '\r' < "$work/$name.f.tsv" > "$FIX/$name.ghidra-functions.tsv"
  tr -d '\r' < "$work/$name.c.tsv" > "$FIX/$name.ghidra-calls.tsv"
  tr -d '\r' < "$work/$name.s.tsv" > "$FIX/$name.ghidra-frames.tsv"
  tr -d '\r' < "$work/$name.g.tsv" > "$FIX/$name.ghidra-signatures.tsv"
  tr -d '\r' < "$work/$name.d.tsv" > "$FIX/$name.ghidra-data.tsv"
  echo "   functions: $(grep -vc '^#' "$FIX/$name.ghidra-functions.tsv")," \
       "thunks: $(awk -F'\t' '!/^#/ && $3=="true"' "$FIX/$name.ghidra-functions.tsv" | wc -l)," \
       "call/jump refs: $(grep -vc '^#' "$FIX/$name.ghidra-calls.tsv")"
done
