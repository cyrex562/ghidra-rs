#!/usr/bin/env bash
#
# Generates the decompiler-derived signature goldens for the ELF fixtures: every function is run
# through stock Ghidra's own decompiler and the parameters and return value it recovers are exported to
#   ghidra-rs/tests/fixtures/elf/<name>.ghidra-decompiler.tsv
# and the C the decompiler prints for each function (the decompiler window's text) to
#   ghidra-rs/tests/fixtures/elf/<name>.ghidra-c/<entry>_<function>.c
# (format documented in DecompileSignatures.java). This is what the parameter and return recovery of
# the Rust decompiler (task D18b) is compared against: the other *.ghidra-signatures.tsv goldens of the
# ELF fixtures come from the default analysis, where Decompiler Parameter ID does not run, so they
# say `void` for every function without debug information.
#
# Requires tools/ghidra-dist/ghidra_*_PUBLIC (scripts/fixtures/setup_ghidra.sh) and the JDK that the
# Ghidra release demands (see gen_golden.sh). Rerunning reproduces the file.
#
#   scripts/fixtures/gen_decompiler_golden.sh [fixture-name ...]
#
# A name starting funcs-|shapes-x86_64- or -arm64-, or classes-arm64-, is a Mach-O fixture (tests/fixtures/macho/), made with the same
# options as the others. GHIDRA_HOME_DIR overrides the settings directory (default: <dist>/headless-home).
# A fixture name ending in .exe, .dll or .obj (funcs-O0.exe) is read from, and written to, tests/fixtures/pe/ with the
# same file names: pe/<name>.ghidra-decompiler.tsv and pe/<name>.ghidra-c/. Every fixture is decompiled with
# DecompileOptions' defaults (setOptions), which is what the decompiler window uses; a bare DecompInterface (the
# decompiler's built-in option defaults) would differ where read-only memory is read, as in the PE `.rdata`
# pointer slots of the MinGW CRT. The goldens are generated on Linux (see gen_golden.sh for what varies run to run).
#
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# TOOLS_DIR overrides where tools/ lives, e.g. for a git worktree that reaches it through a junction
# (Ghidra's OSGi framework refuses settings directories reached through one).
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
[ ${#names[@]} -gt 0 ] || names=(funcs-O0)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Self-contained settings directories, as in gen_golden.sh (Felix rejects a settings directory whose
# canonical path differs from its absolute path).
ghidra_home="${GHIDRA_HOME_DIR:-$(dirname "$install")/headless-home}"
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
  # A name ending in .exe is a PE fixture (tests/fixtures/pe/funcs-O0.exe -> funcs-O0.exe.ghidra-c/);
  # everything else is an ELF fixture, as before.
  case "$name" in
    *.exe|*.dll|*.obj) FIX="$FIXROOT/pe"; script_opts="options" ;;
    libshapes-*.so) FIX="$FIXROOT/elf"; script_opts="options" ;;
    funcs-x86_64-*|funcs-arm64-*|shapes-x86_64-*|shapes-arm64-*|classes-arm64-*|classes-x86_64-*|libshapes-*|shapes-universal-*) FIX="$FIXROOT/macho"; script_opts="options" ;;
    *) FIX="$FIXROOT/elf"; script_opts="options" ;;
  esac
  proj="$work/proj-$name"
  mkdir -p "$proj"
  run "$(conv "$proj")" gen -import "$(conv "$FIX/$name")" \
      -scriptPath "$(conv "$REPO/scripts/fixtures")" \
      -postScript DecompileSignatures.java "$(conv "$work/$name.tsv")" "$(conv "$work/$name.c")" $script_opts \
      -deleteProject > "$work/$name.log" 2>&1 \
    || { tail -40 "$work/$name.log"; echo "analyzeHeadless failed for $name"; exit 1; }
  [ -s "$work/$name.tsv" ] || { tail -40 "$work/$name.log"; echo "no output for $name"; exit 1; }
  tr -d '\r' < "$work/$name.tsv" > "$FIX/$name.ghidra-decompiler.tsv"
  echo "   functions: $(grep -vc '^#' "$FIX/$name.ghidra-decompiler.tsv")"
  if [ -d "$work/$name.c" ]; then
    mkdir -p "$FIX/$name.ghidra-c"
    for f in "$work/$name.c"/*.c; do
      tr -d '\r' < "$f" > "$FIX/$name.ghidra-c/$(basename "$f")"
    done
    echo "   C files: $(ls "$FIX/$name.ghidra-c" | wc -l)"
  fi
done
