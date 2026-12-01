#!/usr/bin/env bash
# Run cargo test on Windows (Git Bash) with the environment this workspace needs there.
#
#  - PATH: the ghidra-rs test binary embeds CPython through pyo3 `auto-initialize`, so
#    python3xx.dll must be on PATH or the binary dies with STATUS_DLL_NOT_FOUND. Override the
#    directory with GHIDRA_RS_PYTHON_DIR.
#  - RUSTDOCFLAGS: doctest executables are linked by rustdoc, which ignores the
#    `[target.x86_64-pc-windows-msvc] rustflags` in .cargo/config.toml. Pass the same
#    asInvoker manifest so they do not trigger UAC installer detection (elevation prompts).
#
# Usage: scripts/test_windows.sh [cargo test args...]   e.g.  scripts/test_windows.sh -j 16 --no-fail-fast
set -euo pipefail

PYTHON_DIR="${GHIDRA_RS_PYTHON_DIR:-/c/Users/$USERNAME/AppData/Local/Python/pythoncore-3.15-64}"
if [ -d "$PYTHON_DIR" ]; then
    export PATH="$PYTHON_DIR:$PATH"
else
    echo "warning: $PYTHON_DIR not found; set GHIDRA_RS_PYTHON_DIR to the folder holding python3xx.dll" >&2
fi

export RUSTDOCFLAGS="${RUSTDOCFLAGS:-} -C link-arg=/MANIFEST:EMBED -C link-arg=/MANIFESTUAC:level='asInvoker'"

exec cargo test "$@"
