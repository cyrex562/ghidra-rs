#!/usr/bin/env bash
# Install Claude Code's project memory for this checkout from a private GitHub gist.
#
# Claude Code keeps a project's memory in ~/.claude/projects/<slug>/memory/, where <slug> is the
# project's absolute path with every non-alphanumeric character replaced by '-'
# (C:\Users\me\Projects\ghidra-rs -> C--Users-me-Projects-ghidra-rs,
#  /home/me/Projects/ghidra-rs  -> -home-me-Projects-ghidra-rs).
# The memory is not in this repo because the repo is public; it lives in a private gist whose id
# is deliberately not written here. Pass it as the first argument or in GHIDRA_RS_MEMORY_GIST.
#
# Existing memory files are kept unless --force is given.
#
# Usage: scripts/install_memory.sh [--force] [<gist-id>]
#   Needs `gh` signed in to the account that owns the gist.
set -euo pipefail

force=0
if [ "${1:-}" = "--force" ]; then force=1; shift; fi
gist="${1:-${GHIDRA_RS_MEMORY_GIST:-}}"
if [ -z "$gist" ]; then
    echo "usage: $0 [--force] <gist-id>   (or set GHIDRA_RS_MEMORY_GIST)" >&2
    exit 2
fi

cd "$(dirname "$0")/.."
# Git Bash on Windows: `pwd -W` gives C:/... which matches the slug Claude Code uses there.
repo_root="$(pwd -W 2>/dev/null || pwd)"
slug="$(printf '%s' "$repo_root" | sed 's/[^A-Za-z0-9]/-/g')"
dest="$HOME/.claude/projects/$slug/memory"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
gh gist clone "$gist" "$tmp/gist" -- --config core.autocrlf=false >/dev/null

mkdir -p "$dest"
for f in "$tmp"/gist/*.md; do
    name="$(basename "$f")"
    if [ -e "$dest/$name" ] && [ "$force" -eq 0 ]; then
        echo "kept      $name (exists; --force to overwrite)"
    else
        cp "$f" "$dest/$name"
        echo "installed $name"
    fi
done
echo "memory dir: $dest"
