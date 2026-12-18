#!/usr/bin/env bash
# Push this checkout's Claude Code project memory to its private GitHub gist, so another
# machine can pull it with scripts/install_memory.sh. See that script for how the memory
# directory is found and why the gist id is not in this repo.
#
# Every *.md in the memory dir is added or updated in the gist. Files deleted locally are left
# in the gist; remove them there by hand.
#
# Usage: scripts/export_memory.sh [<gist-id>]   (or set GHIDRA_RS_MEMORY_GIST)
set -euo pipefail

gist="${1:-${GHIDRA_RS_MEMORY_GIST:-}}"
if [ -z "$gist" ]; then
    echo "usage: $0 <gist-id>   (or set GHIDRA_RS_MEMORY_GIST)" >&2
    exit 2
fi

cd "$(dirname "$0")/.."
repo_root="$(pwd -W 2>/dev/null || pwd)"
slug="$(printf '%s' "$repo_root" | sed 's/[^A-Za-z0-9]/-/g')"
src="$HOME/.claude/projects/$slug/memory"
if [ ! -d "$src" ]; then
    echo "no memory dir at $src" >&2
    exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
gh gist clone "$gist" "$tmp/gist" -- --config core.autocrlf=false >/dev/null
cp "$src"/*.md "$tmp/gist/"
cd "$tmp/gist"
git add -A
if git diff --cached --quiet; then
    echo "gist already up to date"
    exit 0
fi
git commit -q -m "memory export"
git push -q
git diff --stat HEAD~1 HEAD
