#!/usr/bin/env bash
#
# Remove finished agent worktrees under .claude/worktrees, safely (Linux/macOS counterpart of
# scripts/clean_worktrees.ps1).
#
# A worktree qualifies when it is not locked (a running agent locks its own), its HEAD is merged
# into main, and it has no tracked changes beyond line endings. Untracked scratch is listed and
# removed with it. Branches are kept.
#
# Worktrees link `orig_src` and `tools` back into the main checkout (symlinks here, junctions on
# Windows). Every top-level symlink is unlinked before `git worktree remove`, so nothing can
# follow one into the real orig_src or the Ghidra dist.
#
# Dry run by default; pass --apply to remove.
#   scripts/clean_worktrees.sh            # list what would go
#   scripts/clean_worktrees.sh --apply    # remove it
set -euo pipefail

apply=0
[ "${1:-}" = "--apply" ] && apply=1

repo="$(git rev-parse --show-toplevel)"
cd "$repo"

path="" head="" branch="" locked=0
flush() {
    [ -n "$path" ] || return 0
    case "$path" in */.claude/worktrees/*) ;; *) return 0 ;; esac
    local name; name="$(basename "$path")"
    if [ "$locked" = 1 ]; then echo "KEEP   $name ($branch): locked (agent running)"; return 0; fi
    if ! git merge-base --is-ancestor "$head" main 2>/dev/null; then
        echo "KEEP   $name ($branch): not merged into main"; return 0
    fi
    if [ -n "$(git -C "$path" diff --ignore-cr-at-eol --stat HEAD 2>/dev/null)" ]; then
        echo "KEEP   $name ($branch): uncommitted tracked changes"; return 0
    fi
    local untracked
    untracked="$(git -C "$path" status --short --untracked-files=normal 2>/dev/null \
        | sed -n 's/^?? //p' | grep -vxE 'orig_src/?|tools/?' | paste -sd, - || true)"
    local note=""; [ -n "$untracked" ] && note=" (untracked scratch: $untracked)"
    if [ "$apply" = 0 ]; then echo "REMOVE $name ($branch)$note"; return 0; fi

    # unlink top-level links first, never following them
    find "$path" -mindepth 1 -maxdepth 1 -type l -exec unlink {} \;
    git worktree remove --force "$path"
    if [ -e "$path" ]; then
        find "$path" -type l -exec unlink {} \;
        if [ -z "$(find "$path" -type f -print -quit)" ]; then
            find "$path" -depth -type d -empty -delete
        else
            echo "WARN   $name: files remain in $path"
        fi
    fi
    echo "REMOVED $name ($branch)$note"
}

while IFS= read -r line; do
    case "$line" in
        "worktree "*) flush; path="${line#worktree }"; head="" branch="" locked=0 ;;
        "HEAD "*) head="${line#HEAD }" ;;
        "branch "*) branch="${line#branch refs/heads/}" ;;
        locked*) locked=1 ;;
    esac
done < <(git worktree list --porcelain)
flush

git worktree prune
[ "$apply" = 1 ] || echo "Dry run. Re-run with --apply to remove the REMOVE rows."
