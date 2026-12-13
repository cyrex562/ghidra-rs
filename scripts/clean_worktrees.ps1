<#
.SYNOPSIS
  Remove finished agent worktrees under .claude/worktrees, safely.

.DESCRIPTION
  A worktree qualifies when it is not locked (a running agent locks its own), its HEAD is merged
  into main, and `git status` shows no tracked changes beyond line endings. Untracked scratch
  (logs, probes) is listed and removed with it. Branches are kept.

  Worktrees here contain junctions (`orig_src`, sometimes `tools`) into the main checkout. A
  recursive delete that follows a junction would destroy the real `orig_src` or the Ghidra dist,
  so every top-level reparse point is unlinked (non-recursively) before `git worktree remove`.

  Dry run by default; pass -Apply to remove.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/clean_worktrees.ps1          # list what would go
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/clean_worktrees.ps1 -Apply   # remove it
#>
param([switch]$Apply)

$ErrorActionPreference = 'Stop'
$repo = (git rev-parse --show-toplevel).Trim()
Set-Location $repo

# `git worktree list --porcelain`: blocks of "worktree <path>", "HEAD <sha>", "branch <ref>", "locked"
$blocks = ((git worktree list --porcelain) -join "`n") -split "`n`n"
$freed = 0
foreach ($b in $blocks) {
    $lines = $b -split "`n"
    $path = ($lines | Where-Object { $_ -like 'worktree *' }) -replace '^worktree ', ''
    if (-not $path -or $path -notlike '*/.claude/worktrees/*') { continue }
    $name = Split-Path $path -Leaf
    $head = ($lines | Where-Object { $_ -like 'HEAD *' }) -replace '^HEAD ', ''
    $branch = ($lines | Where-Object { $_ -like 'branch *' }) -replace '^branch refs/heads/', ''

    if ($lines -match '^locked') { "KEEP   $name ($branch): locked (agent running)"; continue }
    git merge-base --is-ancestor $head main 2>$null
    if ($LASTEXITCODE -ne 0) { "KEEP   $name ($branch): not merged into main"; continue }
    # tracked changes that are more than line endings
    $real = git -C $path diff --ignore-cr-at-eol --stat HEAD 2>$null
    if ($real) { "KEEP   $name ($branch): uncommitted tracked changes"; continue }

    $untracked = @(git -C $path status --short --untracked-files=normal 2>$null | Where-Object { $_ -like '`?`? *' } |
        ForEach-Object { $_.Substring(3) } | Where-Object { $_ -notin @('orig_src', 'tools', 'orig_src/', 'tools/') })
    $note = if ($untracked.Count) { " (untracked scratch: $($untracked -join ', '))" } else { '' }

    if (-not $Apply) { "REMOVE $name ($branch)$note"; continue }

    # unlink junctions first, never following them
    Get-ChildItem $path -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } |
        ForEach-Object { [IO.Directory]::Delete($_.FullName) }
    git worktree remove --force $path
    if (Test-Path $path) {
        # anything git left behind (e.g. a nested junction) must be links or empty directories
        Get-ChildItem $path -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } |
            ForEach-Object { [IO.Directory]::Delete($_.FullName) }
        if (@(Get-ChildItem $path -Recurse -Force -File).Count -eq 0) { Remove-Item $path -Recurse -Force }
        else { "WARN   ${name}: files remain in $path" }
    }
    "REMOVED $name ($branch)$note"
}
git worktree prune
if (-not $Apply) { "Dry run. Re-run with -Apply to remove the REMOVE rows." }
