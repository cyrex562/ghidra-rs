# Slice 24 (2026-12-18 18:40 – 2026-12-19 02:40 EST): the Linux move, PowerPC C leftovers, MIPS naming, i386 ELF

**Goal.**
- The project moved from the Windows machine to a Linux box (Ubuntu 26.04, 32 cores, 121 GB RAM, ~900 GB free).
  Get the build and the full suite green here first.
- Work slice 23's leftovers 2 and 3: PowerPC C differences, and `shapes-mips-O0` stack naming plus extra switch-target call rows.
- Widen "import a real ELF -> analyze -> decompile, matching Ghidra" to **32-bit x86 ELF** (`EM_386`). That's the most
  common real-world target still unsupported, and it reuses the x86 Sleigh language the msvc32 PE fixtures already exercise.

**Reference source.** The 12.2 release source, not `orig_src`: C++ under the dist's
`Ghidra/Features/Decompiler/src/decompile/cpp/`, Java in the dist's `*-src.zip`.

## Setup on the new machine (coordinator)

- apt: `build-essential` (no `cc` was installed, so nothing linked), `clang`, `cmake`, `ninja-build`,
  `pkg-config`, `qt6-base-dev`, `qt6-base-private-dev`, `openjdk-25-jdk-headless` (the default `java` is 26,
  also fine for 12.2), `zig` 0.14.1.
- `.cargo/config.toml`: the `__rust_probestack` alias named the symbol hash of the old toolchain. It now names
  Rust 1.100.1's.
- `ghidra-qt/third_party/ads` submodule was not initialized; `git submodule update --init`.
- `scripts/clean_worktrees.sh`: the Linux counterpart of `clean_worktrees.ps1` (dry by default, `--apply`).
  Tested on a throwaway merged worktree with `orig_src`/`tools` symlinks: worktree removed, the real dirs intact.
  AGENTS.md's worktree section now names both scripts and the Linux link command.
- `ghidra-rs/tests/fixtures/sla/` (`8085.sla`, `skel.sla`, from `gen_sla_fixtures.sh`, generated 23:11 before the
  session) is left untracked: nothing reads it yet.

## Process

As slice 23, with these changes:
- Three agents (Sonnet), each in its own worktree. Before building, each links the main checkout's ignored dirs
  into its worktree: `ln -s /home/box-admin/Projects/ghidra-rs/orig_src orig_src` and the same for `tools`.
- Suites run plain `cargo test --workspace --exclude ghidra-qt --no-fail-fast` (no Windows wrapper). Agents
  announce a suite start and the coordinator staggers them.
- Standing approval: a denied shell file write may be redone with Edit/Write; say so in the report.
- Scratch output goes to `$TMPDIR` or the agent's scratchpad, never into the worktree.
- Merged worktrees are removed right after the merge; `clean_worktrees.sh` sweeps at the end.

## Round 1

- **P · PowerPC C leftovers.** Re-measure the four PPC C floors on main first (not re-measured after X's fixes) and
  raise them. Then, in order of functions moved: the `FILE`/`mbstate_t` `.conflict` types (stock keeps a
  declaration-only `FILE` plus the full structure), 128-bit / `f128` / complex returns printing `void` where stock prints
  `u128 *`, and qsort function-pointer types. Every other C floor must hold.
- **M · shapes-mips-O0 naming and switch rows.** `local_30` vs `uStack_30` stack naming (frames and C), and the 7 extra
  switch-target call rows. Tighten the frame and C pins. If time remains: the RISC-V shapes-O2 string at `010005b0`.
- **I · i386 ELF.** Build `funcs-i386-O0/-O2` and `shapes-i386-O0/-O2` with `zig cc -target x86-linux-gnu -g0`
  (add to `build.sh`), generate stock goldens, add the `EM_386` language mapping (`x86:LE:32:default`, gcc compiler
  spec per `x86.opinion`), import / analysis / C tests with measured counts as floors and pins, then fix the largest
  causes in order of functions moved (PIC `__x86.get_pc_thunk.*`, cdecl stack parameters).

## Baseline on Linux (coordinator, 01:14 UTC)

Full suite on `port/s24-linux-setup`: 39,728 passed, 2 failed, 13 ignored; `cargo build -p ghidra-qt` builds against
Qt 6.10. The two failures are `bin_ls_*` listing tests that read the machine's `/bin/ls` and skip when it is absent,
so they never ran on Windows. Here `/bin/ls` is uutils coreutils, and the `__libc_start_main` external location's
primary symbol comes out as `FUN_00c43368`. The setup branch is held until that is resolved.

- **L · `/bin/ls` (uutils) listing failures** (added 01:20 UTC). Compare with stock 12.2 on the same binary; fix the cause
  or make the expectation stock's.

## Progress

| task | merge | result |
|---|---|---|
| I | 34861e554 | Stock 12.2 imports all four zig builds (`x86-linux-gnu`, glibc, non-PIE, base 0x10000) as `x86:LE:32:default:gcc`. Ported the X86_32 ELF relocations (in `got_markup.rs`) and `X86_32_ElfExtension` (`_x86` data-type suffix, EBX = `DT_PLTGOT` over `.plt*`). Two shared fixes: `CreateFunctionCmd.has_code_unit_at` returns false inside an instruction or defined data, as `getCodeUnitAt` returns null there (removed a bogus function inside `Elf32_Phdr[11]`); the DWARF stack-frame register compares by value, so the -O2 `DW_OP_reg5` frame base resolves. Also stack-only DWARF parameters become custom stack storage. Analysis exact (functions, calls, frames, signatures, data) on all four builds; C 12/12, 12/12, 41/41, 40/41 (`div64` left). The agent's worktree started from `origin/main`, so it dropped the stale probestack alias instead of refreshing it; the alias is unneeded on Rust 1.100.1 and the merge keeps the deletion. Suite: lib 2 failures (`bin_ls_*`, L's task) plus the shapes-mips-O0 frames pin at 39 vs 38 under load 25–40 (passes alone; timing-dependent per its doc comment). Manifest rows stay TODO: the relocation handler is not a class-shaped port and the extension has one unit test. |

## Final
