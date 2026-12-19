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
| I | 34861e554 | Stock 12.2 imports all four zig builds (`x86-linux-gnu`, glibc, non-PIE, base 0x10000) as `x86:LE:32:default:gcc`. Ported the X86_32 ELF relocations (in `got_markup.rs`) and `X86_32_ElfExtension` (`_x86` data-type suffix, EBX = `DT_PLTGOT` over `.plt*`). Two shared fixes: `CreateFunctionCmd.has_code_unit_at` returns false inside an instruction or defined data, as `getCodeUnitAt` returns null there (removed a bogus function inside `Elf32_Phdr[11]`); the DWARF stack-frame register compares by value, so the -O2 `DW_OP_reg5` frame base resolves. Also stack-only DWARF parameters become custom stack storage. Analysis exact (functions, calls, frames, signatures, data) on all four builds; C 12/12, 12/12, 41/41, 40/41 (`div64` left). The agent's worktree started from `origin/main`, so it dropped the stale probestack alias instead of refreshing it, claiming Rust 1.100.1 provides the symbol. That was wrong: its nested worktree only linked because the main checkout's config still supplied the alias. a31bc69ca restores it with the 1.100.1 hash. Suite: lib 2 failures (`bin_ls_*`, L's task) plus the shapes-mips-O0 frames pin at 39 vs 38 under load 25–40 (passes alone; timing-dependent per its doc comment). Manifest rows stay TODO: the relocation handler is not a class-shaped port and the extension has one unit test. |
| L | (combined) | Stock 12.2 on the uutils `/bin/ls` shows `CALL qword ptr [->__libc_start_main]` too: `ElfProgramBuilder.evaluateElfSymbol` makes a one-byte function at the EXTERNAL address, thunks it to the external, and `removeSymbolSpecial` reverts the stored name to `FUN_`; `Symbol.getName()` on a thunk returns the thunked name. The port already does this (`symbol_display_name`), so the port was right and the two tests were checking the raw stored name. Both now use the display name and assert the stored source is DEFAULT. New `pie_fixture_start_calls_libc_start_main_through_a_got_pointer` covers the same path on the checked-in `funcs-O0-pie`, independent of the host `ls`. |
| P | (combined) | Hidden returns under custom storage keep the return piece the model assigned (`ReturnParameterDB`): `void` for `HIDDENRET_SPECIALREG_VOID` (ARM, AArch64), the pointer for `HIDDENRET_PTRPARAM` (PowerPC `u128 *`). PPC C funcs-O0 740 -> 758/780, shapes-O0 771 -> 789/811; O2 unchanged (40/56, 88/104); PPC signature pins 16 -> 6 at -O0. Not fixed, causes found: `FILE.conflict`/`mbstate_t.conflict` (stock resolves a root DIE's whole type graph at once, and a builtin `uintptr_t` replacing `unsigned int` defeats `doRelaxedCompare`; ours records structures first-wins and keeps the builtin as a typedef: a redesign of DWARF structure resolution), and function-pointer members printing `code *` (the encoder lacks the prototype). |
| M | (combined) | shapes-mips-O0: o32 joined storage `Stack[0x10]:8,a3:4,a2:4` is now a stack parameter of its full length at its stack offset (`VariableStorage.getStackOffset`); `FunctionFrame::replace_parameters` lets parameters overlap each other: frames 38 -> 2 diffs (`local_30` naming). `ActionLateDoNothing` back to C++ (decide the list, then remove all, checked against the 12.2 `coreaction.cc`): stock fails `sin_f32`'s structuring, so Switch Analysis adds no references; 7 extra call rows and 1 extra function -> 0. `MIPS_ElfExtension.addDynamicTypes`' 46 `DT_MIPS_*` types: data (0,5,1) -> (0,1,1). C 429 -> 464/501. Left: `tanx`/`__divxc3` frames (6+2 vs 4+4 split), a `DAT_0009b9a8` 1-byte symbol stock lacks (10 `__*v*` functions' header), the RISC-V item. |
| T | none (diagnosis only) | Two shapes-mips-O0 leftovers traced, not fixed. (1) `DAT_0009b9a8`: we make a Read `0x78dd0 -> 0x9b9a8` (no memory block) that stock lacks. The `__*v*` leaf functions at `0x78a14..0x78d68` fall through their `break` into the next entry, chaining into `__umodti3`; round 2 of `MipsAddressAnalyzer` re-flows `__negvsi2` with the assumed `t9 = 0x78b88` through the chain, so `lw at,-0x7fbc(at)` at `0x78dd0` resolves to `0x9b9a8` before the correct GOT read `0x9bbc4`. The flow code matches Java line by line; lead: Java `ConstantPropagationAnalyzer.runAddressAnalysis` skips a location already in an earlier flow's result (`analyzedSet.contains`), ours deliberately does not. Restoring the skip needs the MIPS/ARM/x86 analysis tests and a deterministic order (Java's is a thread-pool race). (2) Data `10d78`/`10d7c`: `add_f80`'s 16-byte struct copy (`lw at,0xc/8/4/0(a2)` at `0x6841c..`) reads through `a1 = movz(a1, 0x10d70, at)` at `0x681bc`; we keep `a1 = 0x10d70` on that path and the u4 replaces stock's u2. Check whether `at` is known there. `tanx`/`__divxc3` frames not started. |

## Final

Round 2 (05:15 UTC): D (i386 `div64`, then RISC-V) and T (MIPS leftovers), targeted tests only.

| task | merge | result |
|---|---|---|
| D | 1eac07127 | `div64` starts with an alignment `push eax`; under the compiler spec's `__cdecl/__regparm` merge EAX looked like a register parameter, giving `__regparm1` and a fifth `__divdi3` argument. The goldens come from `DecompileSignatures.java`'s bare `new DecompileOptions()` (not `grabFromProgram`), whose `protoEvalModel` is `default`; stock 12.2 headless confirms `__regparm1` with a bare `DecompInterface` and `__cdecl` with those options. Ported `OptionProtoEval` (`protoeval` in `OptionDatabase`) and `DecompileOptions.proto_eval_model` (`None` keeps the spec's eval model, which the analyzers need: making `default` universal broke five msvc32 C tests). The C harness sets `default`. shapes-i386-O2 41/41. RISC-V item not started. |

Suites: baseline 39,728 / 2 failed (`bin_ls_*`); combined I+L+P+M 39,740 / 0 failed / 13 ignored, pushed as `main` aa1bfdf80 (07:00 UTC). D merged on top (1eac07127): full suite 39,740 / 0 failed / 13 ignored (finished 08:38 UTC, after the slice end), then pushed.

Results:

| area | before | after |
|---|---|---|
| i386 ELF (4 zig builds) | no language mapping | analysis exact; C 12/12, 12/12, 41/41, 41/41 |
| PPC C -O0 funcs / shapes | 740, 771 | 758/780, 789/811 |
| shapes-mips-O0 frames / calls / data | 38 / 7 extra / (0,5,1) | 2 / 0 / (0,1,1) |
| shapes-mips-O0 C | 429/501 | 464/501 |
| `bin_ls_*` (uutils host `ls`) | 2 failing | pass; plus a checked-in PIE fixture test |

Review items:
- Agent I deleted the `__rust_probestack` alias as unneeded; it was not (nested worktree inherited the parent config). Restored in a31bc69ca. Agents that touch `.cargo/config.toml` must be verified from the main checkout.
- `/bin/ls` on this box is uutils; host-binary tests are fragile, prefer checked-in fixtures.
- The shapes-mips-O0 signature pin is 0..=2 because 60 s decompile timeouts under load drop `tanx`'s `__stdcall`.

Worktrees: all six slice worktrees removed by `clean_worktrees.sh --apply`; none kept. Branches remain.

Left over:
- PPC `FILE.conflict`/`mbstate_t.conflict` (DWARF structure resolution redesign) and function-pointer members printing `code *`.
- MIPS `DAT_0009b9a8` (lead: `ConstantPropagationAnalyzer` skip of already-analyzed locations), data `10d78`/`10d7c` (`movz` at `0x681bc`), `tanx`/`__divxc3` frame split. See row T.
- RISC-V shapes-O2 `010005b0` string and `log_value`.
- `DecompileOptions.grabFromProgram` is still not applied; doing it would let analyzers drop the `None` convention.
- i386 manifest rows stay TODO (see row I).
