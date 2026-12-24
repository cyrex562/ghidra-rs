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

## Round 3 (2026-12-19, 12:44 UTC, on the user's "go ahead with round 2")

Five agents on the leftovers (A, B, C, R, F), then X on an interaction between A and R.

| task | merge | result |
|---|---|---|
| R | 557aab840 | RISC-V `flow_constants` passes no flow set, as `RISCVAddressAnalyzer.flowConstants` calls `flowConstants(flowStart, null, ...)`: `log_value`'s tail `jr` flows into the PLT stub, whose jump to the `printf` thunk is a call with `a0 = 0x10005b0`, so the PARAM reference makes the string. shapes-riscv64-O2 data 1 missing -> 0, C 44 -> 45/45. |
| F | 7d62b5616 | Not the function-definition encoder: `complete_composite` never ran `resolveIncompleteTypedefs` (stock runs it at the end of `decodeTypeNoRef`), so a typedef made while its struct was incomplete (musl `FILE` via `_IO_FILE.prev`) had no fields, and every `f->x` printed as a cast offset (`*(code **)((int)f + 0x24)`). PPC C +6 on each fixture (764/780, 46/56, 795/811, 94/104), shapes-mips-O0 +3. The real `code *` left is `partialInsertionSort__func_73` (`TypeDesc::Code` carries no prototype). |
| C | ccda44794 | Ported `MipsPreAnalyzer` (manifest DONE): unaligned `lwl`/`lwr`, `swl`/`swr` pairs get `PAIR_INSTRUCTION_FLAG` and are re-disassembled, so the stack analyzer sees the unaligned access. shapes-mips-O0 frames 2 -> 0. |
| A | 8751060bc | `ConstantPropagationAnalyzer.added` takes locations in Java `HashSet<Address>` iteration order (`java_hash_set_order`) and skips a start a finished flow already covered (Java's `analyzedSet` check, removed in slice 22 J). `finish_import` no longer pre-disassembles entry points under default analysis (Java's `reAnalyzeAll` sees no instructions), which had put 568 padding-gap starts into PE's location set and broken its hash order. shapes-mips-O0 data (0,1,1) -> (0,0,0) (`DAT_0009b9a8` gone, and B's `10d78`/`10d7c` rows, which were the same ordering cause), PPC -O0 data pins -> 0, and the PE -O2 data pins of classes, features and shapes `.exe` -> (0,0,0) (their comments had put the old differences down to the propagator's thread order). |
| X | 8751060bc | With R's unrestricted flow and A's skip, `die`'s flow ran through the `exit` stub into `main`/`triple` and they were skipped (no `gp` context, C lost `gp = &__global_pointer_`). The two-worker model now uses flow length (a worker takes the next location when free) instead of "previous queue position in flight". funcs-riscv64-O2 back to 14/14. |
| B | none | Diagnosis only: the movz propagation is correct (stock reaches `0x6841c` with `a1 = 0x10d70` too); the rows depend on which function's flow creates the data first. Fixed by A. |

Suites: R+F 39,741 / 0 failed (pushed 7d62b5616); +C 39,747 / 0 (pushed ccda44794); +A/X 39,746 / 3 failed, all three PE -O2 data pins now exact where they pinned differences; tightened, the three binaries rerun green: 39,749 / 0 failed / 13 ignored.

Combined C (exact): shapes-mips-O0 464 -> 496/501, funcs-riscv64-O0 13 -> 14/14, funcs-riscv64-O2 14/14, shapes-riscv64-O2 45/45, PPC as F. Floors tightened in f3baa3e4f.

Review items:
- A and X model a Java thread race (`HashSet` order, 2 pool workers) deterministically. It reproduces stock on every fixture, but it is a model; `java_hash_set_order` assumes `GenericAddressSpace` hashing (ram), and Java clamps `maxThreadCount` to the pool size where ours takes the option as is.
- C: the re-disassembled pairs are journalled, so the analysis manager may re-queue instruction analyzers over them (Java does not notify); no effect seen.

Left over: PPC `FILE.conflict`, vararg union locals and `partialInsertionSort__func_73`'s `code *`; shapes-mips-O0 C (`log*_f128`, `__divtf3`, `__divxf3`); `DecompileOptions.grabFromProgram` still not applied.

## Round 4 (2026-12-19 22:12 UTC, on the user's "continue")

Five agents: W1, W2 (PE `.exe` signature pins), Q (PPC function-pointer types), M5 (shapes-mips-O0 C), K (PPC `FILE.conflict`).

| task | merge | result |
|---|---|---|
| W1 | none | PE `double` vs `undefined8` parameters: stock headless on this Linux box gives exactly our signatures. The goldens came from the Windows machine, and stock `ParamTrial::operator<` orders trials by `ParamEntry*` heap pointer, so XMM0 vs RCX depends on the machine. Not a port bug. |
| W2 | none | classes `.exe` pointer parameters: all 24 (O2) and 28 (O0) differing rows equal stock-on-Linux; same golden-machine cause. Regenerating the C goldens on Linux would change 38 files (reverted, not committed). |
| Q | 79c5e0881 | Function-pointer members print their prototype (`function_definition_code()`, the `protos` arena). PPC C +3 on each -O0 fixture. |
| K | 79c5e0881 | DWARF struct/union/typedef/funcdef import holds pending definitions per import session and resolves them through the named-type conflict handler (Java `DataTypeManagerDB.resolve`), and `get_base_type` replaces the stdint typedefs (int8_t..uint64_t, intptr_t, uintptr_t) with builtins as Java's `getTypedefReplacement` does. On PPC32 `uintptr_t` and `_IO_FILE.flags` share one `unsigned int` DIE, so a later `_IO_FILE` differs and stock makes `_IO_FILE.conflict` / `FILE.conflict` / `__mbstate_t.conflict`; ours now does too. PPC signature pins (0,0,6) -> (0,0,0). |
| M5 | **held** (`port/s24-r4-m5-mips-c`, 08fbdd514) | `__divtf3`/`__divxf3`: `Merge::mergeLinear`'s `std::sort` is unstable and ties on the two halves of one op's output; above 32 elements the tie order is the STL's. Ported MSVC's `_Sort_unchecked` (read from the release's `decompile.exe`); shapes-mips-O0 496 -> 498/501. A libstdc++ sort instead reproduces stock-on-Linux exactly. Held because it binds the port to the Windows goldens; see the decision below. `log*_f128` (stack-word copies around a `__multf3` call) not root-caused. |

Combined Q+K C (exact): funcs-ppc-O0 775/780, funcs-ppc-O2 53/56, shapes-ppc-O0 806/811, shapes-ppc-O2 101/104 (more than either alone; floors 3b9b3f318).
Suite: 39,754 passed / 0 failed / 13 ignored; pushed 79c5e0881.

Decision needed (user): the PE `.exe` signature and C goldens, and the MIPS tie order, were produced by the Windows build of stock Ghidra, whose native decompiler's output depends on the platform's STL sort and heap layout. Either keep the Windows goldens (merge M5's MSVC sort; the `.exe` signature pins stay non-zero) or regenerate them with stock on Linux (`scripts/fixtures/gen_golden.sh`, `gen_decompiler_golden.sh`; M5 then switches to the libstdc++ order).

Left over: PPC `vfprintf(&__stdout_FILE)` address-of, `(uchar *)0x0` cast in `(*f->write)`, `close_file` `unaff_r30/31`, printf_core's anonymous-union `__u`, qsort/`partialInsertionSort`, pthread `*affinity_np`; register-local variables (store schema change); shapes-mips-O0 `log*_f128`; DWARF builtin replacement of the `__`-prefixed aliases, wchar_t/char16_t/char32_t, `*_fast*`, `u_int*_t`.

## Round 5 (2026-12-20, on the user's "yes, regenerate the goldens")

The user chose to make stock Ghidra 12.2 on this Linux box the reference host.

| task | merge | result |
|---|---|---|
| G | 0623c0b67 | Every golden regenerated with stock on Linux, each fixture twice with separate Ghidra homes. 155 files changed (148 in the 8 MinGW PE builds; 7 ELF); MSVC PE and Mach-O byte-identical. All deterministic except stock's own analysis of `funcs-riscv64-O0` `main` (`gp = &__global_pointer_;` in about half the runs) and `shapes-mips-O0`'s libgcc rows and 13 C files; those keep their committed content. PE `.exe` signature pins -> (0,0,0); the P1 run-to-run allowance lists are empty; `decompiler_param_id`'s RCX/XMM0 test now pins that the two goldens agree. |
| M5b | 0623c0b67 | `Merge::mergeLinear` sorts with a port of libstdc++'s `std::sort` (`decompiler/core/stl_sort.rs`, from g++ 15.2.0 headers; tie order checked against g++), as stock's Linux decompiler does. Replaces M5's MSVC sort (branch `port/s24-r4-m5-mips-c` not merged). |

Combined C (exact): classes-O0.exe 1434 -> 1466/1467, classes-O2.exe 1292 -> 1320/1322, every other MinGW PE build all exact, funcs-thumb-O0 440/440, shapes-mips-O0 496 -> 497/501 (`__divtf3`, `__divxf3` match; `__divxc3` newly differs on the Linux golden), classes-O2 / classes-aarch64-O2 32/33 and 52/53 (`main`: operand order of one long sum).
Suite: 39,757 passed / 0 failed / 13 ignored; pushed 0623c0b67.

Left over: classes `main` sum order; classes-O0.exe `14003a260`, classes-O2.exe `140001030`, `140037810`; shapes-mips-O0 `__divxc3` and `log*_f128`; plus round 4's PPC list.

## Round 6 (2026-12-20, on the user's "continue")

| task | merge | result |
|---|---|---|
| S | ddeba504b | Audit of every C++ `std::sort` whose comparator can tie: TermOrder::sortTerms, orderBlocks, snipOutputInterference, HeapSequence dedup, bitfield overlap, ParamActive, effect lists, LoadTable and PreferSplit now use `stl_sort_by` (libstdc++ order). Table in `docs/decompiler-shapes.md`. classes-O2 33/33, classes-aarch64-O2 53/53. |
| P1 | ddeba504b | PPC: FILE-style typedefs are completed once their struct completes; size_t/ptrdiff_t/intmax_t/uintmax_t are fabricated only when the program lacks them; big-endian DWARF bit-fields are placed as Java's `insertBitFieldAt`. PPC 775/53/806/101 -> 779/55/810/103. |
| E | ddeba504b | `ActionDefaultParams` copies the live prototype for a recursive call. classes-O0.exe 1467/1467, classes-O2.exe 1322/1322. |
| P2 | not merged | Same bit-field fix as P1 (branch `port/s24-r6-p2-ppc-misc` kept). |
| M6 | no commit | `log*_f128` on shapes-mips-O0 is a Merge::mergeMarker processing-order effect: delaying two INDIRECT pairs after the 3495..3851 chain makes log2_f128 exact, but why stock processes them in that order is not yet known. Next step: build stock's C++ decompiler with prints in mergeMarker / HighIntersectTest::intersection. `__divxc3` is a variable-naming tie (`a_03` vs `a_06`), not investigated. |

Combined C: every fixture exact except funcs-ppc-O0 779/780, funcs-ppc-O2 55/56, shapes-ppc-O0 810/811, shapes-ppc-O2 103/104 (all `printf_core`'s register-stored local `__u`, which needs a store schema change: awaiting user approval) and shapes-mips-O0 497/501 (`__divxc3`, `log_f128`, `log2_f128`, `log10_f128`).
Suite: 39,758 passed / 0 failed / 13 ignored; pushed ddeba504b.

## Round 7 (2026-12-21, on the user's approval of the register-local store change)

| task | merge | result |
|---|---|---|
| R | 0d63e00fb | Register-stored locals (approved store change): DWARF import keeps them (`commit_storage_local`, first-use offset = lexical offset, Java's parameter/local storage conflict checks), `FunctionRecord.storage_locals: Vec<StorageLocal>` (in-memory; one varnode per local, compound storage omitted with Java's warning), `LocalFact.storage: LocalStorage::{Stack, Space}`, installed as name-locked symbols with use-point entry+firstUseOffset (`LocalSymbolMap.grabFromFunction`). `ParameterStorageFact` carries varnodes so a local colliding with a dynamic-storage parameter is dropped (MIPS `__powisf2`). PPC 780/780, 56/56, 811/811, 104/104. |
| M7 | 60bd973e2 | `Funcdata::sortCallSpecs` sorts with `stl_sort_by`: calls in one block tie on (block, order), and the tie order sets heritage's INDIRECT order and so mergeMarker's walk. Found with an instrumented stock C++ build (scratchpad `m7/`). shapes-mips-O0 501/501. |

Combined C: every fixture exact.
Suite: 39,762 passed / 0 failed / 13 ignored; pushed 60bd973e2.

## Round 8 (2026-12-21, on the user's "continue"): new input kinds

| task | merge | result |
|---|---|---|
| L | 54da3080a | ELF shared libraries: `libshapes-O0.so`, `libshapes-O2.so` (gcc `-shared -fPIC`), `libshapes-aarch64-O2.so` (zig). Goldens deterministic. Already exact on functions, calls, data, frames, signatures and C (41/41, 41/41, 37/37): fixtures and tests only. |
| O | 777061931 | ELF relocatable objects: `funcs-O0.o`, `funcs-O2.o`, `shapes-O0.o`, `shapes-O2.o` (gcc `-c`), `shapes-aarch64-O2.o` (zig). `process_relocations` returned early for ET_REL; now each table is applied at its target section (`processRelocationTable`), x86-64 PC32/PLT32/32/32S/16/8/SIZE/GOT* and AArch64 MOVW/ADR/ADD/LDST/CALL26/JUMP26/GOT types are ported, and `ElfGotRelocationContext` (object-module `%got`) is in `elf_program_builder/got_context.rs`. All exact; C 7/7, 7/7, 36/36 x3. Not ported: x86-64 GOTPCRELX relaxation; ET_REL relocations of ARM/RISC-V/MIPS/PPC (reported UNSUPPORTED). |
| X | b3f5468e7 | Mach-O `shapes-{x86_64,arm64}-{O0,O2}` and `classes-arm64-O2` (zig c++, libc++ inside). `EntryPointAnalyzer` now defers doubted labels to the one-time "Disassemble Entry Points - One Time" analysis (`processDoLaterSet`), which recovered `printInitListAsType`'s byte-offset jump table: classes-arm64-O2 functions/calls/data/C all exact (C 54 -> 57/57). |
| F | 431204c32 | The full suite failed shapes-mips-O0 once under load: `tanx`'s Call Convention ID decompile takes ~85 s in a debug build under load and hit the 60 s wall clock (its `__stdcall` dropped). Debug builds scale decompile timeouts by 3 (`TIMEOUT_SCALE`), release keeps Java's limit. 3/3 passes under `stress-ng`. |

Suites: d7e2702b8 39,781 / 1 failed (the F flake); 431204c32 39,782 / 0 failed / 13 ignored, pushed.

## Round 9 (2026-12-21, on the user's "continue"): more object files, PE DLLs

| task | merge | result |
|---|---|---|
| G | 6086a57a4 | `shapes-pic-O2.o` (gcc `-fPIC`) and `shapes-i386-O2.o`: x86-64 GOTPCRELX/REX_GOTPCRELX load relaxation and Java's artificial relocation-table entries (`add_artificial_reloc_table_entry`). C 36/36 both. |
| D | 5e0d2a24a | PE DLLs `shapes-O2.dll`, `shapes-x86-O2.dll` (zig mingw): export/import comments (`PeComments`), `param_N` names for unnamed parameters in prototype strings, archive `_func_<n>` function definitions resolved by ApplyFunctionDataTypes. Analysis pins exact; C 522/522, 95/95. |
| V | 791cc069c | `shapes-riscv64-O2.o` (C 36/36) and `shapes-ppc-O2.o` (C 35/36): RISC-V and PPC32 ET_REL relocation handlers (`got_markup/riscv_ppc.rs`). Left: PPC `log_value` types printf varargs params (`char*`/`int`) where stock leaves `undefined4` (format string not defined data); `R_PPC_EMB_SDA21` not ported. |
| A | df4ef2bd1 | `shapes-arm-O2.o`, `shapes-thumb-O2.o`, `shapes-mips-O2.o`: ARM_ElfRelocationHandler and MIPS_ElfRelocationHandler/Context (HI16/LO16 and GOT16 pairing, section GOT, GPREL, JALR->JAL). All exact, C 36/36. MIPS64 packed relocations not ported. |

Combined C: every fixture exact except shapes-ppc-O2.o 35/36 (`log_value`).
Suite: 39,807 passed / 0 failed / 13 ignored; pushed df4ef2bd1.

## Round 10 (2026-12-22, on the user's "continue"): COFF objects, MIPS64, PPC64LE

| task | merge | result |
|---|---|---|
| Q | 951f31cb5 | PPC `.o` `log_value` exact: stock's `FunctionDB.getParameter(int)` does not follow a thunk (`getParameterCount` does), so `searchForHiddenFormatStrings` never fires through an EXTERNAL thunk; `PcodeFunctionParser::callee` now reports a thunk as unset. `R_PPC_EMB_SDA21` ported (`_SDA_BASE_`/`_SDA2_BASE_`, r13/r2 context); fixture `sda-ppc-O2.o` assembled by zig with relocations rewritten by `patch_ppc_sda21.py` (no LLVM tool emits SDA21). shapes-ppc-O2.o C 36/36, sda-ppc-O2.o 1/1. |
| P | 5725ab5c4 | PPC64 LE ELFv2: `funcs-ppc64le-O2`, `shapes-ppc64le-O2`, `shapes-ppc64le-O2.o` (zig musl). New `power_pc64_elf_extension.rs` (TOC_BASE, local-entry `.name` functions with global-entry thunks, r12/r2 context, `.plt` markup), `got_markup/ppc64.rs` (PowerPC64_ElfRelocationHandler). `FunctionStore` writes through a thunk now reach its target (as FunctionDB). All exact; C 53/53, 99/99, 36/36. ELFv1 (`.opd`, big-endian) not ported. |
| C | 18ec232d0 | Windows COFF objects: `CoffLoader`/`MSCoffLoader` (`coff_loader.rs`, `import_coff`), section header/relocation/line number, X86_64/X86_32 COFF relocation handlers. `shapes-O2.obj`, `shapes-x86-O2.obj` (zig `-windows-gnu`, MinGW ABI: zig's msvc targets ship no headers). `ApplyFunctionSignatureCmd` computes the stack purge for 32-bit stack conventions. All exact; C 34/34, 33/33. Not ported: AoutHeader (linked COFF images), ARM/AArch64/PPC COFF handlers, CoffArchive; no MSVC-built object. |
| M | 3cab243d3 | MIPS64 n64 LE: `funcs-mips64-O2`, `shapes-mips64-O2`, `shapes-mips64-O2.o` (zig gnuabi64). Packed ET_REL relocations (`MIPS_Elf64Relocation`, up to three types per entry), `processMipsOptions`, `flowISA` mask (sign-extended, was truncating 64-bit targets on all MIPS), data-organized `ulong` in jump tables, `<aggressivetrim signext>` decoded. All exact; C 10/10, 39/39, 35/35. No big-endian MIPS64 fixture. |

Combined C: every fixture exact.
Suite: 39,854 passed / 0 failed / 13 ignored; pushed 3cab243d3.

## Round 11 (2026-12-22, on the user's "continue"): LoongArch64, big-endian 64-bit, SPARC64, SQLite

| task | merge | result |
|---|---|---|
| L | 3937ec6ce | LoongArch64 (`EM_LOONGARCH`, 258): `language_for` arms, `got_markup/loongarch.rs` (relocation handler), `ProcessorFlavor::Loongarch` (LoongsonAnalyzer). `funcs/shapes-loongarch64-O2` and `.o` fixtures; all exact; C 12/12, 44/44, 78/78. 32-bit and lp64f variants untested; the parity-report test prints, no pins. |
| B | ac714f165 | Big-endian 64-bit: MIPS64 BE and PPC64 BE ELFv1 (`.opd` function descriptors in `power_pc64_elf_extension.rs`, `PowerPC:BE:64:A2ALT`), `ProcessorFlavor::PowerPc` with `constant_propagation_context_evaluator/ppc.rs`. All exact; C 10/39/35 and 78/137/36. `PowerPC64_ElfExtension` manifest row set back to TODO: the `_ELFv1_PPC64_FN_DESCR_TYPE_` equate is not recorded (no equate table yet). |
| K | c14dd9744 | SPARC V9 64-bit: `sparc:BE:64:default`, `got_markup/sparc.rs` (SPARC64_ElfRelocationHandler, JMP_SLOT PLT stubs), SparcAnalyzer (o7 call/return), SparcEarlyAddressAnalyzer, `ListingStore::set_fall_through`; stack variables may not span offset 0. All exact; C 478/506/79. 32-bit SPARC not wired; PC10/PC22 `.o` failures have no stock relocation golden. |
| S | 1b5c3a1d6 | SQLite amalgamation `sqlite-O2` (1401 functions): analysis exact, C 1309/1310 (`sqlite3_test_control` differs; lead: Merge `mergeAddrTied`/`mergeIndirect` on a global's phi). `ActionControl::check_rule` reads the clock every 1024th call (the 144-way switch of `sqlite3VdbeExec` timed out); functions keep the label's namespace; `GHIDRA_RS_DECOMPILE_TIMEOUT_SCALE`. Debug test checks a 167-function subset (~16 min), release all 1310. |
| fix | 89fc1216b | Merge artifact: the default-registry priority test lacked the PowerPC and Sparc analyzers (priorities checked against 12.2 Java: Sparc 501 and 300). |

First full suite: 39,889 passed / 1 failed (that test). Re-run on 89fc1216b: 23 binaries, 39,890 passed / 0 failed / 13 ignored; pushed 89fc1216b.

## Round 12 (2026-12-22, on the user's "continue"): SQLite AArch64, data symbols

| task | merge | result |
|---|---|---|
| W1 | 3f89698b0 | LoongArch parity-report test now pins its gaps instead of printing. |
| W2 | 29741e237 | 32-bit SPARC `shapes-sparc-O2.o` with `apply_sparc32_relocation`. |
| R | 87f387c8f | PPC `switches.c` fixtures; measured that `recoverSwitches` is a no-op there. |
| A | df96c19ba | `sqlite-aarch64-O2` with `tests/sqlite_aarch64_fixture.rs`; ambiguous struct names get a category-path id (`composite_id`). |
| T | 31fa20cd5 | `build_program_symbol` marks `SymbolBody::Data` symbols isolated (`set_isolated`): sqlite x86-64 C 1310/1310. The AArch64 C list was then tightened to empty. |

Suite: 24 binaries, 39,900 passed / 0 failed / 13 ignored (a first run stopped after 8 binaries with exit 144 and no failure; re-run green). Pushed 622fc0ce4 after round 13's first merges.

The user then set the priority (2026-12-22): ARM and x86 and their executable, library and object formats first; then the app's
features; other architectures (SPARC included) last.

## Round 13 (2026-12-22): archives, Mach-O, DWARF -g, Windows on ARM

| task | merge | result |
|---|---|---|
| AR | 4bb03a184 | `.a`/`.lib` import (`archive_import.rs`): `CoffArchiveHeader`, first/second linker and long-names members; per-member `import_{elf,pe,coff,macho}_bytes`; `gen_archive_golden.sh` with `ExportProgramInfo.java`. |
| MO | c97e9a823 | Mach-O `.o`, dylib and universal (`fat_header.rs`), header overlay, binding relocations, `classes-x86_64-O2`. |
| DW | 597776c8c | Ten DWARF `-g` fixtures: array stack-variable types, tail-padding members, plate comments, `relayout_stack_parameters`. |
| WA | 7b28ca127 | Windows on ARM PE/COFF: AArch64/ARM COFF relocation handlers, `ImageRuntimeFunctionEntries_ARM`, ArmSymbolAnalyzer. |
| fix | 3718a738b | Merge artifact: restored the `fi` lost from `elf/build.sh`. |

Suite: 25 binaries, 39,979 passed / 0 failed / 13 ignored; pushed b34c8df69.

## Round 14 (2026-12-22): stack parameters, PDB, ARM32/i386, DWARF type identity, Thumb

| task | merge | result |
|---|---|---|
| X7 | b38b87f9f | 64-bit stack parameters through `ParamListStandard.assignMap` in `ApplyFunctionSignatureCmd`; `stackargs.c` fixtures (ELF x4, PE dll x2). |
| PD | 0c48aa2ee | PDB reader (`format/pdb2/pdbreader`), applicator (`app/util/pdb/pdbapplicator`), `PdbUniversalAnalyzer`; `shapes-pdb-{O2,x86-O2,arm64-O2}.exe` with `.pdb`. `ProgramDB.executable_path` is in memory only (no schema change). x86-64 and AArch64 exact. |
| A32 | a0711aaad | ARM32, Thumb-2 and i386 ELF (13 fixtures): DWARF base-address fixup, disassembler flow queueing. |
| DP | 5d2d4b951 | DWARF type identity: DataTypeGraphComparator (`Lockstep`), named-type conflict resolution; classes-O0-g C 183/183. |
| TB | c87b49165 | Thumb switch tables: pseudo-disassembly in the function entry's context; external entry points count as data references. funcs/shapes-armt exe exact. |
| pins | a82aa4e88 | classes-i386-O2 frames 16 -> 8, signatures 6 -> 1 after DP. |

Suite: 25 binaries, 40,020 passed / 0 failed / 13 ignored; pushed a82aa4e88.

## Round 15 (2026-12-23, on the user's "continue"): open any file, PDB phase 2, SQLite PE, ARM/i386 leftovers

| task | merge | result |
|---|---|---|
| OF | 68406a1d7 | `import_file`/`import_file_bytes` pick the loader from the bytes (ELF, PE, COFF, Mach-O, fat, archives); `ghidra-qt --open` and the demo tool use it. |
| DC | 7ee65134f | `FuncProto::set_custom_storage_sized` (AArch64 float parameters), variadic custom-storage flag; DWARF C pins narrowed to AArch64 `log_value` and i386-O2 `main`. |
| I3 | 93acc91e6 | GNU i386 `__thiscall` `this` on the stack, default convention for convention-less x86 functions, typedef length follows its target (PE x86 purge). classes-i386-O2 frames 8 -> 0; shapes-pdb-x86 exact. |
| SQ | 50998054a | `sqlite-O2.exe` (1882 functions): analysis exact except 1 frame; C 1811/1813. Recovered prototypes with unique-space return storage are not committed (`checkStorage`); `AcyclicCallGraphBuilder` follows Java `HashSet<Address>` order. |
| PX | ae680bb4b | PDB GUID/age check, `LF_MFUNCTION` `__thiscall`, class namespaces (`defineClasses`), padding components, `<NoType>` as `undefined1`, `thisbeforeretpointer`. `classes-pdb-O2.exe`: frames 601 -> 0, signatures 603 -> 11; shapes PDB C 529/534, 470/545, 606/640; classes C 723/915. |
| AL | 083767698, 8b655a31e | Found-code disassembly scheduled at REFERENCE_ANALYSIS.after().after() (AArch64 PE stub exact); signature application reports PARAMETERS_CHANGED (armt dll exact); address-table threshold skips overlay blocks (features-arm data exact). classes-arm-O2 unchanged. |

Found: the four `/bin/ls` tests in `ghidra-qt/tests/smoke.rs` time out on this box (its `/bin/ls` is the 11.8 MB uutils
binary; a debug `--open` was still analyzing after 10 minutes). They skipped on Windows; red since the move, also on a82aa4e88.

The Round 15 full suite (7b533c12c) was red on two things, so it was not pushed: the default-analyzer list test (fixed in
6d41ef163) and `sqlite_pe_fixture` in debug (fixed by DB in Round 16).

## Round 16 (2026-12-23, on the user's "continue"): speed, PDB C, residue, Milestone 2 U4a

The Milestone 2 UI design (`specs/2026-12-23-qt6-ui-milestone2-design.md`) and the U4a plan
(`plans/2026-12-23-qt6-ui-u4a-decompiler-window.md`) were approved by the user; U4a ran alongside.

| task | merge | result |
|---|---|---|
| DB | 8b4ff53ad | The decompile timeout is also a work limit (`timeout_secs * 1,250,000` action checks in `ActionControl`), so a debug build no longer times out where release does not. sqlite_pe passes in both. |
| U4a-1 | 285ecb472 | `ClangMarkup`, `DecompileResults::get_c_code_markup` (`get_c_code` printed from it, 0 diffs on 4 fixtures), `ThemeColorResolver`, `WebColors`. |
| PF | 9574ef54e | Parameter ID in parallel in dependency order, switch analysis in batches of 64, stack analysis honors Max Threads; `sqlite-O2.exe` analysis 545 s -> 236 s. Ignored timing harness `tests/analysis_timing.rs`. |
| FR | 0f028ebe2 | PDB C: float10 hidden return storage, enum signedness, category-path composites. shapes PDB C 534/534, 545/545, 640/640. |
| CM | 0b0776998 | `DefaultCompositeMember`, `PdbBitField`, `ClassFieldAttributes` (DONE). classes-pdb C 723 -> 874/915. |
| U4a-2 | faee30e64 | `DecompilerText` links, `DecompilerController` worker, text-link routing in `UiSession`, listing location listener. |
| XR | a69edeb59 | Repair keeps entry points, propagator uses flow references, switch candidates smallest body first, ARM explicit-convention stack params. sqlite AArch64 and PE frames exact. |
| U4a-3 | 558333055 | Preemptive decompile cancel, Qt `RustTextView`, hidden CLI `--dump-text`/`--click-text`/`--wait-tasks`. |
| DR | fdd934a74 | DWARF `char[N]` format strings, float-extension joins persist across a session; all -g C pins exact; sqlite-O2.exe C differs in 1 function. |
| QS | 9f9594dcf | Smoke tests use `funcs-O0-pie` instead of `/bin/ls`; FID library validation 15 s -> 131 ms. |

Suite: 27 binaries, 40,114 passed / 0 failed / 14 ignored; ghidra-qt 59 passed / 0 failed; pushed 9f9594dcf.

## Round 17 (2026-12-24, on the user's "yes, proceed"): Milestone 2 U4b, PDB classes, speed, residue, deterministic limits

The user passed the U4a review gate. U4b plan: `plans/2026-12-24-qt6-ui-u4b-functions-symbols.md`.

| task | merge | result |
|---|---|---|
| U4b-1 | 0fa28631c | Functions window and live Symbol Table (Ctrl+T), Java 12.2 columns. Functions matches stock on every row (sqlite-O2.exe 1882/1882, classes-O2 77/77); Symbol Table counts match on sqlite (4750). funcs-O2: 17/66 rows have a Ref Count one short (an analysis gap, pinned). `ExportSymbols.java` and `gen_symbols_golden.sh` write the goldens. |
| CM2 | 765a18920 | PDB DEFAULT conflict handler, pmf/pdm member pointers, StubPtr, `ms_type_emit.rs`. classes-pdb signatures 11 -> 0, data 4 -> 2, C 874 -> 907. |
| PF2 | 85307b66b | Cached action class sets, critical-path scheduling, Arc pcode, `util/fast_hash.rs`: 2-4% faster. Its report: 60 s on `sqlite-O2.exe` needs a redesign (taken to the user). |
| U4b-2 | merge on coord/r17 | Symbol Tree (Imports, Exports, Functions, Labels, Classes, Namespaces) with `organize`, Group Threshold 200; `TaskKind`. The merge made the tree follow the listing cursor in the app too, not only in tests (`LocationNotifier` node followers). |
| FR2 | 11f20c886 | PE C residue: shapes PDB x64 534/534, x86 545/545, arm64 640/640 with must-match lists; ulong128 alignment 16. classes-pdb C (915, 909, 909). 1400b9bf0 still open. |
| XR2 | e64fb1c08 | Parameter references from the signature's storage (`parameter_storage.rs`); custom-storage return falls back to the convention's register. classes-arm and classes-i386 pins [0;6]; classes-i386-O2-g DWARF (0,0). |
| TD | 60f51dbe9 | `GHIDRA_RS_DECOMPILE_WORK_LIMIT_ONLY` / `deterministic_decompile_limits()`: stock-comparison tests stop decompiles by work only, so machine load cannot change their results (the MIPS and sqlite failures under load). |
| fix | 2da2c6f90 | Qt provider-count tests count the seven merged providers. |

Suite: 29 binaries, 40,173 passed / 0 failed / 14 ignored; ghidra-qt 59 passed / 0 failed (after 2da2c6f90); pushed 2da2c6f90.
