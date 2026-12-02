# Slice 5 (2026-12-02 07:30 – 15:30 EST): the decompiler in analysis, and C output

**Goal.** Make the ported decompiler do work the user can see: run it during auto-analysis
(switch tables, parameter/calling-convention ID), and start printing C.

**Process.** As in slices 1–4: Opus plans and reviews; each task is one Sonnet subagent in its
own worktree on `port/s5-<id>-<slug>` cut from `origin/main`; Opus reviews against the C++/Java
source, merges into `main`, runs the full suite (`bash scripts/test_windows.sh --workspace
--exclude ghidra-qt -j 4 --no-fail-fast` while agents build), pushes. At most 4 concurrent agent
builds. Clear each worktree's `target/` once its branch merges. Shape decisions in
`docs/decompiler-shapes.md` before the code. No `todo!`/`unimplemented!`/placeholder bodies, no
`TODO` comments: leave an unported method out and report it.

## Starting point (main @ ef0dce0e)

The decompiler core runs end to end in-process (`run_root` over a `Funcdata`), driven by tests
with an empty internal scope and a golden-backed `FlowFunctions`. `ScopeGhidra`
(`database/program_scope.rs`) exists and reads a `ProgramDB` through `DecompilerProgram`, but no
driver uses it. Java's `DecompInterface`/`DecompileResults`/`DecompileOptions` are TODO; the Java
model side (`HighFunction` trait, `JumpTable`, `HighFunctionDBUtil`) is ported.

## Round 1 (parallel, disjoint)

- **E1 · in-process DecompInterface** — `ghidra.app.decompiler.DecompInterface` /
  `DecompileResults` / `DecompileOptions` as an in-process driver (no pipe protocol: the
  architecture is built directly over `ProgramDbDecompilerProgram`). Program-backed global scope,
  `FlowFunctions` over the program's functions, the function's own prototype from the program.
  Results expose what the analyzers need (jump tables as `program::model::pcode::JumpTable`,
  recovered prototype: params with storage/type, return). → `app/decompiler/`.
- **P1 · PrintLanguage + PrintC expressions** — `printlanguage.cc/.hh` and the expression half
  of `printc.cc` (op printing, varnode/constant/type tokens, casts) over C1's `Emit`.
  → `core/print/`.
- **S1 · double.cc** — `SplitVarnode` and the `RuleDouble*`/`RuleSplitCopy`… precision rules,
  registered like batches a–f. → `core/rules/` (new `double/` module).
- **N1 · input sizes** — parameter storage matches stock: `RDI:8` vs `EDI:4` and the like on the
  ELF decompiler golden (`funcs-O0.ghidra-decompiler.tsv` `param_storage`). Diagnose the missing
  narrowing (ParamActive/trial sizing, `ActionInputPrototype`, `ancestorRealistic`…) and port it.

## Round 2

- **A1 · DecompilerSwitchAnalyzer** (after E1) — `DecompilerSwitchAnalyzer` +
  `DecompilerSwitchAnalysisCmd` in `default_analyzers`; unpin the switch gaps in
  `ghidra-ui-model/src/program_import.rs` (PE O0/O2 bodies/frames/data, Mach-O `_classify`,
  ARM thumb).
- **A2 · Parameter / calling-convention ID** (after E1, N1) — `DecompilerParameterIdCmd`,
  `DecompilerFunctionAnalyzer`, `DecompilerCallConventionAnalyzer`(+parallel cmd) with Java's
  default enablement; compare against signature goldens.
- **P2 · PrintC statements** (after P1) — blocks, declarations, `docFunction`; datatest
  `stringmatch` checks pass where the rules exist.

## Progress

(updated as tasks merge)

- N1 merged (abd50338): parameter storage measured against the stock decompiler golden — 12/14 agree
  already; remaining `_init` (locked signature) and `_start` (processEntry). No core change needed.
- S1 merged (4aebb2a9): `double.cc` — SplitVarnode, all forms, RuleDoubleIn/Out/Load/Store.
- E1 merged (56568f2a): in-process `DecompInterface`/`DecompileOptions`/`DecompileResults` over a
  `ProgramDB` — program-backed callees and own prototype; PE O0 switches 35/35 through it.
- P1 (725c459f) + R2 (c1f396c4): PrintLanguage + PrintC expressions; RuleOrPredicate, string/array
  sequences (RuleStringCopy/Store). RuleTransformCpool left out (no constant pool).
- X1 merged (260d9ec8, + 25d835ee): decompile root over every datatest architecture (now 178/178 on 11
  archs), ActionParamDouble join branch, Architecture options as fields + OptionDatabase.
- A1 merged (facb4344): DecompilerSwitchAnalyzer in default analysis — PE O0/O2 functions, calls and
  references identical to stock; Mach-O and thumb switch gaps closed.
- G1 merged: real global ranges + fetch-on-miss scope; ActionLateDoNothing re-checks each removal.
- P2 merged (ef97fdb3): PrintC blocks/declarations/comments; C text from `DecompileResults`.
- B1 merged: `bitfield.cc` complete.
- H1 merged: datatest script commands (C declaration parser, map/option/override …) in one harness.
- A2 merged (95627e79): Parameter ID + Call Convention ID analyzers; PE 453/503 signatures committed,
  `param_5` gaps closed, ELF/DWARF/AArch64 convention pins closed.
- S2 + T1 merged (20a3e379): PreferSplitManager (AArch64 q registers etc.); program type names and
  types in the decompiler, stock C golden for ELF funcs-O0 (10/14 functions identical).
- checkArrayDeref spacebase fix: every datatest function prints; stringmatches 493/571.

## Final (14:30 EST)

The decompiler runs inside auto-analysis: switch recovery (default on), Call Convention ID (default
on), Parameter ID (Java's PE <2 MiB default). Every pinned switch gap in `program_import.rs` closed;
PE default analysis matches stock exactly on functions/calls/references. C output: 493/571 C++
datatest stringmatches; 10/14 ELF funcs-O0 functions byte-identical to stock Ghidra 12.2.

Next (slice 6) candidates:
1. Remaining C-output differences vs stock: library prototypes on imports (`printf`, `exit` — the
   data type archives), program stack-variable symbols in the local scope, ELF GOT pointer names
   (`PTR___gmon_start___…`), `_start`'s third stack parameter.
2. The 50 PE functions Parameter ID leaves alone: `in_XMM*`/`in_RCX` inputs the core does not recover
   as parameters (float parameter recovery).
3. Program-side data type store so signatures with named structs/typedefs by value reach the
   decompiler; `<data_organization>`/`<enum>` decoding in Architecture.
4. Datatests still short: `option inline` (flow inlining, D15b), `union_datatype`, `stackstring`/
   `heapstring` stringmatches, `pointerrel`, `revisit` (`print raw` format).
5. Speed: Parameter ID adds ~2 min per PE import (debug build); switch analysis ~17 s.

For review:
- G1's `ActionLateDoNothing` re-checks each removal before removing (C++ checks all, then removes);
  identical when no listed blocks interact. Fixes PE 0x14000da20 with the real global ranges.
- Partly ported analyzer classes stay TODO in the manifest (switch analyzer/cmd/configurer,
  AddLabelCmd, Parameter ID cmd/analyzer, Call Convention ID analyzer/cmd).
- `DecompInterface` prints C only when `toggle_c_code(true)` (Java's default is on).
- `docs/decompiler-shapes.md` had been duplicated by "keep both" merges of whole-file line-ending
  conflicts (up to 5 copies); rebuilt at the A2 merge with one copy per section.
- One flaky debug-plugin test (`default_transaction_coalescer`, real 40–60 ms sleeps) failed once
  under load and passed on rerun.
