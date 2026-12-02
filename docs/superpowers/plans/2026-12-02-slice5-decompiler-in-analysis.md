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
