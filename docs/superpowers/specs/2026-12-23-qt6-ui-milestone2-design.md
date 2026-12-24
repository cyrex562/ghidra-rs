# Qt6 UI for ghidra-rs: Milestone 2 design (the analyst's core loop)

Date: 2026-12-23 · Status: draft for the user's review

Builds on `2026-10-01-qt6-ui-design.md` (Milestone 1). Its architecture, bridge and threading
contract, testing rules, and process (section 8) apply unchanged. This document only scopes what
Milestone 2 adds.

## 1. Intent

Milestone 1 made a real ELF browsable in a docked listing. Since then the analysis side has caught
up: x86-64, i386, AArch64 and ARM32/Thumb in ELF, PE, COFF, Mach-O and static archives import, analyze,
and decompile with per-function parity against stock Ghidra 12.2. The app does not show most of that.
Today the Decompiler pane prints "The decompiler is not ported yet", Symbols is a flat table from the
loader, the Program Tree lists memory blocks, and a program opens only via `--open` on the command line.

Milestone 2 makes the app usable for the analyst's core loop on a real binary: open it, let it
analyze, then move between listing, decompiler, functions, symbols, references, strings and data types,
with every window following the current location as Ghidra's CodeBrowser does.

Out of scope for Milestone 2 (Milestone 3 or later): saving and reopening a project (needs a storage
decision: a schema/data-format change for the user), Function Graph (a new `Custom` widget with a
graph-layout engine), Byte Viewer, memory search, the script console, the assembler and patching,
version tracking, and the debugger.

## 2. Windows and their Ghidra counterparts

Each window is a Rust provider in `ghidra-ui-model` over the live `ProgramDB` (`LiveProgram`), drawn by
one of the existing generic views. **No new `ViewKind`** is needed in Milestone 2.

| Window (Ghidra plugin) | ViewKind | Content | Sub-plan |
|---|---|---|---|
| Decompiler (`DecompilePlugin`, `DecompilerProvider`) | Text | C of the function at the current location, syntax-colored from the decompiler's markup, tokens linked to addresses | U4a |
| Functions (`FunctionWindowPlugin`) | Table | Name, Location, Function Signature, Function Size (12.2 default columns) | U4b |
| Symbol Tree (`SymbolTreePlugin`) | Tree | Imports, Exports, Functions, Labels, Classes, Namespaces | U4b |
| Symbol Table (`SymbolTablePlugin`) | Table | the 12.2 default columns over the live symbol table (replaces the loader-time snapshot) | U4b |
| File > Import File, analysis options (`ImporterPlugin`, `AutoAnalysisPlugin`) | dialog: Form | pick a file, the loader and language that `import_file` detects, then "Analyze?" with the analyzer list and its options; import and analysis run as a background task with progress and cancel | U4c |
| References (`LocationReferencesPlugin`, listing XREF field) | Table, Listing field | "Show References to" for the current location; the listing's XREF field | U4d |
| Defined Strings (`ViewStringsPlugin`) | Table | Location, String Value, String Representation, Data Type | U4d |
| Data Type Manager (`DataTypeManagerPlugin`) | Tree | the program's archive and categories, read-only browse with the type's preview text | U4e |
| Rename / Retype (`RenameVariableTask`, `EditFunctionSignatureDialog`, listing label edit) | dialogs: Form | rename a function, variable or label and retype a variable or function from the listing or decompiler; every window refreshes | U4f |

Columns, menu paths, key bindings and default dock positions follow the 12.2 tool configuration
(`Ghidra/Features/Base/data/...CodeBrowser.tool` and each plugin's actions). Any departure is a UX
deviation, which parks for the user (spec section 8).

## 3. Cross-window rules

1. **One current location.** The listing cursor, a decompiler token click, a table or tree activation,
   and Go To all set the tool's current location (`UiEvent::LocationChanged`). Every provider that
   follows location (Decompiler, Functions selection, Symbol Tree selection) updates from it.
2. **Long work runs off the UI thread.** Import, analysis and decompilation run as tasks
   (`TaskProgress`/`TaskDone`, spec section 3 rule 2). The UI shows progress, and a newer request cancels
   a stale one: moving to another function cancels its pending decompile.
3. **Domain changes refresh.** An edit (rename, retype, disassemble, clear) posts `DomainChanged`, and every
   open provider re-reads its model. A provider that is not visible re-reads when it is shown.
4. **The model is tested without Qt.** Each window's content is checked against stock goldens that
   already exist (`*.ghidra-functions.tsv`, `*.ghidra-decompiler.tsv`, `*.ghidra-c/`, `*.ghidra-data.tsv`),
   in `cargo test --lib`. The Qt side gets offscreen smoke tests only.

## 4. Bridge additions (all within the existing view kinds)

- **Text view:** honour `StyledRun.color_id` (a theme color id resolved by the theme, as the listing does)
  and report a clicked link to Rust (`text_link_activated(pid, link)`). A link names an address
  (`addr:<hex>`), and the session turns it into `LocationChanged`.
- **Text view refresh:** when a provider's text changes (a new function is decompiled), the view re-reads
  it in place. It keeps the scroll position when the function is the same, and goes to the top when it
  changes.
- **Table/Tree:** select the row or node that matches the current location (the existing `location`
  methods supply the reverse mapping).

## 5. Milestone 2 is done when

1. U4a to U4f have landed, each under its own plan in `docs/superpowers/plans/`.
2. An x86-64 PE, an x86-64 ELF, an AArch64 ELF and an ARM32 ELF open through File > Import File,
   analyze in the background with visible progress, and every window in section 2 shows that program.
3. Model-level golden tests pass. They cover the Decompiler window's text (equal to stock's C for every
   function the existing C parity floors call exact), the Functions table (equal to `*.ghidra-functions.tsv`
   on the fixtures), and Defined Strings (equal to the string rows of `*.ghidra-data.tsv`).
4. Location sync works both ways between the listing and each location-following window (smoke-tested
   offscreen).
5. Speed (release build, this machine): `sqlite-O2.exe` imports and analyzes in under 60 s, and the
   Decompiler window shows a function within 2 s of the cursor reaching it. The 60 s budget assumes the
   round-16 PF speed work. If PF shows it is unreachable without a larger redesign, that comes back to
   the user, and the budget is not quietly raised.
6. The human review gate passes: offscreen screenshots of each window on `sqlite-O2.exe`, plus a manual
   demo checklist.

## 6. Order and dependencies

U4a (Decompiler) first. It carries the bridge work in section 4 (Text color and links) that later windows
reuse. U4b and U4c can run in parallel after it. U4d and U4e follow U4b's location-sync plumbing. U4f
comes last, because it needs every window's refresh path. At most two UI agents run at a time (spec
section 8).

## 7. Risks

- **The decompiler's markup path is new in this port.** Today `DecompInterface` prints C text straight
  from `PrintC` and never builds Java's `ClangTokenGroup`. U4a's first task makes the token tree and
  proves that printing it gives byte-identical text to today's `get_c_code` on every golden function.
  Without that proof, the window would show C that differs from the C the parity tests check.
- **Analysis time.** Until PF lands, opening a large binary is slow. U4c's progress and cancel make that
  bearable, but they do not fix it.
- **Location semantics.** Ghidra's `ProgramLocation` has many subclasses (address, function signature
  field, variable, decompiler token). Milestone 2 uses addresses only. A token without an address (a
  local variable name) does not navigate. Highlighting all uses of a variable (middle-click in Ghidra)
  is a follow-up to U4a, not part of it.
