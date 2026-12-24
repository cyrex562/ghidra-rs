# Qt6 UI — U4a Decompiler Window Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Decompiler dock shows the syntax-colored C of the function at the current location, decompiled
in the background, and its tokens navigate the listing as in Ghidra's `DecompilerProvider`.

**Architecture:** The decompiler core already emits markup (`decompiler/core/print/emit_markup.rs`). Port
Java's `ClangMarkup` to decode it into a `ClangTokenGroup`, and print lines with the existing
`PrettyPrinter`. A `DecompilerWindow` model in `ghidra-ui-model` turns lines of tokens into `StyledRun`s
(theme color ids, address links). A controller follows `LocationChanged`, decompiles on a background
thread with cancel, and swaps the text. The Qt text view learns colors, link clicks and in-place refresh.

**Tech Stack:** Rust (`ghidra-rs`, `ghidra-ui-model`), C++17/Qt6 Widgets (`ghidra-qt`), `cxx` bridge.

**Spec:** `docs/superpowers/specs/2026-12-23-qt6-ui-milestone2-design.md` (Milestone 2, sections 2–4 and 7),
on top of `docs/superpowers/specs/2026-10-01-qt6-ui-design.md`.

## Global Constraints

- No new `ViewKind`. The Decompiler stays `ProviderViewKind::Text`.
- `ghidra-rs` and `ghidra-ui-model` never depend on Qt. C++ in `ghidra-qt/` holds no domain logic.
- Every existing C parity test stays byte-identical. `cargo test --release -p ghidra-ui-model --test decompiler_c_output`
  passes with no floor or pin change.
- Reference is the Ghidra 12.2 release Java (`tools/ghidra-dist/ghidra_12.2_PUBLIC/**/lib/*-src.zip`):
  `ghidra.app.decompiler.ClangMarkup`, `ClangToken` and subclasses, `PrettyPrinter`, `DecompileOptions`,
  `ghidra.app.plugin.core.decompile.DecompilerProvider`, `DecompilerController`, `DecompilerManager`,
  `component.DecompilerPanel`.
- Colors come from theme ids in `Ghidra/Features/Decompiler/data/decompiler.theme.properties`
  (`color.fg.decompiler.keyword`, `.comment`, `.type`, `.variable`, `.constant`, `.parameter`, `.global`,
  `.special`, `.error`, `.external.function`, plus the function-name id `DecompileOptions` uses). Each
  syntax constant in `ghidra-rs/src/app/decompiler/clang_token.rs` (`KEYWORD_COLOR` .. `SPECIAL_COLOR`)
  maps to the id `DecompileOptions` gives it.
- Single click on a token moves the current location to the token's address. Double click on a function
  name goes to that function. This is Ghidra's behavior; anything else is a UX deviation that parks.
- No stubs, placeholders or TODOs. Never delete files. `PORT_MANIFEST.tsv` rows flip to DONE only per
  AGENTS.md's Definition of DONE (`ClangMarkup`, and `PrettyPrinter` if not already DONE).

## Review Focus

1. **The cursor is outside any function** (data, undefined bytes, a gap). Ghidra shows "No Function" and
   does not decompile. Test in Task 4.
2. **The cursor moves fast across functions** (holding Down through a call-dense area). Only the last
   function's C may appear, and stale decompiles are cancelled, not queued. Test in Task 4.
3. **A decompile fails or times out.** The window shows the decompiler's error message in
   `color.fg.decompiler.error`, and the app stays responsive. Test in Task 4.
4. **Huge functions** (sqlite's `sqlite3VdbeExec`, thousands of lines). The text model hands out lines on
   demand and does not rebuild per paint. Test in Task 3 (line access is O(1) after the build).
5. **A program edit while showing a function** (rename a label in the listing). `DomainChanged` triggers
   a re-decompile of the same function, and the scroll position is kept. Test in Task 4.

---

### Task 1: Decompiler markup to a token tree (ghidra-rs)

**Files:**
- Create: `ghidra-rs/src/app/decompiler/clang_markup.rs` (port of `ClangMarkup.java`)
- Modify: `ghidra-rs/src/app/decompiler/decomp_interface.rs`, `decompile_results.rs`, `mod.rs`
- Modify: the `ClangToken` subclasses in `ghidra-rs/src/app/decompiler/` as needed (func name, variable,
  label, op, syntax, comment, break, type, field tokens), so that each one carries its syntax type, its
  min/max address, and, for a function-name token, the called function's entry
- Test: unit tests in `clang_markup.rs`; integration test `ghidra-ui-model/tests/decompiler_c_output.rs`

**Interfaces:**
- Produces: `DecompileResults::get_c_code_markup(&self) -> Option<&ClangTokenGroup>` (Java `getCCodeMarkup`),
  `PrettyPrinter::new(function, markup: &ClangTokenGroup, transformer)` lines via `get_lines()`, and
  `ClangToken::syntax_type(&self) -> i32`, `ClangToken::min_address(&self) -> Option<Address>`, and
  `ClangFuncNameToken::callee_entry(&self) -> Option<Address>`.

- [ ] **Step 1: Write the failing parity test** in `decompiler_c_output.rs`:
  `the_markup_prints_the_same_c_as_the_text_path`. It decompiles every golden function of `elf/funcs-O2`,
  `pe/shapes-O2.exe`, `elf/classes-arm64-O2` and `elf/shapes-armt-O2`, prints the markup with
  `PrettyPrinter`, and asserts that it equals `get_c_code()` byte for byte, with the function name in the
  message.
- [ ] **Step 2: Run it.** `cargo test --release -p ghidra-ui-model --test decompiler_c_output the_markup` fails:
  `get_c_code_markup` is not defined.
- [ ] **Step 3: Implement.** When C is on, `DecompInterface` prints the function through `EmitMarkup`, and
  `ClangMarkup::build_clang_tree(bytes, high_function) -> ClangTokenGroup` decodes the bytes in the
  encoding `EmitMarkup` writes. The Java decoder is the reference for elements and attributes. Then make
  `get_c_code` the `PrettyPrinter` text of that markup, which is how Java does it, so only one print runs.
  If any golden function then differs, keep both prints, list the differing functions in the commit
  message, and stop to report. Do not change `PrintC`.
- [ ] **Step 4: Run** the new test, the full `decompiler_c_output` and `cargo test --release -p ghidra-rs --lib decompiler`.
  All pass, with no floor changes.
- [ ] **Step 5: Unit tests** in `clang_markup.rs`: a function with a call gives a `ClangFuncNameToken` whose
  `callee_entry` is the callee, a local's token has the variable syntax type, and a comment token has
  `COMMENT_COLOR`. Flip `ClangMarkup` to DONE in `PORT_MANIFEST.tsv`, then commit.

### Task 2: Theme colors for color ids (ghidra-rs, ghidra-ui-model)

**Files:**
- Create: `ghidra-rs/src/generic/theme/theme_color_resolver.rs` (beside `theme_icon_resolver.rs`, the same loading)
- Modify: `ghidra-ui-model/src/theme.rs` (a `ThemedColors` next to `ThemedIcons`, following the current `UiTheme`)

**Interfaces:**
- Produces: `ThemeColorResolver::load(theme_files: &[PathBuf], variant: ThemeVariant) -> io::Result<Self>`,
  `ThemeColorResolver::resolve(&self, id: &str) -> Option<(u8, u8, u8)>` (follows `color.palette.*`
  indirection), and `ThemedColors::rgb(&self, id: &str) -> Option<(u8, u8, u8)>`.

- [ ] **Step 1: Tests.** `color.fg.decompiler.keyword` resolves to the light theme's `color.palette.blue`, and the
  dark variant gives that palette entry's dark value. An unknown id gives `None`. A cycle in the indirection
  gives `None` with an error recorded, not a hang.
- [ ] **Step 2: Implement** with `GThemeValueMap` and `ColorValue`. Read the dist's `*.theme.properties`
  files that `ThemedIcons` already finds.
- [ ] **Step 3: Run** `cargo test -p ghidra-rs --lib theme` and `cargo test -p ghidra-ui-model --lib theme`.
  Both pass. Commit.

### Task 3: The Decompiler text model (ghidra-ui-model)

**Files:**
- Create: `ghidra-ui-model/src/decompiler_window.rs`
- Modify: `ghidra-ui-model/src/lib.rs`

**Interfaces:**
- Consumes: Task 1's `PrettyPrinter` lines, `syntax_type`, `min_address`, `callee_entry`.
- Produces: `DecompilerText` implementing `TextModel`; `DecompilerText::from_results(&DecompileResults) -> Self`;
  `DecompilerText::message(text: &str, error: bool) -> Self`. Each run's link is `addr:<hex>` (the token's
  min address) and `goto:<hex>` for a function name with a callee entry. Indentation is a plain run.

- [ ] **Step 1: Golden test** `the_decompiler_window_shows_stocks_c`. For every function that
  `decompiler_c_output`'s floors call exact on `elf/funcs-O2`, it joins each line's run texts, then the
  lines with `\n`, and asserts equality with the `.ghidra-c` golden (same trimming as that test).
- [ ] **Step 2: Style test.** On `funcs-O2`'s `main`: the `return` keyword run has `color.fg.decompiler.keyword`,
  a call's function-name run has a `goto:` link to the callee's entry, and every run with an address has an
  `addr:` link.
- [ ] **Step 3: Implement.** Build the lines once, in `from_results`. `line()` then clones one line's runs.
- [ ] **Step 4: Run** `cargo test --release -p ghidra-ui-model --lib decompiler_window`. Both tests pass. Commit.

### Task 4: Following the location, decompiling in the background (ghidra-ui-model)

**Files:**
- Modify: `ghidra-ui-model/src/decompiler_window.rs` (the controller), `ghidra-ui-model/src/demo_tool.rs`
  (a live program gets the real Decompiler provider, which replaces the "not ported" line),
  `ghidra-ui-model/src/session.rs` (route link activation)

**Interfaces:**
- Produces: `DecompilerController::handle(program: LiveProgram, events: UiEventQueue) -> DecompilerHandle`,
  `DecompilerController::location_changed(&mut self, address: u64)`, `domain_changed(&mut self)`,
  `link_activated(&mut self, link: &str, double_click: bool)`, and `UiSession::text_link_activated(&mut self,
  pid: ProviderId, link: &str, double_click: bool)`. A single click on `addr:` posts `LocationChanged`. A
  double click on `goto:` goes to that address (the session's go-to path, so Back works).
- Behavior, per Java `DecompilerManager`: one worker at a time, and a newer request cancels the running
  one through its `TaskMonitor`. A finished result replaces the model and posts `ViewChanged(pid)`. Outside a
  function, the text is `No Function`. A failure shows its message with the error color.

- [ ] **Step 1: Tests**, each with a live `funcs-O2` import, waiting on `TaskDone`. Moving to an address in
  `main` gives `main`'s C. An address in `.data` gives `No Function` and starts no task. Three moves in a
  row, A then B then C, show C and cancel at least one of A and B. A decompile that fails (a one-second timeout
  on a large function, or an injected failure through the controller's options) shows the error text.
  After a label rename and `domain_changed()`, the text has the new name.
- [ ] **Step 2: Implement.** Keep one `DecompInterface` per controller, opened once on the program, as Java does.
- [ ] **Step 3: Run** `cargo test -p ghidra-ui-model --lib decompiler_window demo_tool`. All pass. Commit.

### Task 5: The Qt text view: colors, clicks, refresh (ghidra-qt)

**Files:**
- Modify: `ghidra-qt/src/bridge.rs` (`RunInfo` gains `rgb: u32` with a has-color flag; new
  `text_link_activated(pid, link, double_click)`), `ghidra-qt/cpp/views/views.cpp`/`views.h` (the text view
  sets the foreground from `rgb`, keeps anchors un-underlined, handles mouse release and double-click with
  `anchorAt`, and re-reads in place on `ViewChanged`, keeping the scroll position when the first line is
  unchanged), `ghidra-qt/src/cli.rs` (hidden `--dump-text <TITLE>`: print the provider's lines after pending
  tasks finish, like `--dump-listing`)
- Test: `ghidra-qt/tests/smoke.rs`

- [ ] **Step 1: Smoke tests**, on a committed x86-64 ELF fixture, not a host file.
  `decompiler_dock_shows_main` runs `--open <fixture>`, goes to `main` the way
  `go_to_bin_ls_entry_shows_its_decoded_first_instruction` does (`--press G` with `--prompt-answer`), then
  `--dump-text Decompiler`, and checks that the first lines equal the golden C's first lines. `decompiler_click_moves_the_listing` uses the existing
  key/click hooks: a click on a call's function name, then a double click, leaves the status bar location
  at the callee.
- [ ] **Step 2: Implement** the bridge and C++ changes. C++ only forwards clicks and paints. Rust decides
  what a link means.
- [ ] **Step 3: Run** `cargo test -p ghidra-qt` (main checkout, or a worktree with the ADS submodule
  initialized via `git submodule update --init --reference <main>/ghidra-qt/third_party/ads ghidra-qt/third_party/ads`).
  All smoke tests pass. Save an offscreen screenshot of the Decompiler dock on `funcs-O2` `main` under
  `CARGO_TARGET_TMPDIR`, as the U0 plan's review-gate step does, and cite its path in the report. Commit.

### Task 6: Review gate

- [ ] Run the full default suite (`cargo test --workspace --exclude ghidra-qt`) and `cargo test -p ghidra-qt`.
- [ ] Hand the user the screenshot and this checklist. Open `sqlite-O2.exe` in release. Click through 5
  functions and check the C matches stock's Decompiler window, keywords are colored, a double click on a
  call goes to the callee, Back returns, and data shows "No Function".
