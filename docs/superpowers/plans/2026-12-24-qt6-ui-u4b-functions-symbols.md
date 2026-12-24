# Qt6 UI — U4b Functions, Symbol Table and Symbol Tree Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Functions window, the Symbol Table and the Symbol Tree show the live program as Ghidra 12.2's
`FunctionWindowPlugin`, `SymbolTablePlugin` and `SymbolTreePlugin` do, refresh on edits, and follow and set the
current location.

**Architecture:** Each window is a Rust model in `ghidra-ui-model` over `LiveProgram` (`Arc<ProgramDB>`): two
`TableModel`s and one `TreeModel`. Each model reads a snapshot (a `Vec` of rows or nodes) built from the
program, off the UI thread when it is large, and rebuilds it on `DomainChanged`. Location sync uses the
`location` methods the traits already have, plus a "select the row/node for this address" call the session
makes on `LocationChanged`.

**Tech Stack:** Rust (`ghidra-rs`, `ghidra-ui-model`), C++17/Qt6 Widgets (`ghidra-qt`), `cxx` bridge.

**Spec:** `docs/superpowers/specs/2026-12-23-qt6-ui-milestone2-design.md` (sections 2, 3, 4 and 5), on top of
`docs/superpowers/specs/2026-10-01-qt6-ui-design.md`.

## Global Constraints

- No new `ViewKind`. Functions and Symbol Table are `ProviderViewKind::Table`; Symbol Tree is `ProviderViewKind::Tree`.
- `ghidra-rs` and `ghidra-ui-model` never depend on Qt. C++ in `ghidra-qt/` holds no domain logic.
- Reference: Ghidra 12.2 release Java in `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Base/lib/Base-src.zip`:
  `ghidra/app/plugin/core/functionwindow/*`, `ghidra/app/plugin/core/symtable/*`,
  `ghidra/app/plugin/core/symboltree/**`, and the column classes they name (`ghidra/util/table/field/*`).
- Provider names, as Java: `"Functions Window"` (title "Functions"), `"Symbol Table"`, `"Symbol Tree"`.
  The existing provider named `"Symbols"` becomes `"Symbol Table"`.
- Visible columns, in order, as 12.2:
  - Functions: `Name`, `Location`, `Function Signature`, `Function Size` (`FunctionTableModel`).
    Default sort: `Location` ascending (`addVisibleColumn(..., 1, true)`).
  - Symbol Table: `Name`, `Location`, `Type`, `Namespace`, `Source`, `Reference Count`, `Offcut Ref Count`
    (`AbstractSymbolTableModel`). Default sort: `Location` ascending. Each column's text is what its Java column
    class returns; read the class, do not guess.
  - Hidden columns are not added in U4b (the table view has no column chooser yet).
- Symbol Tree top-level categories in order: `Imports`, `Exports`, `Functions`, `Labels`, `Classes`, `Namespaces`
  (`SymbolTreeRootNode`). Large categories group by name prefix as `OrganizationNode.organize` does
  (group threshold from `SymbolTreeProvider`/`SymbolCategoryNode`, `MAX_SAME_NAME = 10` with a `MoreNode`).
- Key binding: Ctrl+T shows the Symbol Table (`SymbolProvider`). Each provider gets a `Window` menu entry as
  Java's docking window manager makes for a provider with an icon. Default visibility: Symbol Tree shown (Left);
  Functions and Symbol Table hidden until opened from the Window menu. Anything else is a UX deviation and parks.
- Row text must match stock: the Functions table's Name/Location/Signature/Size are checked against the
  `*.ghidra-functions.tsv` and `*.ghidra-signatures.tsv` goldens (`prototype` column), exactly.
- No stubs, placeholders or TODOs. Never delete files. `PORT_MANIFEST.tsv` rows flip to DONE only per AGENTS.md's
  Definition of DONE; the Swing provider classes themselves are redesigned, not ported, so they stay TODO unless
  the plan's model is a full port of the class's non-Swing logic (e.g. `OrganizationNode.organize`).

## Review Focus

1. **A huge program** (`sqlite-O2.exe`: 1882 functions, tens of thousands of symbols). Opening a window, sorting
   and filtering do not stall the UI thread: the snapshot builds once per change, a sort is O(n log n) over it,
   and `cell` is O(1). Test in Task 1 and Task 2 (time a sort of the sqlite-O2.exe snapshot under 1 s in release).
2. **An edit while the window is open** (rename a function from the listing's Edit Label). The row's Name changes,
   the selection stays on that row, and the sort order is reapplied. Test in Task 1.
3. **A location with no row** (the cursor on data, or between functions). Functions selects the function
   *containing* the address (`getFunctionContaining`), else nothing; the selection is cleared, not left stale.
   Test in Task 1.
4. **Many symbols with the same name** (`switchD`/`caseD_*` labels, `FUN_` thunks). The tree groups them with a
   `MoreNode` past 10, and activating a node in a group navigates to that symbol. Test in Task 3.
5. **No program** (the demo session). Each window shows its empty Java state (no rows, the tree's root with the
   six empty categories) and nothing panics. Test in Task 3.

---

### Task 1: Functions window (ghidra-ui-model)

**Files:**
- Create: `ghidra-ui-model/src/function_window.rs`
- Modify: `ghidra-ui-model/src/lib.rs`, `ghidra-ui-model/src/demo_tool.rs`, `ghidra-ui-model/src/session.rs`
- Test: unit tests in `function_window.rs`; golden test `ghidra-ui-model/tests/function_window_golden.rs`

**Interfaces:**
- Produces: `pub struct FunctionTable` implementing `TableModel`;
  `pub fn FunctionTable::new(live: &LiveProgram) -> FunctionTable`;
  `pub fn FunctionTable::refresh(&mut self, live: &LiveProgram)`;
  `pub fn FunctionTable::row_for_address(&self, address: u64) -> Option<usize>` (row of the function containing it).
- Produces (session): `UiSession::set_location_follower(provider: ProviderId, f: Box<dyn Fn(u64) -> Option<usize> + Send>)`
  plus a `UiEvent::SelectRow { provider: u64, row: Option<usize> }` the renderer applies. Task 2 and Task 3 reuse
  both (Task 3 with a node id: `UiEvent::SelectNode { provider: u64, node: Option<u64> }`).

- [ ] **Step 1: Write the failing tests**
  - `functions_table_has_the_12_2_columns`: column names are exactly
    `["Name", "Location", "Function Signature", "Function Size"]`.
  - `functions_table_matches_stock_on_funcs_o2` (lib test on `ghidra-rs/tests/fixtures/elf/funcs-O2`, imported
    with default analysis): every row's (Location, Name, Function Signature, Function Size) equals the golden row
    built from `funcs-O2.ghidra-functions.tsv` (entry, name, body size = number of addresses in `body`) and
    `funcs-O2.ghidra-signatures.tsv` (`prototype`), for the functions the existing pins call exact.
  - `a_location_inside_a_function_selects_its_row` and `a_location_outside_any_function_clears_the_selection`.
  - `renaming_a_function_updates_its_row_and_keeps_the_selection` (through `ListingEditor::rename_label`).
- [ ] **Step 2: Run them to see them fail** — `cargo test -p ghidra-ui-model --lib function_window`.
- [ ] **Step 3: Implement `FunctionTable`.** The signature text is what 12.2's `FunctionSignatureTableColumn`
  renders (read it: it is a prototype string with or without the calling convention; the golden's `prototype`
  column comes from the same call in `scripts/fixtures`' export script: check which). Size is
  `FunctionBodySizeTableColumn` (the body's address count). Rows sort numerically by Location by default;
  `sort` on any column is stable. `set_filter` matches Name (contains, case-insensitive) as the table filter does.
- [ ] **Step 4: Golden test.** `tests/function_window_golden.rs` (release-friendly, under 60 s in release): on
  `sqlite-O2.exe` and `classes-O2` (ELF), the table's rows equal the goldens for every function whose signature the
  fixture's existing signature pins call exact; count the rest and pin that count (measured, exact).
- [ ] **Step 5: Wire it.** In `build_session_for`, add the "Functions Window" provider (Table, hidden, Window menu
  entry), refresh on `DomainChanged`, follow the listing's location (`set_location_follower`), and navigate on
  row activation (the existing `TableModel::location`).
- [ ] **Step 6: Run** `cargo test -p ghidra-ui-model --lib` and the golden test; commit.

### Task 2: Live Symbol Table (ghidra-ui-model)

**Files:**
- Create: `ghidra-ui-model/src/symbol_table.rs`
- Modify: `ghidra-ui-model/src/demo_tool.rs` (replace the loader-time `VecTable` and the `ListingEditor.symbols`
  patching with the live model), `ghidra-ui-model/src/lib.rs`
- Test: unit tests in `symbol_table.rs`

**Interfaces:**
- Consumes: `UiSession::set_location_follower`, `UiEvent::SelectRow` (Task 1).
- Produces: `pub struct SymbolTable` implementing `TableModel`; `SymbolTable::new(live: &LiveProgram)`,
  `refresh(&mut self, live: &LiveProgram)`, `row_for_address(&self, address: u64) -> Option<usize>`
  (the primary symbol at the address).

- [ ] **Step 1: Write the failing tests**
  - `symbol_table_has_the_12_2_columns`: `["Name", "Location", "Type", "Namespace", "Source", "Reference Count", "Offcut Ref Count"]`.
  - `symbol_rows_read_the_live_program` on `funcs-O2`: `main`'s row is (`main`, its entry, `Function`, `Global`,
    `Analysis` or `Imported` as stock reports it, its reference count from the program's reference manager).
    Take the expected values for 5 symbols from a stock headless script run (`scripts/fixtures/`), and commit that
    script's output as a small golden `funcs-O2.ghidra-symbols.tsv` next to the other goldens, generated twice to
    check it is deterministic.
  - `renaming_a_label_updates_the_symbol_table` (the existing `edit_label_renames_the_symbol_in_the_program_listing_and_symbols_pane`
    test moves to the live model and keeps its assertions).
  - `ctrl_t_shows_the_symbol_table`.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement `SymbolTable`.** Text per column class (`SymbolTypeTableColumn` → `SymbolType` display
  text with the function/external distinctions it makes; `NamespaceTableColumn`; `SourceTableColumn` →
  `SourceType.getDisplayString()`; reference counts from `ReferenceCountTableColumn` and `OffcutReferenceCountTableColumn`).
  Dynamic symbols are included as `SymbolTableModel` includes them by default (read its filter defaults).
- [ ] **Step 4: Golden check on sqlite-O2.exe** (release): the row count and the per-Type counts equal a stock
  export (extend the same headless script with counts by type; pin exact).
- [ ] **Step 5: Run** `cargo test -p ghidra-ui-model --lib`; commit.

### Task 3: Symbol Tree (ghidra-ui-model)

**Files:**
- Create: `ghidra-ui-model/src/symbol_tree.rs`
- Modify: `ghidra-ui-model/src/demo_tool.rs`, `ghidra-ui-model/src/lib.rs`
- Test: unit tests in `symbol_tree.rs`

**Interfaces:**
- Consumes: `UiSession::set_location_follower` / `UiEvent::SelectNode` (Task 1).
- Produces: `pub struct SymbolTree` implementing `TreeModel`; `SymbolTree::new(live: Option<&LiveProgram>)`,
  `refresh(&mut self, live: &LiveProgram)`, `node_for_address(&self, address: u64) -> Option<NodeId>`.
  `pub fn organize(names: &[String], max_group_size: usize) -> Vec<OrgGroup>` (port of `OrganizationNode.organize`,
  with its own unit tests against the Java algorithm's grouping on hand-built name lists).

- [ ] **Step 1: Write the failing tests**
  - `the_tree_has_the_six_categories_in_order`, also with no program (Review Focus 5).
  - `functions_are_children_of_their_namespace` (a C++ method of `classes-O2` sits under `Classes/<class>`, and a
    global function under `Functions`), as `SymbolCategoryNode`/`ClassCategoryNode` place them.
  - `imports_list_external_libraries_and_their_functions` on `sqlite-O2.exe` (KERNEL32.DLL and its functions).
  - `organize_groups_like_java`: 300 names `a000`..`a299` with the Java threshold give the same group labels and
    sizes as Java's `organize` (compute the expected values by hand from the Java algorithm and comment them).
  - `more_than_ten_same_names_end_in_a_more_node`.
  - `activating_a_function_node_navigates_to_its_entry`.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement `SymbolTree`.** Children build lazily per category on first `child_count` (Java loads
  children lazily), from a snapshot taken on `new`/`refresh`. Node icons use the theme ids the Java node classes
  use (`icon.plugin.symboltree.node.*` and friends from `Base.theme.properties`).
- [ ] **Step 4: Wire it.** Keep the "Program Tree" provider and add "Symbol Tree" next to it
  (Tree, Left, shown) and follow location (`node_for_address` selects and expands to the node).
- [ ] **Step 5: Run** `cargo test -p ghidra-ui-model --lib`; commit.

### Task 4: Qt: select on location, offscreen smoke, screenshots (ghidra-qt)

**Files:**
- Modify: `ghidra-qt/cpp/views/views.cpp`, `views.h`, `ghidra-qt/src/bridge.rs`, `ghidra-qt/src/cli.rs`
- Test: `ghidra-qt/tests/smoke.rs`

- [ ] **Step 1: Write the failing smoke tests** (offscreen, `funcs-O0-pie` as the existing smoke tests use):
  `the_functions_window_lists_main_and_follows_the_listing` (open Functions from the Window menu through a hidden
  CLI hook in the style of `--click-text`, move the listing to `main`, the selected row's Name is `main`) and
  `the_symbol_tree_selects_the_function_at_the_cursor`.
- [ ] **Step 2: Implement** `SelectRow`/`SelectNode` in the table and tree views (select, scroll to, expand
  parents; a `None` clears the selection), and the CLI dump hooks the tests need (`--dump-table <provider>`,
  `--dump-tree <provider>` printing the visible rows/nodes).
- [ ] **Step 3: Screenshots** of the three windows on `sqlite-O2.exe` (release, offscreen) for the review gate;
  write them under `target/tmp/` and list their paths in the report.
- [ ] **Step 4: Run** `cargo test -p ghidra-qt`; commit.

### Task 5: Review gate (the user)

The coordinator hands the user the screenshots and this checklist: open `sqlite-O2.exe`; open Window > Functions
and sort by each column; type a filter; click a row (the listing and Decompiler follow); move the listing cursor
(the row follows); Ctrl+T opens the Symbol Table; expand Symbol Tree > Imports > KERNEL32.DLL; rename a function
with Edit Label and see all three windows update.
