//! The Functions window (Java `FunctionWindowPlugin`, `FunctionWindowProvider`, `FunctionTableModel`): a
//! table of the program's functions, as Ghidra 12.2 lists them.
//!
//! # Columns
//!
//! `Name` (`NameTableColumn`: `Function.getName`), `Location` (`AddressTableColumn`: the entry point),
//! `Function Signature` (`FunctionSignatureTableColumn`: `thunk ` for a thunk, then
//! `Function.getPrototypeString(false, false)`, the prototype without the calling convention and without a
//! `noreturn ` prefix: the column adds `noreturn ` only when its `Show Noreturn` setting is on, default off) and
//! `Function Size` (`FunctionBodySizeTableColumn`: the number of addresses of the body). External functions are not listed (`FunctionTableModel.supportsFunction`).
//! The default sort is `Location` ascending.
//!
//! # Rows
//!
//! The model reads a snapshot of the program's functions, built once by [`FunctionTable::new`] and again by
//! [`FunctionTable::refresh`] (an edit): a sort is O(n log n) over the snapshot with cached keys and
//! [`TableModel::cell`] is O(1). Strings sort ignoring case (`DefaultColumnComparator.compareAsStrings`);
//! ties fall back to the entry point (the row object's own order).
//!
//! # Selection
//!
//! The table remembers the function the current location is in ([`FunctionTable::follow_location`]): after a
//! refresh the same function stays selected, wherever the sort has put it.

use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::{Address, AddressSetView};
use ghidra_rs::program::model::lang::language::Language;
use std::cmp::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::program_import::LiveProgram;
use crate::view_models::{CellValue, TableModel};

/// Column index of `Name`.
pub const NAME_COLUMN: usize = 0;
/// Column index of `Location`.
pub const LOCATION_COLUMN: usize = 1;
/// Column index of `Function Signature`.
pub const SIGNATURE_COLUMN: usize = 2;
/// Column index of `Function Size`.
pub const SIZE_COLUMN: usize = 3;

const COLUMNS: [&str; 4] = ["Name", "Location", "Function Signature", "Function Size"];

/// One function of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    entry: u64,
    name: String,
    signature: String,
    size: u64,
    /// Lower-cased `name`, `signature`: what a case-insensitive sort and filter compare.
    name_key: String,
    signature_key: String,
    /// The location as the table shows it (`CellValue::Address`), lower-case.
    location_text: String,
}

/// The Functions table over a snapshot of a program's functions.
pub struct FunctionTable {
    program: Option<Arc<ProgramDB>>,
    rows: Vec<Row>,
    /// Indices of `rows` in display order (sorted, filtered).
    view: Vec<usize>,
    sort: (usize, bool),
    filter: String,
    /// The entry of the function the current location is in.
    selected: Option<u64>,
}

impl FunctionTable {
    /// The table of the functions of `live`, sorted by `Location` ascending.
    pub fn new(live: &LiveProgram) -> Self {
        let mut table = Self::empty();
        table.refresh(live);
        table
    }

    /// The table of no program: no rows.
    pub fn empty() -> Self {
        Self { program: None, rows: Vec::new(), view: Vec::new(), sort: (LOCATION_COLUMN, true), filter: String::new(), selected: None }
    }

    /// Reads the functions of `live` again (an edit changed the program). The sort and the filter stay,
    /// and the selected function stays selected if it still exists.
    pub fn refresh(&mut self, live: &LiveProgram) {
        let program = live.program();
        self.rows = snapshot(program);
        self.program = Some(program.clone());
        self.rebuild_view();
    }

    /// The row (of the current view) of the function containing `address` (`getFunctionContaining`),
    /// `None` when no function does, or when the filter hides it.
    pub fn row_for_address(&self, address: u64) -> Option<usize> {
        let entry = self.function_containing(address)?;
        self.row_of_entry(entry)
    }

    /// The current location is `address` (`FunctionWindowProvider.locationChanged`): selects the function
    /// containing it and returns its row in the view. A location outside every function, or in one the
    /// filter hides, changes nothing and returns `None`: the selection is kept.
    pub fn follow_location(&mut self, address: u64) -> Option<usize> {
        let entry = self.function_containing(address)?;
        let row = self.row_of_entry(entry)?;
        self.selected = Some(entry);
        Some(row)
    }

    /// Whether the table has a selected function (the location has been in one).
    pub fn has_selection(&self) -> bool {
        self.selected.is_some()
    }

    /// The row of the selected function in the view, `None` without a selection or when filtered out.
    pub fn selected_row(&self) -> Option<usize> {
        self.row_of_entry(self.selected?)
    }

    /// The entry point of the function at `row` of the view.
    pub fn entry_of_row(&self, row: usize) -> Option<u64> {
        self.view.get(row).map(|&i| self.rows[i].entry)
    }

    fn row_of_entry(&self, entry: u64) -> Option<usize> {
        self.view.iter().position(|&i| self.rows[i].entry == entry)
    }

    /// The entry of the (memory) function whose body contains `address`.
    fn function_containing(&self, address: u64) -> Option<u64> {
        let program = self.program.as_ref()?;
        let at = Address::new(program.get_language().get_default_space(), address as i64);
        let store = program.get_function_store();
        let store = store.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        let function = store.function_containing(&at)?;
        (!function.is_external()).then(|| function.entry().offset() as u64)
    }

    fn rebuild_view(&mut self) {
        let needle = self.filter.to_lowercase();
        let mut view: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                needle.is_empty() || r.name_key.contains(&needle) || r.location_text.contains(&needle) || r.signature_key.contains(&needle)
            })
            .collect();
        let (column, ascending) = self.sort;
        let rows = &self.rows;
        view.sort_by(|&a, &b| {
            let (a, b) = (&rows[a], &rows[b]);
            let primary = match column {
                NAME_COLUMN => a.name_key.cmp(&b.name_key),
                LOCATION_COLUMN => a.entry.cmp(&b.entry),
                SIGNATURE_COLUMN => a.signature_key.cmp(&b.signature_key),
                SIZE_COLUMN => a.size.cmp(&b.size),
                _ => Ordering::Equal,
            };
            let primary = if ascending { primary } else { primary.reverse() };
            primary.then(a.entry.cmp(&b.entry))
        });
        self.view = view;
    }
}

/// The functions of `program` as rows, in entry order (`FunctionTableModel.doLoad`).
fn snapshot(program: &ProgramDB) -> Vec<Row> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    let externals = program.get_external_store();
    let externals = externals.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    functions
        .functions()
        .filter(|f| !f.is_external())
        .map(|f| {
            let name = functions.function_name(f.id(), &symbols, &externals).unwrap_or_default();
            let prototype = functions.prototype_string(f.id(), &symbols, &externals, false).unwrap_or_default();
            let signature = if f.is_thunk() { format!("thunk {prototype}") } else { prototype };
            let entry = f.entry().offset() as u64;
            Row {
                entry,
                size: f.body().num_addresses(),
                name_key: name.to_lowercase(),
                signature_key: signature.to_lowercase(),
                location_text: CellValue::Address(entry).to_string(),
                name,
                signature,
            }
        })
        .collect()
}

impl TableModel for FunctionTable {
    fn column_count(&self) -> usize {
        COLUMNS.len()
    }

    fn column_name(&self, column: usize) -> String {
        COLUMNS.get(column).map(|c| (*c).to_owned()).unwrap_or_default()
    }

    fn row_count(&self) -> usize {
        self.view.len()
    }

    fn cell(&self, row: usize, column: usize) -> CellValue {
        let Some(&index) = self.view.get(row) else { return CellValue::Empty };
        let r = &self.rows[index];
        match column {
            NAME_COLUMN => CellValue::Text(r.name.clone()),
            LOCATION_COLUMN => CellValue::Address(r.entry),
            SIGNATURE_COLUMN => CellValue::Text(r.signature.clone()),
            SIZE_COLUMN => CellValue::Int(r.size as i64),
            _ => CellValue::Empty,
        }
    }

    fn sort(&mut self, column: usize, ascending: bool) {
        self.sort = (column, ascending);
        self.rebuild_view();
    }

    /// Keeps the rows whose name, location or signature contains `text`, ignoring case (the size column
    /// takes part in no text filter: `FunctionBodySizeRenderer`).
    fn set_filter(&mut self, text: &str) {
        self.filter = text.to_owned();
        self.rebuild_view();
    }
}

/// A [`FunctionTable`] shared between its window and the code that refreshes it and follows the location.
#[derive(Clone)]
pub struct SharedFunctionTable(Arc<Mutex<FunctionTable>>);

impl SharedFunctionTable {
    /// Shares `table`.
    pub fn new(table: FunctionTable) -> Self {
        Self(Arc::new(Mutex::new(table)))
    }

    fn lock(&self) -> MutexGuard<'_, FunctionTable> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// [`FunctionTable::refresh`]; returns the row of the selected function in the new view.
    pub fn refresh(&self, live: &LiveProgram) -> Option<usize> {
        let mut table = self.lock();
        table.refresh(live);
        table.selected_row()
    }

    /// [`FunctionTable::has_selection`].
    pub fn has_selection(&self) -> bool {
        self.lock().has_selection()
    }

    /// [`FunctionTable::follow_location`].
    pub fn follow_location(&self, address: u64) -> Option<usize> {
        self.lock().follow_location(address)
    }

    /// [`FunctionTable::row_for_address`].
    pub fn row_for_address(&self, address: u64) -> Option<usize> {
        self.lock().row_for_address(address)
    }

    /// [`FunctionTable::selected_row`].
    pub fn selected_row(&self) -> Option<usize> {
        self.lock().selected_row()
    }
}

impl TableModel for SharedFunctionTable {
    fn column_count(&self) -> usize {
        self.lock().column_count()
    }
    fn column_name(&self, column: usize) -> String {
        self.lock().column_name(column)
    }
    fn row_count(&self) -> usize {
        self.lock().row_count()
    }
    fn cell(&self, row: usize, column: usize) -> CellValue {
        self.lock().cell(row, column)
    }
    fn sort(&mut self, column: usize, ascending: bool) {
        self.lock().sort(column, ascending);
    }
    fn location(&self, row: usize, column: usize) -> Option<u64> {
        self.lock().location(row, column)
    }
    fn set_filter(&mut self, text: &str) {
        self.lock().set_filter(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program_import::{import_elf, AnalysisMode};
    use ghidra_rs::app::plugin::core::analysis::parity::{parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv};
    use std::path::{Path, PathBuf};

    fn fixture(name: &str) -> PathBuf {

        ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf").join(name)
    }

    fn funcs_o2(test: &str) -> Option<(crate::program_import::ImportedProgram, LiveProgram)> {
        let dist = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)?;
        let p = import_elf(&fixture("funcs-O2"), &dist, AnalysisMode::Default).unwrap();
        let live = p.live.clone().expect("a live program");
        Some((p, live))
    }

    #[test]
    fn functions_table_has_the_12_2_columns() {
        let t = FunctionTable::empty();
        let names: Vec<String> = (0..t.column_count()).map(|c| t.column_name(c)).collect();
        assert_eq!(names, ["Name", "Location", "Function Signature", "Function Size"]);
        assert_eq!(t.row_count(), 0);
        assert_eq!(t.cell(0, 0), CellValue::Empty);
        assert_eq!(t.row_for_address(0x401136), None);
    }

    /// The prototype of `golden` (`getPrototypeString(true)`) without the calling convention, as the
    /// column shows it (`getPrototypeString(false, false)`), `thunk ` first for a thunk.
    fn column_text(golden: &str, name: &str, thunk: bool, conventions: &[String]) -> String {
        // `getPrototypeString(true)` alone puts `noreturn ` first (`FunctionDefinitionDataType`)
        let golden = golden.strip_prefix("noreturn ").unwrap_or(golden);
        let at = golden.find(&format!(" {name}(")).map(|i| i + 1).unwrap_or(0);
        let (head, tail) = golden.split_at(at);
        let head = match head.trim_end().rsplit_once(' ') {
            Some((rest, last)) if conventions.iter().any(|c| c == last) => format!("{rest} "),
            _ => head.to_owned(),
        };
        format!("{}{head}{tail}", if thunk { "thunk " } else { "" })
    }

    /// Every row of `table` against the goldens of `fixture`: (Location, Name, Function Signature,
    /// Function Size), for every function of the golden.
    fn assert_matches_goldens(table: &FunctionTable, functions: &str, signatures: &str, frames: &str) {
        let functions = parse_functions_tsv(functions).unwrap();
        let signatures = parse_signatures_tsv(signatures).unwrap();
        let mut conventions: Vec<String> = parse_frames_tsv(frames).unwrap().into_iter().map(|f| f.calling_convention).collect();
        conventions.extend(["__stdcall", "__cdecl", "__thiscall", "__fastcall", "__vectorcall"].map(String::from));
        assert_eq!(table.row_count(), functions.len());
        for (row, golden) in functions.iter().enumerate() {
            let entry = golden.entry;
            assert_eq!(table.cell(row, LOCATION_COLUMN), CellValue::Address(entry), "row {row}");
            assert_eq!(table.cell(row, NAME_COLUMN), CellValue::Text(golden.name.clone()), "row {row}");
            let size: u64 = golden.body.iter().map(|(lo, hi)| hi - lo + 1).sum();
            assert_eq!(table.cell(row, SIZE_COLUMN), CellValue::Int(size as i64), "{}", golden.name);
            let prototype = &signatures.iter().find(|s| u64::from_str_radix(&s.entry, 16) == Ok(golden.entry)).expect("a signature row").prototype;
            let expected = column_text(prototype, &golden.name, golden.is_thunk, &conventions);
            assert_eq!(table.cell(row, SIGNATURE_COLUMN), CellValue::Text(expected), "{}", golden.name);
        }
    }

    #[test]
    fn functions_table_matches_stock_on_funcs_o2() {
        let Some((_, live)) = funcs_o2("functions_table_matches_stock_on_funcs_o2") else { return };
        let table = FunctionTable::new(&live);
        let read = |ext: &str| std::fs::read_to_string(fixture(&format!("funcs-O2.ghidra-{ext}.tsv"))).unwrap();
        assert_matches_goldens(&table, &read("functions"), &read("signatures"), &read("frames"));
    }

    #[test]
    fn a_location_inside_a_function_selects_its_row() {
        let Some((p, live)) = funcs_o2("a_location_inside_a_function_selects_its_row") else { return };
        let mut table = FunctionTable::new(&live);
        let main = p.symbols.iter().find(|s| s.name == "main" && s.kind == "Function").expect("main").address;
        let row = table.row_for_address(main + 1).expect("inside main");
        assert_eq!(table.cell(row, NAME_COLUMN), CellValue::Text("main".into()));
        assert_eq!(table.entry_of_row(row), Some(main));
        assert_eq!(table.follow_location(main + 1), Some(row));
        assert_eq!(table.selected_row(), Some(row));
        // the selection follows a re-sort
        table.sort(NAME_COLUMN, false);
        let moved = table.selected_row().expect("still selected");
        assert_eq!(table.cell(moved, NAME_COLUMN), CellValue::Text("main".into()));
        assert_ne!(moved, row);
    }

    #[test]
    fn a_location_outside_any_function_keeps_the_selection() {
        let Some((p, live)) = funcs_o2("a_location_outside_any_function_keeps_the_selection") else { return };
        let mut table = FunctionTable::new(&live);
        let main = p.symbols.iter().find(|s| s.name == "main" && s.kind == "Function").expect("main").address;
        assert!(table.follow_location(main).is_some());
        assert!(table.has_selection());
        // the ELF header is in no function
        assert_eq!(table.row_for_address(0x400000), None);
        let row = table.selected_row();
        assert_eq!(table.follow_location(0x400000), None);
        assert!(table.has_selection(), "Java never clears the selection");
        assert_eq!(table.selected_row(), row);
    }

    #[test]
    fn sort_and_filter_work_on_the_snapshot() {
        let Some((_, live)) = funcs_o2("sort_and_filter_work_on_the_snapshot") else { return };
        let mut table = FunctionTable::new(&live);
        let n = table.row_count();
        assert!(n > 3);
        let locations: Vec<u64> = (0..n).map(|r| table.entry_of_row(r).unwrap()).collect();
        assert!(locations.windows(2).all(|w| w[0] < w[1]), "default sort: Location ascending");
        table.sort(SIZE_COLUMN, false);
        let sizes: Vec<i64> = (0..n).map(|r| if let CellValue::Int(s) = table.cell(r, SIZE_COLUMN) { s } else { -1 }).collect();
        assert!(sizes.windows(2).all(|w| w[0] >= w[1]), "{sizes:?}");
        table.sort(NAME_COLUMN, true);
        let names: Vec<String> = (0..n).map(|r| table.cell(r, NAME_COLUMN).to_string().to_lowercase()).collect();
        assert!(names.windows(2).all(|w| w[0] <= w[1]), "{names:?}");
        table.set_filter("MAIN");
        assert!(table.row_count() >= 1 && table.row_count() < n);
        assert!((0..table.row_count()).all(|r| table.cell(r, NAME_COLUMN).to_string().to_lowercase().contains("main")
            || table.cell(r, SIGNATURE_COLUMN).to_string().to_lowercase().contains("main")));
        table.set_filter("");
        assert_eq!(table.row_count(), n);
        // a row's location navigates (TableModel::location)
        table.sort(LOCATION_COLUMN, true);
        assert_eq!(table.location(2, NAME_COLUMN), Some(locations[2]));
    }
}
