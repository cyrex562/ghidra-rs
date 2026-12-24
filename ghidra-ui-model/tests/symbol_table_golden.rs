//! The Symbol Table window's rows against stock Ghidra 12.2 on `sqlite-O2.exe` (PE): the row count and the
//! rows by Type column text equal `sqlite-O2.exe.ghidra-symbol-counts.tsv` (made by
//! `scripts/fixtures/ExportSymbols.java` under the default `NewSymbolFilter`), and sorting the snapshot takes
//! well under a second.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_ui_model::program_import::{import_pe, AnalysisMode};
use ghidra_ui_model::symbol_table::{SymbolTable, LOCATION_COLUMN, NAME_COLUMN, NAMESPACE_COLUMN, REFS_COLUMN, TYPE_COLUMN};
use ghidra_ui_model::TableModel;

fn fixtures() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

#[test]
fn the_sqlite_o2_exe_symbol_table_has_the_stock_rows_by_type() {
    let Some(dist) = require_ghidra_distribution("the_sqlite_o2_exe_symbol_table_has_the_stock_rows_by_type") else { return };
    let p = import_pe(&fixtures().join("pe/sqlite-O2.exe"), &dist, AnalysisMode::Default).unwrap();
    let started = Instant::now();
    let mut table = SymbolTable::new(p.live.as_ref().unwrap());
    eprintln!("snapshot of {} rows in {:?}", table.row_count(), started.elapsed());

    let counts = std::fs::read_to_string(fixtures().join("pe/sqlite-O2.exe.ghidra-symbol-counts.tsv")).unwrap();
    let mut compared = 0;
    let mut different = Vec::new();
    for line in counts.lines().filter(|l| !l.starts_with('#')) {
        let (kind, n) = line.split_once('\t').unwrap();
        let n: usize = n.parse().unwrap();
        let ours = if kind == "total" { table.unfiltered_row_count() } else { table.count_of_type(kind) };
        compared += 1;
        if ours != n {
            different.push(format!("{kind}: ours {ours}, stock {n}"));
        }
    }
    eprintln!("{compared} counts compared, {} different: {different:?}", different.len());
    assert!(different.is_empty(), "{different:?}");
    assert_eq!(table.unfiltered_row_count(), 4750);

    let started = Instant::now();
    for column in [NAME_COLUMN, LOCATION_COLUMN, TYPE_COLUMN, NAMESPACE_COLUMN, REFS_COLUMN] {
        table.sort(column, false);
        table.sort(column, true);
    }
    let elapsed = started.elapsed();
    eprintln!("ten sorts in {elapsed:?}");
    assert!(elapsed < Duration::from_secs(if cfg!(debug_assertions) { 10 } else { 1 }), "sorting took {elapsed:?}");
}
