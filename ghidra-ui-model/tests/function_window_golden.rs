//! The Functions window's rows against the stock Ghidra 12.2 goldens (`*.ghidra-functions.tsv`,
//! `*.ghidra-signatures.tsv`, `*.ghidra-frames.tsv`) of the large fixtures: `sqlite-O2.exe` (PE, 1882 functions)
//! and `classes-O2` (ELF). Every row's Location, Name, Function Signature and Function Size equal the golden's
//! (the signature column is the golden's `getPrototypeString(true)` without the calling convention and the
//! `noreturn ` prefix, `thunk ` first for a thunk), and sorting the snapshot takes well under a second.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ghidra_rs::app::plugin::core::analysis::parity::{parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_ui_model::function_window::{FunctionTable, LOCATION_COLUMN, NAME_COLUMN, SIGNATURE_COLUMN, SIZE_COLUMN};
use ghidra_ui_model::program_import::{import_elf, import_pe, AnalysisMode, ImportedProgram};
use ghidra_ui_model::{CellValue, TableModel};

fn fixtures() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

/// The golden prototype as the column shows it.
fn column_text(golden: &str, name: &str, thunk: bool, conventions: &[String]) -> String {
    let golden = golden.strip_prefix("noreturn ").unwrap_or(golden);
    let at = golden.find(&format!(" {name}(")).map(|i| i + 1).unwrap_or(0);
    let (head, tail) = golden.split_at(at);
    let head = match head.trim_end().rsplit_once(' ') {
        Some((rest, last)) if conventions.iter().any(|c| c == last) => format!("{rest} "),
        _ => head.to_owned(),
    };
    format!("{}{head}{tail}", if thunk { "thunk " } else { "" })
}

/// Compares every row; returns the number of rows that differ and the rows compared.
fn compare(dir: &str, fixture: &str, program: &ImportedProgram) -> (usize, usize) {
    let live = program.live.as_ref().expect("a live program");
    let read = |ext: &str| std::fs::read_to_string(fixtures().join(dir).join(format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
    let functions = parse_functions_tsv(&read("functions")).unwrap();
    let signatures = parse_signatures_tsv(&read("signatures")).unwrap();
    let mut conventions: Vec<String> = parse_frames_tsv(&read("frames")).unwrap().into_iter().map(|f| f.calling_convention).collect();
    conventions.extend(["__stdcall", "__cdecl", "__thiscall", "__fastcall", "__vectorcall"].map(String::from));
    let by_entry: std::collections::HashMap<u64, &str> =
        signatures.iter().filter_map(|s| Some((u64::from_str_radix(&s.entry, 16).ok()?, s.prototype.as_str()))).collect();

    let started = Instant::now();
    let mut table = FunctionTable::new(live);
    eprintln!("{fixture}: snapshot of {} rows in {:?}", table.row_count(), started.elapsed());
    assert_eq!(table.row_count(), functions.len(), "{fixture}: one row per function");

    let mut different = 0;
    for (row, golden) in functions.iter().enumerate() {
        let size: u64 = golden.body.iter().map(|(lo, hi)| hi - lo + 1).sum();
        let expected = column_text(by_entry[&golden.entry], &golden.name, golden.is_thunk, &conventions);
        let same = table.cell(row, LOCATION_COLUMN) == CellValue::Address(golden.entry)
            && table.cell(row, NAME_COLUMN) == CellValue::Text(golden.name.clone())
            && table.cell(row, SIGNATURE_COLUMN) == CellValue::Text(expected.clone())
            && table.cell(row, SIZE_COLUMN) == CellValue::Int(size as i64);
        if !same {
            different += 1;
            eprintln!("{fixture} row {row}: {:?} {:?} vs {:x} {} {expected:?}", table.cell(row, NAME_COLUMN), table.cell(row, SIGNATURE_COLUMN), golden.entry, golden.name);
        }
    }

    // Review focus 1: a sort over the snapshot is O(n log n), a cell O(1)
    let started = Instant::now();
    for column in [NAME_COLUMN, SIGNATURE_COLUMN, SIZE_COLUMN, LOCATION_COLUMN] {
        table.sort(column, false);
        table.sort(column, true);
    }
    let elapsed = started.elapsed();
    eprintln!("{fixture}: eight sorts in {elapsed:?}");
    assert!(elapsed < Duration::from_secs(if cfg!(debug_assertions) { 10 } else { 1 }), "{fixture}: sorting took {elapsed:?}");
    (different, functions.len())
}

#[test]
fn the_sqlite_o2_exe_functions_table_equals_the_stock_rows() {
    let test = "the_sqlite_o2_exe_functions_table_equals_the_stock_rows";
    let Some(dist) = require_ghidra_distribution(test) else { return };
    let p = import_pe(&fixtures().join("pe/sqlite-O2.exe"), &dist, AnalysisMode::Default).unwrap();
    let (different, total) = compare("pe", "sqlite-O2.exe", &p);
    assert_eq!((different, total), (0, 1882));
}

#[test]
fn the_classes_o2_functions_table_equals_the_stock_rows() {
    let test = "the_classes_o2_functions_table_equals_the_stock_rows";
    let Some(dist) = require_ghidra_distribution(test) else { return };
    let p = import_elf(&fixtures().join("elf/classes-O2"), &dist, AnalysisMode::Default).unwrap();
    let (different, total) = compare("elf", "classes-O2", &p);
    assert_eq!(different, 0, "every row equals stock's (the signature pins are exact: no row is excluded)");
    assert!(total > 50, "{total}");
}
