//! Imports a PE or ELF with default auto-analysis and prints per-analyzer wall time.
//!
//! `cargo run --release -p ghidra-ui-model --example analyze_timing -- <file> [ghidra-dist]`
//! (on Windows, with the Python DLL directory on PATH, as `scripts/test_windows.sh` sets up).

use ghidra_ui_model::program_import::{default_ghidra_dist, import_elf, import_pe, AnalysisMode};
use std::path::PathBuf;
use std::time::Instant;

fn main() {
    let mut args = std::env::args().skip(1);
    let file = PathBuf::from(args.next().expect("usage: analyze_timing <file> [ghidra-dist]"));
    let dist = args.next().map(PathBuf::from).or_else(default_ghidra_dist).expect("no Ghidra distribution found");
    let is_pe = std::fs::read(&file).map(|b| b.starts_with(b"MZ")).unwrap_or(false);
    let start = Instant::now();
    let imported = if is_pe {
        import_pe(&file, &dist, AnalysisMode::Default)
    } else {
        import_elf(&file, &dist, AnalysisMode::Default)
    }
    .expect("import failed");
    let total = start.elapsed();
    let mut times = imported.analysis_task_millis.clone();
    times.sort_by(|a, b| b.1.cmp(&a.1));
    println!("{}: {} instructions", file.display(), imported.instructions.len());
    for (name, ms) in &times {
        println!("{ms:>9} ms  {name}");
    }
    let sum: i64 = times.iter().map(|t| t.1).sum();
    println!("{sum:>9} ms  (sum of tasks)");
    println!("{:>9} ms  (import + analysis + snapshot)", total.as_millis());
}
