//! Wall-time harness for `import_file` plus default analysis, with the per-analyzer times (Java's AutoAnalysisManager
//! "Total Time" report). Ignored by default; run in release:
//!
//! `GHIDRA_RS_TIMING_FILE=<path> cargo test --release -p ghidra-ui-model --test analysis_timing -- --ignored --nocapture`
//!
//! Without the variable it times the two `sqlite-O2` fixtures.

use std::path::{Path, PathBuf};

use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_ui_model::program_import::{import_file, AnalysisMode};

fn time_one(path: &Path, dist: &Path) {
    let started = std::time::Instant::now();
    let imported = import_file(path, dist, AnalysisMode::Default).unwrap();
    eprintln!("{}: import and default analysis took {:?}", path.display(), started.elapsed());
    let mut times = imported.analysis_task_millis.clone();
    times.sort_by_key(|(_, ms)| std::cmp::Reverse(*ms));
    for (task, ms) in times.iter().take(12) {
        eprintln!("{}: analyzer {task}: {ms} ms", path.display());
    }
}

#[test]
#[ignore = "wall-time measurement; run explicitly in release"]
fn time_import_and_default_analysis() {
    let Some(dist) = require_ghidra_distribution("analysis_timing") else { return };
    let paths: Vec<PathBuf> = match std::env::var_os("GHIDRA_RS_TIMING_FILE") {
        Some(p) => vec![PathBuf::from(p)],
        None => {
            let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures");
            vec![fixtures.join("elf/sqlite-O2"), fixtures.join("pe/sqlite-O2.exe")]
        }
    };
    for path in paths {
        time_one(&path, &dist);
    }
}
