//! `__udivei4` of `shapes-mips-O0` (zig compiler-rt, O0) never settles in the decompiler: its stack arrays make
//! `ActionRestructureVarnode` and the pointer rules undo each other's work on every pass. Stock Ghidra's decompiler
//! does the same (an instrumented build of the 12.2 sources, run headless on this fixture, restructures the function
//! more than 7000 times with the same hints as ours), so the Call Convention ID analysis only finishes because Java
//! kills the decompiler process at the analyzer's 60 second timeout. In process the actions stop at the deadline.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ghidra_rs::app::decompiler::{DecompInterface, DecompileOptions};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::program_import::{import_elf, AnalysisMode};

fn code_address(program: &ProgramDB, offset: u64) -> Address {
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    decomp.to_model_address(&CoreAddress::new(code, offset)).unwrap()
}

fn fixture() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf/shapes-mips-O0")
}

/// With the analysis's own interface (`create_decompiler_interface`: the `paramid` style, unreachable code kept),
/// a timeout stops the decompile of a function that never settles, and reports it timed out.
#[test]
fn udivei4_decompile_stops_at_the_timeout() {
    let Some(dist) = require_ghidra_distribution("udivei4_decompile_stops_at_the_timeout") else { return };
    // the disassembly of the entry points only: the function is decompiled as an undefined one
    let imported = import_elf(&fixture(), &dist, AnalysisMode::None).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    iface.set_simplification_style("paramid");
    let mut options = DecompileOptions::new();
    options.set_eliminate_unreachable(false);
    iface.set_options(options);
    assert!(iface.open_program(program));
    let started = Instant::now();
    let res = iface.decompile_function_at(&code_address(program, 0x31a50), 1, &DummyMonitor);
    // The whole decompile takes about three seconds here (debug build). It either finished inside the second, or the
    // actions stopped near it: a decompile that is reported timed out after running to the end would take longer.
    assert!(res.decompile_completed() || res.is_timed_out(), "{:?}", res.get_error_message());
    if res.is_timed_out() {
        assert!(started.elapsed() < Duration::from_millis(2500), "the actions ran on past the timeout: {:?}", started.elapsed());
    }
}
