//! The default analysis of the first real-world-sized fixture, `sqlite-O2` (the SQLite amalgamation plus a small driver,
//! `-O2 -g0`, dynamically linked against glibc; about 1400 functions; see `ghidra-rs/tests/fixtures/elf/build.sh`), against
//! the stock Ghidra 12.2 goldens. Every comparison pins the number of differences that exist today: an improvement and a
//! regression both fail. The differences are printed (run with `--nocapture`).
//!
//! Two tests share one import (the default analysis of the whole program, 98 s in a release build and about 15 minutes in a
//! debug one): `sqlite_o2_analysis_against_stock_ghidra` (functions, calls, data, frames and signatures) and
//! `sqlite_o2_c_against_the_stock_decompiler_window` (the C of the decompiler window). The C test compares every one of the
//! 1310 decompiled functions in a release build (about 110 s more). In a debug build, which is about nine times slower,
//! that would add another 16 minutes to the 15 of the import, so it compares the fixed subset [`DEBUG_C_SUBSET`] instead:
//! every eighth function whose golden C is at most 30 KB, plus `main`, `print_row`, `_start`, `caseD_0` (a switch case
//! that is a function) and `sqlite3_test_control`. A debug build also raises the decompile
//! timeouts to twelve times Java's, because `sqlite3VdbeExec` (29 s in a release build) must finish inside the "Decompiler
//! Switch Analysis" timeout of 60 s for its 144-way `switch` to be recovered at all.

use std::path::{Path, PathBuf};

use ghidra_rs::app::plugin::core::analysis::parity::{
    calls_from_store, data_from_program, diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store,
    parse_calls_tsv, parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, rows_from_store,
    signatures_from_program,
};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::app::decompiler::decomp_interface::TIMEOUT_SCALE_ENV;
use ghidra_rs::app::decompiler::{DecompInterface, DecompileOptions};
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::program_import::{import_elf, AnalysisMode, ImportedProgram};

fn fixtures() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

/// The sizes of the differences between our default analysis and stock Ghidra's, per analysis.
#[derive(Debug, PartialEq, Eq)]
struct Counts {
    /// Functions in the golden.
    functions: usize,
    /// Functions only one side has, functions on both sides whose entry, name, thunk, no-return flag or body differ.
    function_diff: (usize, usize, usize),
    /// Call/jump references in the golden.
    calls: usize,
    /// References only stock has, references only we have.
    call_diff: (usize, usize),
    /// Rows of the defined-data golden.
    data: usize,
    /// Data rows only stock has, only we have, and at one address with another length or type.
    data_diff: (usize, usize, usize),
    /// Functions of the frames golden.
    frames: usize,
    /// Frames only stock has, only we have, whose calling convention, purge, local size or variables differ.
    frame_diff: (usize, usize, usize),
    /// Rows of the signatures golden.
    signatures: usize,
    /// Signature rows only stock has, only we have, whose source or prototype differ.
    signature_diff: (usize, usize, usize),
}

fn measure(dir: &str, fixture: &str, program: &ImportedProgram) -> Counts {
    let live = program.live.as_ref().expect("a live program");
    let db = live.program();
    let golden = |ext: &str| std::fs::read_to_string(fixtures().join(dir).join(format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();

    let functions = parse_functions_tsv(&golden("functions")).unwrap();
    let ours = {
        let store = db.get_function_store();
        let store = store.read().unwrap();
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let externals = db.get_external_store();
        let externals = externals.read().unwrap();
        rows_from_store(&store, &symbols, &externals)
    };
    let fd = diff_functions(&functions, &ours);
    eprintln!("---- {fixture} functions\n{fd}");

    let calls = parse_calls_tsv(&golden("calls")).unwrap();
    let ours_calls = {
        let references = db.get_reference_store();
        let references = references.read().unwrap();
        calls_from_store(&references)
    };
    let (missing, extra) = diff_calls(&calls, &ours_calls);
    for r in &missing {
        eprintln!("{fixture} calls missing {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
    }
    for r in &extra {
        eprintln!("{fixture} calls extra   {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
    }

    let data = parse_data_tsv(&golden("data")).unwrap();
    let dd = diff_data(&data, &data_from_program(db));
    eprintln!("---- {fixture} data\n{dd}");

    let frames = parse_frames_tsv(&golden("frames")).unwrap();
    let frd = diff_frames(&frames, &frames_from_store(db));
    eprintln!("---- {fixture} frames\n{frd}");

    let signatures = parse_signatures_tsv(&golden("signatures")).unwrap();
    let sd = diff_signatures(&signatures, &signatures_from_program(db));
    for (entry, ms) in &sd.mismatched {
        for m in ms {
            eprintln!("{fixture} signature {entry}: {m:?}");
        }
    }
    eprintln!("{fixture} signatures missing {:?} extra {:?}", sd.missing, sd.extra);

    Counts {
        functions: functions.len(),
        function_diff: (fd.missing.len(), fd.extra.len(), fd.mismatched.len()),
        calls: calls.len(),
        call_diff: (missing.len(), extra.len()),
        data: data.len(),
        data_diff: (dd.missing.len(), dd.extra.len(), dd.mismatched.len()),
        frames: frames.len(),
        frame_diff: (frd.missing.len(), frd.extra.len(), frd.mismatched.len()),
        signatures: signatures.len(),
        signature_diff: (sd.missing.len(), sd.extra.len(), sd.mismatched.len()),
    }
}

/// The default analysis of `sqlite-O2`, done once for both tests.
fn imported() -> Option<&'static ImportedProgram> {
    static IMPORTED: std::sync::OnceLock<Option<ImportedProgram>> = std::sync::OnceLock::new();
    IMPORTED
        .get_or_init(|| {
            let dist = require_ghidra_distribution("sqlite_fixture")?;
            if cfg!(debug_assertions) && std::env::var_os(TIMEOUT_SCALE_ENV).is_none() {
                std::env::set_var(TIMEOUT_SCALE_ENV, "12");
            }
            let started = std::time::Instant::now();
            let imported = import_elf(&fixtures().join("elf/sqlite-O2"), &dist, AnalysisMode::Default).unwrap();
            eprintln!("sqlite-O2: import and default analysis took {:?}", started.elapsed());
            let mut times = imported.analysis_task_millis.clone();
            times.sort_by_key(|(_, ms)| std::cmp::Reverse(*ms));
            for (task, ms) in times.iter().take(10) {
                eprintln!("sqlite-O2: analyzer {task}: {ms} ms");
            }
            Some(imported)
        })
        .as_ref()
}

#[test]
fn sqlite_o2_analysis_against_stock_ghidra() {
    let Some(imported) = imported() else { return };
    let c = measure("elf", "sqlite-O2", imported);
    eprintln!("sqlite-O2: {c:#?}");
    assert_eq!(c, PIN_SQLITE_O2);
}

/// `sqlite-O2`: every table is exact against the stock Ghidra 12.2 goldens (the 1401 functions, 37731 call/jump references
/// with the 144 targets of `sqlite3VdbeExec`'s `switch`, 13948 data rows, 1310 frames, 1454 signatures). At the start of
/// round 11 task S about 2000 call/jump rows and 180 data rows were missing, all because one decompile of `sqlite3VdbeExec`
/// ended at the analyzer's 60 s timeout: the rule pools asked the clock before every rule application (tens of millions of
/// times, each a system call on a host whose clock source is not the TSC), see `ActionControl::check_rule`.
const PIN_SQLITE_O2: Counts = Counts {
    functions: 1401,
    function_diff: (0, 0, 0),
    calls: 37731,
    call_diff: (0, 0),
    data: 13948,
    data_diff: (0, 0, 0),
    frames: 1310,
    frame_diff: (0, 0, 0),
    signatures: 1454,
    signature_diff: (0, 0, 0),
};

fn code_address(program: &ProgramDB, offset: u64) -> Address {
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    decomp.to_model_address(&CoreAddress::new(code, offset)).unwrap()
}

/// `(entry, name, C text)` of every function of a golden directory, in entry order.
fn golden_c(dir: &Path) -> Vec<(u64, String, String)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let file = path.file_name().unwrap().to_string_lossy().to_string();
        let Some(stem) = file.strip_suffix(".c") else { continue };
        let (entry, name) = stem.split_once('_').unwrap();
        let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        out.push((u64::from_str_radix(entry, 16).unwrap(), name.to_string(), text));
    }
    out.sort();
    out
}

/// The text without the blank lines around it and the trailing blanks of each line.
fn trimmed(text: &str) -> String {
    text.trim_matches('\n').lines().map(str::trim_end).collect::<Vec<_>>().join("\n")
}

/// The functions of `sqlite-O2` whose C a debug build compares (`<entry>_<name>`, the entry in lower-case hex without
/// leading zeros): every eighth function whose golden C is at most 30 KB, plus `main`, `print_row`, `_start`, `caseD_0`
/// and `sqlite3_test_control`. A release build compares all 1310.
const DEBUG_C_SUBSET: [&str; 167] = [
    "402000__init",
    "4025a0_main",
    "4026d0__start",
    "4027c0_print_row",
    "402880_sqlite3LookasideUsed",
    "402b90_sqlite3StrICmp",
    "403a00_dotlockCheckReservedLock",
    "403b50_memdbFetch",
    "403c10_memdbSleep",
    "403eb0_pcache1Rekey",
    "404280_walChecksumBytes",
    "4045e0_doubleToInt64",
    "404870_sqlite3WalkerDepthIncrease",
    "404a64_FUN_00404a64",
    "404d80_pragmaVtabRowid",
    "4052d0_noopStepFunc",
    "4059b0_sqlite3GetInt32",
    "406210_getDigits",
    "406750_unixCurrentTimeInt64",
    "406b10_estimateIndexWidth",
    "407310_walIndexClose",
    "407670_unixAccess",
    "407a70_sqlite3TableColumnToStorage.part.0",
    "407dc0_sqlite3DecOrHexToI64",
    "4083a0_setupLookaside",
    "408e50_sqlite3DbSpanDup",
    "409560_vdbePmaReadVarint.constprop.0",
    "40a5d0_resolveRemoveWindowsCb",
    "40aa20_whereOrInsert.isra.0",
    "40af10_sqlite3VdbeEnter.isra.0",
    "40b1a0_btreeParseCellPtrIndex",
    "40b4f0_sqlite3MemShutdown",
    "40b840_unixCurrentTime",
    "40bf10_computeYMD_HMS",
    "40c7d0_pcache1EnforceMaxPage",
    "40cde0_pcacheFetchFinishWithInit",
    "40d350_resizeIndexObject",
    "40d9d0_whereIndexExprTransColumn",
    "40e360_sqlite3WalEndReadTransaction",
    "40e8e0_sqlite3VdbeMemFinalize",
    "40eb60_sqlite3TransferBindings.isra.0",
    "40f100_selectRefEnter",
    "40f9c0_sqlite3TableLock",
    "40fe00_findElementWithHash",
    "4106e0_sqlite3RowSetDelete",
    "410ee0_isDupColumn",
    "411670_memdbFromDbSchema",
    "412110_sqlite3ExprDeleteNN",
    "412670_sqlite3WithDelete",
    "412d20_sqlite3DeleteTable",
    "4134b0_sqlite3ResetOneSchema",
    "413bf0_pager_write_changecounter.part.0",
    "414210_renameColumnElistNames.part.0",
    "414c50_vdbeMergeEngineLevel0",
    "415310_vdbeChangeP4Full",
    "415d40_sqlite3FindFunction",
    "416b50_sqlite3BitvecSet",
    "4176e0_pager_unlock",
    "4188e0_sqlite3VdbeMemExpandBlob",
    "4193b0_percent_rankInvFunc",
    "419670_rankStepFunc",
    "419aa0_countStep",
    "41a0c0_sumInverse",
    "41aa60_sqlite3PagerOpenWal",
    "41b9f0_sqlite3VtabCreateModule",
    "41c8d0_setResultStrOrError",
    "41ce40_sqlite3VdbeMakeReady",
    "41de30_growOp3",
    "41e700_sqlite3VdbeMultiLoad",
    "41ef00_sqlite3ChangeCookie.isra.0",
    "41f5c0_sqlite3VdbeAddParseSchemaOp",
    "41fe40_sqlite3SchemaGet",
    "420ac0_sqlite3ExprAnalyzeAggList",
    "421af0_sqlite3WindowDup",
    "422520_renameWalkTrigger",
    "422e80_generateOutputSubroutine",
    "424630_caseD_0",
    "424880_sqlite3_release_memory",
    "424bc0_sqlite3_str_appendall",
    "425090_sqlite3VdbeExpandSql",
    "425e40_nullifFunc",
    "428cb0_memdbFullPathname",
    "429230_errlogFunc",
    "429b10_sqlite3VdbeRecordCompareWithSkip",
    "42a9c0_btreeComputeFreeSpace",
    "42bb20_btreeInitPage",
    "42c410_pagerUndoCallback",
    "42cbe0_moveToLeftmost",
    "42d420_unixClose",
    "42dc30_unixFetch",
    "42ea00_sqlite3GetCollSeq",
    "4300f0_fkLookupParent",
    "431410_selectAddSubqueryTypeInfo",
    "432520_sqlite3AuthCheck",
    "433cc0_sqlite3AddDefaultValue",
    "434ae0_sqlite3TriggerStepSrc",
    "435a20_sqlite3ExprFunction",
    "4368e0_whereLoopAddVirtualOne",
    "438010_sqlite3ResolveExprNames",
    "4389c0_addWhereTerm",
    "43a960_sqlite3GenerateColumnNames",
    "43b6a0_checkPtrmap",
    "43cd00_valueFromExpr.constprop.0",
    "43e2f0_resolveOrderByTermToExprList",
    "43f580_sqlite3ExprImpliesExpr",
    "440b00_wherePathSolver.isra.0",
    "4438b0_gatherSelectWindowsCallback",
    "4439b0_sqlite3_clear_bindings",
    "444420_sqlite3_value_int64",
    "444650_sqlite3_value_nochange",
    "444930_sqlite3_result_int",
    "444c10_sqlite3_result_text16be",
    "445060_groupConcatFinalize",
    "445950_upperFunc",
    "446440_sqlite3_get_auxdata",
    "446840_sqlite3_column_double",
    "446e70_sqlite3_column_name16",
    "4472a0_sqlite3_bind_pointer",
    "447770_sqlite3_bind_parameter_name",
    "447930_sqlite3_stmt_status",
    "447b20_sqlite3_cancel_auto_extension",
    "447f40_sqlite3_keyword_name",
    "448c50_sqlite3_initialize",
    "4492e0_sqlite3_malloc64",
    "449780_sqlite3_auto_extension",
    "44da10_datetimeFunc",
    "44e050_sqlite3InvalidFunction",
    "44e7f0_instrFunc",
    "450250_sqlite3ViewGetColumnNames",
    "451400_pager_write",
    "452890_sqlite3PagerSavepoint.part.0",
    "453a00_accessPayload",
    "454470_sqlite3BtreeIndexMoveto",
    "454e00_sqlite3BtreeTableMoveto",
    "455750_newDatabase",
    "4568c0_sqlite3BtreeTransferRow",
    "45b410_sqlite3BtreeDelete",
    "45d060_unixFileControl",
    "460240_sqlite3PagerSetJournalMode",
    "462e20_sqlite3VdbeFreeCursor",
    "464620_sqlite3_blob_read",
    "4653b0_sqlite3_blob_close",
    "465990_sqlite3_set_last_insert_rowid",
    "465a90_sqlite3_busy_handler",
    "465cb0_sqlite3_overload_function",
    "465ea0_sqlite3_wal_autocheckpoint",
    "466480_sqlite3_extended_errcode",
    "466700_sqlite3_collation_needed16",
    "466940_sqlite3_test_control",
    "467380_sqlite3_create_filename",
    "469610_sqlite3CodeVerifySchemaAtToplevel",
    "46c5d0_sqlite3GenerateIndexKey",
    "4773f0_sqlite3ExprCodeCopy",
    "478760_codeExprOrVector",
    "47f360_windowAggStep.isra.0",
    "485340_fkScanChildren",
    "491160_sqlite3AnalysisLoad",
    "493bd0_sqlite3SrcListLookup",
    "4990b0_sqlite3CodeRowTriggerDirect",
    "4a4a80_dropColumnFunc",
    "4a6e00_sqlite3DropTriggerPtr",
    "4ab330_sqlite3CreateView",
    "4acdf0_sqlite3VtabFinishParse",
    "4b2fc0_sqlite3_prepare_v3",
    "4b3d10_sqlite3_serialize",
    "4b5980_attachFunc",
    "4b6c60_sqlite3_db_filename",
];

/// The functions whose C still differs from stock's.
const SQLITE_C_DIFFERENT: [&str; 0] = [];

/// The C of `sqlite-O2` against stock's decompiler window: every function in a release build, the fixed subset
/// [`DEBUG_C_SUBSET`] in a debug build (see the module documentation for why).
///
/// All 1310 are exact. `sqlite3_test_control` was the last difference: stock keeps the global `sqlite3PendingByte` in a
/// variable of the function (`uVar17 = sqlite3PendingByte;` before the `switch`, `sqlite3PendingByte = uVar17;` at the common
/// exit). The cause was that the symbol of a global data item was not *isolated*: `HighCodeSymbol` is type-locked,
/// `HighSymbol.isIsolated` is its type lock and `encodeHeader` sends `merge="false"`, so `Merge::mergeTestAdjacent` refuses
/// every speculative merge of a local with the global; ours merged the local into the global.
#[test]
fn sqlite_o2_c_against_the_stock_decompiler_window() {
    let Some(imported) = imported() else { return };
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join("elf/sqlite-O2.ghidra-c"));
    assert_eq!(gold.len(), 1310, "the golden C files are missing");
    let subset = cfg!(debug_assertions);
    let mut iface = DecompInterface::new();
    // The goldens come from `new DecompileOptions()` without `grabFromProgram`: `protoEvalModel` is `default`.
    let mut options = DecompileOptions::new();
    options.set_proto_eval_model("default");
    assert!(iface.set_options(options));
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let (mut total, mut exact, mut different) = (0, 0, Vec::new());
    let started = std::time::Instant::now();
    for (entry, name, stock) in &gold {
        let label = format!("{entry:x}_{name}");
        if subset && !DEBUG_C_SUBSET.contains(&label.as_str()) {
            continue;
        }
        // `GHIDRA_RS_C_ONLY=<substring>,<substring>` decompiles only the functions whose label contains one of them (triage).
        if let Ok(only) = std::env::var("GHIDRA_RS_C_ONLY") {
            if !only.split(',').any(|o| label.contains(o)) {
                continue;
            }
        }
        total += 1;
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        if !res.decompile_completed() {
            eprintln!("{label} failed: {:?}", res.get_error_message());
            different.push(label);
            continue;
        }
        let ours = trimmed(res.get_c_code().unwrap_or_default());
        if ours == trimmed(stock) {
            exact += 1;
        } else {
            if let Some(dir) = std::env::var_os("GHIDRA_RS_C_DIFF_OUT") {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(Path::new(&dir).join(format!("{label}.c")), &ours).unwrap();
            }
            let (a, b) = (ours.clone(), trimmed(stock));
            for (i, (x, y)) in a.lines().zip(b.lines()).enumerate() {
                if x != y {
                    eprintln!("{label} line {}\n  ours : {x}\n  stock: {y}", i + 1);
                    break;
                }
            }
            different.push(label);
        }
    }
    eprintln!("sqlite-O2 C output: {exact} of {total} exact, decompiling took {:?}; different: {different:?}", started.elapsed());
    if std::env::var_os("GHIDRA_RS_C_ONLY").is_some() {
        return;
    }
    assert_eq!(total, if subset { DEBUG_C_SUBSET.len() } else { 1310 }, "the subset names a function the golden lacks");
    assert_eq!(different, SQLITE_C_DIFFERENT, "the functions whose C differs from stock's changed");
    assert_eq!(exact, total - SQLITE_C_DIFFERENT.len());
}
