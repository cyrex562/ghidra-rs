//! Static libraries (Unix `ar` archives `.a`, Microsoft `.lib` archives) against stock Ghidra 12.2 (slice 24 round 13, task AR).
//!
//! Stock opens an archive as a file system and imports each member as its own program under `-recursive`
//! (`scripts/fixtures/gen_archive_golden.sh`). For every member the goldens are
//! `<archive>.members/<member>.ghidra-{functions,calls,frames,signatures,data,decompiler}.tsv` and
//! `<member>.ghidra-c/`, and `<archive>.ghidra-members.tsv` names each member's loader, language, compiler spec
//! and image base. Pins are measured values: an improvement and a regression both fail.

use std::path::{Path, PathBuf};

use ghidra_rs::app::decompiler::{DecompInterface, DecompileOptions};
use ghidra_rs::app::plugin::core::analysis::parity::{
    data_from_program, diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv,
    parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, rows_from_store, signatures_from_program,
    calls_from_store,
};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::program::model::listing::Program;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::archive_import::{archive_members, import_archive, ImportedArchiveMember};
use ghidra_ui_model::program_import::{import_elf, AnalysisMode};

/// `(directory, archive)` of every static-library fixture.
const ARCHIVES: [(&str, &str); 5] = [
    ("elf", "libshapes-x86_64.a"),
    ("elf", "libshapes-aarch64.a"),
    ("elf", "libshapes-thumb.a"),
    ("pe", "libshapes-x86_64.lib"),
    ("pe", "libshapes-x86.lib"),
];

fn fixtures() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

fn archive_path(dir: &str, archive: &str) -> PathBuf {
    fixtures().join(dir).join(archive)
}

/// The golden `<archive>.members/<member>.ghidra-<ext>` path.
fn golden(dir: &str, archive: &str, member: &str, ext: &str) -> PathBuf {
    fixtures().join(dir).join(format!("{archive}.members")).join(format!("{member}.ghidra-{ext}"))
}

fn read_golden(dir: &str, archive: &str, member: &str, ext: &str) -> String {
    std::fs::read_to_string(golden(dir, archive, member, &format!("{ext}.tsv"))).unwrap()
}

/// One row of `<archive>.ghidra-members.tsv`: (name, executable format, language, compiler spec, image base).
fn members_golden(dir: &str, archive: &str) -> Vec<[String; 5]> {
    let text = std::fs::read_to_string(fixtures().join(dir).join(format!("{archive}.ghidra-members.tsv"))).unwrap();
    text.lines()
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 5, "{l}");
            [f[0], f[1], f[2], f[3], f[4]].map(str::to_string)
        })
        .collect()
}

fn imported(test: &str, dir: &str, archive: &str, analysis: AnalysisMode) -> Option<Vec<ImportedArchiveMember>> {
    let dist = require_ghidra_distribution(test)?;
    Some(import_archive(&archive_path(dir, archive), &dist, analysis).unwrap())
}

/// The members stock Ghidra imports are the ones we list, with the loader's names.
#[test]
fn archives_list_the_members_stock_ghidra_imports() {
    for (dir, archive) in ARCHIVES {
        let bytes = std::fs::read(archive_path(dir, archive)).unwrap();
        let mut ours: Vec<String> = archive_members(&bytes).unwrap().into_iter().map(|m| m.name).collect();
        ours.sort();
        let stock: Vec<String> = members_golden(dir, archive).into_iter().map(|r| r[0].clone()).collect();
        assert_eq!(ours, stock, "{archive}");
        assert_eq!(ours.len(), 2, "{archive}");
    }
}

/// A `.lib` is the Microsoft layout (both linker members and the long names member, which resolves the
/// 27-character member name); a Unix `.a` is not.
#[test]
fn ms_libs_have_the_linker_members_and_unix_archives_do_not() {
    use ghidra_rs::app::util::bin::byte_array_provider::ByteArrayProvider;
    use ghidra_rs::app::util::bin::byte_provider::ByteProvider;
    use ghidra_rs::format::coff::archive::coff_archive_header::CoffArchiveHeader;
    use std::rc::Rc;
    for (dir, archive) in ARCHIVES {
        let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(std::fs::read(archive_path(dir, archive)).unwrap()));
        let header = CoffArchiveHeader::read(provider, &DummyMonitor).unwrap().unwrap();
        let is_lib = archive.ends_with(".lib");
        assert_eq!(header.is_ms_format(), is_lib, "{archive}");
        assert_eq!(header.first_linker_member().is_some(), true, "{archive}");
        assert_eq!(header.second_linker_member().is_some(), is_lib, "{archive}");
        assert!(header.long_name_member().is_some(), "{archive}");
        let names: Vec<&str> = header.archive_member_headers().iter().map(|m| m.name()).collect();
        assert!(names.contains(&"shapes_long_name_member.o") || names.contains(&"shapes_long_name_member.obj"), "{names:?}");
    }
}

/// Without `-recursive` stock fails on the archive itself ("No load spec found"): the single-file importers
/// reject it as not an object file of their format.
#[test]
fn the_archive_itself_is_not_an_object_file() {
    let Some(dist) = require_ghidra_distribution("the_archive_itself_is_not_an_object_file") else { return };
    let err = import_elf(&archive_path("elf", "libshapes-x86_64.a"), &dist, AnalysisMode::None).unwrap_err();
    assert!(err.contains("not an ELF file"), "{err}");
}

/// Each member imports as stock's program of that name: the same loader (executable format), language, compiler
/// spec and image base, with the member's own file name as the program name.
#[test]
fn members_import_with_stock_ghidras_loader_language_and_compiler_spec() {
    for (dir, archive) in ARCHIVES {
        let Some(members) = imported("members_import_with_stock_ghidras_loader_language_and_compiler_spec", dir, archive, AnalysisMode::None)
        else {
            return;
        };
        let mut rows = Vec::new();
        for m in &members {
            let p = m.program.as_ref().unwrap_or_else(|e| panic!("{archive}|{}: {e}", m.member.name));
            let db = p.live.as_ref().expect("the live program stays open").program();
            let program: &dyn Program = &**db;
            let base = program.get_image_base().unwrap().offset();
            rows.push([
                m.member.name.clone(),
                program.get_executable_format(),
                program.get_language_id().to_string(),
                program.get_compiler_spec_id().expect("a compiler spec").to_string(),
                format!("{base:08x}"),
            ]);
            assert_eq!(p.name, m.member.name);
        }
        rows.sort();
        let mut stock = members_golden(dir, archive);
        stock.sort();
        assert_eq!(rows, stock, "{archive}");
    }
}

fn parity_rows(db: &ProgramDB) -> Vec<ghidra_rs::app::plugin::core::analysis::parity::FunctionRow> {
    let functions = db.get_function_store();
    let functions = functions.read().unwrap();
    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let externals = db.get_external_store();
    let externals = externals.read().unwrap();
    rows_from_store(&functions, &symbols, &externals)
}

/// Golden row counts and the sizes of the differences, per member, as
/// `[functions, calls, frames, signatures, data rows,
///   function diffs (missing, extra, mismatched), call diffs (missing, extra), frame diffs (m, e, mm),
///   signature diffs (m, e, mm), data diffs (m, e, mm)]`.
fn measure(dir: &str, archive: &str, m: &ImportedArchiveMember) -> [usize; 19] {
    let p = m.program.as_ref().unwrap_or_else(|e| panic!("{archive}|{}: {e}", m.member.name));
    let db = p.live.as_ref().expect("the live program stays open").program();
    let name = &m.member.name;
    let g_functions = parse_functions_tsv(&read_golden(dir, archive, name, "functions")).unwrap();
    let g_calls = parse_calls_tsv(&read_golden(dir, archive, name, "calls")).unwrap();
    let g_frames = parse_frames_tsv(&read_golden(dir, archive, name, "frames")).unwrap();
    let g_signatures = parse_signatures_tsv(&read_golden(dir, archive, name, "signatures")).unwrap();
    let g_data = parse_data_tsv(&read_golden(dir, archive, name, "data")).unwrap();
    let functions = diff_functions(&g_functions, &parity_rows(db));
    let references = db.get_reference_store();
    let references = references.read().unwrap();
    let (calls_missing, calls_extra) = diff_calls(&g_calls, &calls_from_store(&references));
    let frames = diff_frames(&g_frames, &frames_from_store(db));
    let signatures = diff_signatures(&g_signatures, &signatures_from_program(db));
    let data = diff_data(&g_data, &data_from_program(db));
    [
        g_functions.len(),
        g_calls.len(),
        g_frames.len(),
        g_signatures.len(),
        g_data.len(),
        functions.missing.len(),
        functions.extra.len(),
        functions.mismatched.len(),
        calls_missing.len(),
        calls_extra.len(),
        frames.missing.len(),
        frames.extra.len(),
        frames.mismatched.len(),
        signatures.missing.len(),
        signatures.extra.len(),
        signatures.mismatched.len(),
        data.missing.len(),
        data.extra.len(),
        data.mismatched.len(),
    ]
}

/// Functions, calls, frames, signatures and defined data of every member after the default analysis, against
/// stock's analysis of the same member (pins per archive and member, in the order of `<archive>.ghidra-members.tsv`).
#[test]
fn default_analysis_matches_stock_ghidra_on_the_archive_members() {
    // every difference count is zero: functions, calls, frames, signatures and data are stock's, member by member
    let pins: [[[usize; 19]; 2]; 5] = [
        [[9, 14, 7, 11, 88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [41, 115, 36, 46, 361, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
        [[9, 15, 7, 11, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [41, 103, 36, 46, 271, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
        [[9, 13, 7, 11, 47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [43, 92, 36, 50, 153, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
        [[9, 15, 6, 12, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [40, 109, 34, 46, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
        [[9, 15, 6, 12, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [41, 103, 33, 49, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
    ];
    let mut failures = Vec::new();
    for ((dir, archive), pin) in ARCHIVES.into_iter().zip(pins) {
        let Some(members) =
            imported("default_analysis_matches_stock_ghidra_on_the_archive_members", dir, archive, AnalysisMode::Default)
        else {
            return;
        };
        let order: Vec<String> = members_golden(dir, archive).into_iter().map(|r| r[0].clone()).collect();
        for (name, pin) in order.iter().zip(pin) {
            let m = members.iter().find(|m| &m.member.name == name).unwrap_or_else(|| panic!("{archive}: no member {name}"));
            let got = measure(dir, archive, m);
            eprintln!("PIN {archive} {name} {got:?}");
            if got != pin {
                failures.push(format!("{archive}|{name}: {got:?}, pinned {pin:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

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

fn trimmed(text: &str) -> String {
    text.trim_matches('\n').lines().map(str::trim_end).collect::<Vec<_>>().join("\n")
}

fn squeezed(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// `(total, exact, whitespace-insensitive)` C functions of a member against the golden `<member>.ghidra-c/`, and
/// the labels (`<entry>_<name>`) of the functions that differ by more than whitespace.
fn compare_c(dir: &str, archive: &str, m: &ImportedArchiveMember) -> ((usize, usize, usize), Vec<String>) {
    let p = m.program.as_ref().unwrap_or_else(|e| panic!("{archive}|{}: {e}", m.member.name));
    let program = p.live.as_ref().expect("a live program").program();
    let gold = golden_c(&golden(dir, archive, &m.member.name, "c"));
    let mut iface = DecompInterface::new();
    // The goldens come from `new DecompileOptions()`: the default prototype evaluation model.
    let mut options = DecompileOptions::new();
    options.set_proto_eval_model("default");
    assert!(iface.set_options(options));
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let only: Vec<String> = std::env::var("GHIDRA_RS_C_ONLY").map(|v| v.split(',').map(str::to_string).collect()).unwrap_or_default();
    let (mut exact, mut normalised, mut different) = (0, 0, Vec::new());
    for (entry, name, stock) in &gold {
        let label = format!("{entry:x}_{name}");
        if !only.is_empty() && !only.iter().any(|o| label.contains(o.as_str())) {
            continue;
        }
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        if !res.decompile_completed() {
            eprintln!("{label} failed: {:?}", res.get_error_message());
            different.push(label);
            continue;
        }
        let (ours, stock) = (trimmed(res.get_c_code().unwrap_or_default()), trimmed(stock));
        if ours == stock {
            exact += 1;
            normalised += 1;
        }
        else if squeezed(&ours) == squeezed(&stock) {
            normalised += 1;
        }
        else {
            different.push(label);
        }
    }
    ((gold.len(), exact, normalised), different)
}

/// The C the decompiler prints for each member's functions against stock's decompiler window: `(total, exact,
/// whitespace-insensitive)` floors per archive and member (the order of `<archive>.ghidra-members.tsv`).
#[test]
fn members_c_against_the_stock_decompiler_window() {
    // every function of every member prints exactly as stock's
    let floors: [[(usize, usize, usize); 2]; 5] = [
        [(7, 7, 7), (36, 36, 36)],
        [(7, 7, 7), (36, 36, 36)],
        [(7, 7, 7), (36, 36, 36)],
        [(6, 6, 6), (34, 34, 34)],
        [(6, 6, 6), (33, 33, 33)],
    ];
    let mut failures = Vec::new();
    for ((dir, archive), floor) in ARCHIVES.into_iter().zip(floors) {
        let Some(members) =
            imported("members_c_against_the_stock_decompiler_window", dir, archive, AnalysisMode::Default)
        else {
            return;
        };
        let order: Vec<String> = members_golden(dir, archive).into_iter().map(|r| r[0].clone()).collect();
        for (name, floor) in order.iter().zip(floor) {
            let m = members.iter().find(|m| &m.member.name == name).unwrap_or_else(|| panic!("{archive}: no member {name}"));
            let (got, different) = compare_c(dir, archive, m);
            eprintln!("C {archive} {name} {got:?} different: {different:?}");
            if got != floor {
                failures.push(format!("{archive}|{name}: {got:?}, pinned {floor:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
