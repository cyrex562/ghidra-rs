//! Function ID hashes (slice 15, task H1): the `FidHashQuad` (code unit size, full hash, specific hash
//! addend, specific hash) our `MessageDigestFidHasher` computes for every function of our default analysis of
//! `features-msvc-O0.exe` and `features-msvc-O2.exe`, against what stock Ghidra 12.2's
//! `FidService.hashFunction` computes after its own default analysis (the goldens
//! `ghidra-rs/tests/fixtures/pe/<name>.ghidra-fid-hashes.tsv`, written by `scripts/fixtures/fid_hash_oracle`).
//!
//! Every comparison pins the exact number of rows in each outcome; a count that is not the pinned one fails, so
//! a fix shows up as a failing test that asks for the pin to change, and a regression fails it too. The
//! differing rows are printed (run with `--nocapture`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::feature::fid::db::fid_query_service::FidQueryService;
use ghidra_rs::feature::fid::hash::{FidHashQuad, FidHashQuadImpl, X86InstructionSkipper};
use ghidra_rs::feature::fid::service::fid_service::FidService;
use ghidra_rs::feature::seam_stubs::{FidFileManager, GetFidDbError};
use ghidra_rs::program::model::lang::language::Language;
use ghidra_ui_model::program_import::{import_pe, AnalysisMode};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

/// A file manager with no FID databases: hashing needs none.
struct NoDatabases;

impl FidFileManager for NoDatabases {
    fn can_query(&self, _language: &dyn Language) -> bool {
        false
    }

    fn open_fid_query_service(&self, _language: &dyn Language, _open_for_update: bool) -> Result<FidQueryService, GetFidDbError> {
        Err(GetFidDbError::Io(std::io::Error::other("no databases installed")))
    }
}

/// One row of a golden: the hash of a function, or `None` where stock rejected it.
type Row = Option<FidHashQuadImpl>;

/// Parses `<name>.ghidra-fid-hashes.tsv` into entry (lowercase hex, as stock prints it) -> row.
fn parse_golden(text: &str) -> BTreeMap<String, Row> {
    let mut rows = BTreeMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 6, "a golden row has six columns: {line}");
        let row = match cols[1] {
            "hashed" => Some(FidHashQuadImpl::new(
                cols[2].parse().unwrap(),
                u64::from_str_radix(cols[3], 16).unwrap() as i64,
                cols[4].parse().unwrap(),
                u64::from_str_radix(cols[5], 16).unwrap() as i64,
            )),
            "rejected" => None,
            other => panic!("unknown status {other}"),
        };
        assert!(rows.insert(cols[0].to_string(), row).is_none(), "{} appears twice", cols[0]);
    }
    rows
}

/// How our hashes compare with the golden, by function.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    /// Functions in the golden.
    golden: usize,
    /// Functions stock rejected as too short.
    golden_rejected: usize,
    /// Functions only the golden has / only we have.
    missing: usize,
    extra: usize,
    /// Functions both hash to the same quad, or both reject.
    same: usize,
    /// Functions stock hashed that we rejected / stock rejected that we hashed.
    we_rejected: usize,
    we_hashed: usize,
    /// Functions both hashed, to different quads: of those, the ones whose code unit size differs, whose full
    /// hash differs, whose specific hash addend differs and whose specific hash differs.
    different: usize,
    different_size: usize,
    different_full: usize,
    different_addend: usize,
    different_specific: usize,
}

fn measure(test: &str, fixture: &str) -> Option<Outcome> {
    let dist = require_ghidra_distribution(test)?;
    let imported = import_pe(&fixtures().join("pe").join(fixture), &dist, AnalysisMode::Default).unwrap();
    let program = Arc::clone(imported.live.as_ref().expect("a live program").program());
    let golden = parse_golden(
        &std::fs::read_to_string(fixtures().join("pe").join(format!("{fixture}.ghidra-fid-hashes.tsv"))).unwrap(),
    );

    // stock's FidService finds X86InstructionSkipper through the ClassSearcher
    let service = FidService::new(Arc::new(NoDatabases), vec![Arc::new(X86InstructionSkipper)]);
    let ours: BTreeMap<String, Row> = {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        functions
            .functions()
            .filter(|f| !f.is_external())
            .map(|f| {
                let entry = format!("{:08x}", f.entry().offset());
                (entry, service.hash_function(&program, f).unwrap())
            })
            .collect()
    };

    let mut outcome = Outcome {
        golden: golden.len(),
        golden_rejected: golden.values().filter(|r| r.is_none()).count(),
        missing: 0,
        extra: 0,
        same: 0,
        we_rejected: 0,
        we_hashed: 0,
        different: 0,
        different_size: 0,
        different_full: 0,
        different_addend: 0,
        different_specific: 0,
    };
    for (entry, stock) in &golden {
        match (stock, ours.get(entry)) {
            (_, None) => {
                outcome.missing += 1;
                eprintln!("{fixture} {entry}: not a function of ours");
            }
            (None, Some(None)) => outcome.same += 1,
            (Some(s), Some(Some(o))) if s == o => outcome.same += 1,
            (Some(s), Some(None)) => {
                outcome.we_rejected += 1;
                eprintln!("{fixture} {entry}: stock {s}, ours rejected");
            }
            (None, Some(Some(o))) => {
                outcome.we_hashed += 1;
                eprintln!("{fixture} {entry}: stock rejected, ours {o}");
            }
            (Some(s), Some(Some(o))) => {
                outcome.different += 1;
                outcome.different_size += usize::from(s.code_unit_size() != o.code_unit_size());
                outcome.different_full += usize::from(s.full_hash() != o.full_hash());
                outcome.different_addend += usize::from(s.specific_hash_additional_size() != o.specific_hash_additional_size());
                outcome.different_specific += usize::from(s.specific_hash() != o.specific_hash());
                eprintln!("{fixture} {entry}: stock {s}, ours {o}");
            }
        }
    }
    for entry in ours.keys().filter(|e| !golden.contains_key(*e)) {
        outcome.extra += 1;
        eprintln!("{fixture} {entry}: not a function of stock's");
    }
    Some(outcome)
}

#[test]
fn features_msvc_o0_fid_hashes_against_stock_ghidra() {
    let Some(outcome) = measure("features_msvc_o0_fid_hashes_against_stock_ghidra", "features-msvc-O0.exe") else { return };
    eprintln!("features-msvc-O0.exe: {outcome:#?}");
    assert_eq!(outcome, PIN_O0);
}

#[test]
fn features_msvc_o2_fid_hashes_against_stock_ghidra() {
    let Some(outcome) = measure("features_msvc_o2_fid_hashes_against_stock_ghidra", "features-msvc-O2.exe") else { return };
    eprintln!("features-msvc-O2.exe: {outcome:#?}");
    assert_eq!(outcome, PIN_O2);
}

const PIN_O0: Outcome = Outcome {
    golden: 122,
    golden_rejected: 45,
    missing: 0,
    extra: 0,
    same: 122,
    we_rejected: 0,
    we_hashed: 0,
    different: 0,
    different_size: 0,
    different_full: 0,
    different_addend: 0,
    different_specific: 0,
};

const PIN_O2: Outcome = Outcome {
    golden: 117,
    golden_rejected: 45,
    missing: 0,
    extra: 0,
    same: 117,
    we_rejected: 0,
    we_hashed: 0,
    different: 0,
    different_size: 0,
    different_full: 0,
    different_addend: 0,
    different_specific: 0,
};
