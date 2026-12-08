//! Differential test: ghidra-rs Function ID database access against what stock Ghidra answers.
//!
//! `tests/fixtures/fid/fid-oracle.tsv` is the output of `scripts/fixtures/fid_oracle/FidOracle.java`
//! run in a real Ghidra 12.2 over the shipped `Ghidra/Features/FunctionID/data/*.fidbf` files (see
//! the README beside the script). This test asks the Rust port the same questions of the same
//! files and compares every answer: the file list, each library record, `FidFile.canProcess`, the
//! function records each query returns (in order), and `findFullHashValueAtOrAfter`.
//!
//! The databases stay in the Ghidra distribution; without one (see `ghidra_distribution`) the test
//! skips with a message.

use std::collections::HashMap;
use std::sync::Arc;

use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::feature::fid::db::fid_db::FidDB;
use ghidra_rs::feature::fid::db::fid_file::FidFile;
use ghidra_rs::feature::fid::db::fid_file_manager::FidFileManager;
use ghidra_rs::feature::fid::db::fid_program_id::FidProgramID;
use ghidra_rs::feature::fid::db::function_record::FunctionRecord;
use ghidra_rs::feature::fid::db::library_record::LibraryRecord;
use ghidra_rs::feature::fid::hash::fid_hash_quad::FidHashQuad;
use ghidra_rs::program::model::lang::compiler_spec_id::CompilerSpecID;
use ghidra_rs::program::model::lang::language_id::LanguageID;

const ORACLE: &str = include_str!("fixtures/fid/fid-oracle.tsv");
const QUERIED_FILE: &str = "vs2019_x64.fidbf";

fn dash(s: Option<&str>) -> String {
    s.unwrap_or("-").to_string()
}

fn func_line(f: &FunctionRecord, db: &FidDB) -> String {
    let lib = db.get_library_for_function(f).expect("library of function");
    let b = |v: bool| if v { "1" } else { "0" };
    let flags = format!(
        "{}{}{}{}{}",
        b(f.has_terminator()),
        b(f.auto_pass()),
        b(f.auto_fail()),
        b(f.is_force_specific()),
        b(f.is_force_relation())
    );
    [
        "FUNC".to_string(),
        f.get_id().to_string(),
        f.get_name(),
        format!("{:x}", f.full_hash()),
        format!("{:x}", f.specific_hash()),
        f.code_unit_size().to_string(),
        f.specific_hash_additional_size().to_string(),
        flags,
        format!("{:x}", f.get_entry_point()),
        f.get_domain_path(),
        lib.get_library_family_name().to_string(),
        lib.get_library_version().to_string(),
        lib.get_library_variant().to_string(),
    ]
    .join("\t")
}

fn library_line(file: &str, lib: &LibraryRecord) -> String {
    [
        "LIBRARY".to_string(),
        file.to_string(),
        lib.get_library_id().to_string(),
        lib.get_library_family_name().to_string(),
        lib.get_library_version().to_string(),
        lib.get_library_variant().to_string(),
        lib.get_ghidra_version().to_string(),
        lib.get_ghidra_language_id().get_id_as_string().to_string(),
        lib.get_ghidra_language_version().to_string(),
        lib.get_ghidra_language_minor_version().to_string(),
        dash(lib.get_ghidra_compiler_spec_id()),
        dash(lib.get_ghidra_source_language_id()),
    ]
    .join("\t")
}

fn parse_hex(s: &str) -> i64 {
    u64::from_str_radix(s, 16).expect("hex") as i64
}

#[test]
fn shipped_function_id_databases_answer_as_ghidra_does() {
    let Some(dist) = require_ghidra_distribution("shipped_function_id_databases_answer_as_ghidra_does") else {
        return;
    };
    let manager = FidFileManager::for_distribution(Some(dist));
    let files: Vec<Arc<FidFile>> = manager.get_fid_files();
    let by_name: HashMap<String, Arc<FidFile>> = files.iter().map(|f| (f.get_name(), Arc::clone(f))).collect();

    // the oracle's own sections are checked line by line, in order
    let mut lines = ORACLE.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).peekable();
    let mut file_names = Vec::new();
    let mut checked = 0usize;
    let mut current_db: Option<Arc<FidDB>> = None;
    let mut current_file = String::new();
    let mut expected_funcs: Vec<String> = Vec::new();
    let mut actual_funcs: Vec<String> = Vec::new();
    let mut query_label = String::new();

    let mut finish_query = |expected: &mut Vec<String>, actual: &mut Vec<String>, label: &str| {
        assert_eq!(actual, expected, "query {label}");
    };

    let queried = by_name.get(QUERIED_FILE).expect("queried file present");
    let query_db = queried.get_fid_db(false).expect("open queried db");

    while let Some(line) = lines.next() {
        let cols: Vec<&str> = line.split('\t').collect();
        match cols[0] {
            "FILE" => {
                finish_query(&mut expected_funcs, &mut actual_funcs, &query_label);
                expected_funcs.clear();
                actual_funcs.clear();
                if let Some(db) = current_db.take() {
                    db.close();
                }
                let file = by_name.get(cols[1]).unwrap_or_else(|| panic!("file {} missing", cols[1]));
                assert_eq!(file.is_installed().to_string(), cols[2], "{} installed", cols[1]);
                assert_eq!(file.is_active().to_string(), cols[3], "{} active", cols[1]);
                file_names.push(cols[1].to_string());
                current_file = cols[1].to_string();
                current_db = Some(file.get_fid_db(false).expect("open db"));
                checked += 1;
            }
            "LIBRARY" => {
                let db = current_db.as_ref().unwrap();
                let id: i64 = cols[2].parse().unwrap();
                let lib = db
                    .get_all_libraries()
                    .into_iter()
                    .find(|l| l.get_library_id() == id)
                    .unwrap_or_else(|| panic!("library {id} missing from {}", cols[1]));
                assert_eq!(library_line(&current_file, &lib), line);
                checked += 1;
            }
            "CANPROCESS" => {
                let file = &by_name[cols[1]];
                let id = FidProgramID::new(
                    LanguageID::new(cols[2]).unwrap(),
                    Some(CompilerSpecID::new(Some(cols[3]))),
                    None,
                );
                assert_eq!(file.can_process(&id).to_string(), cols[4], "{line}");
                checked += 1;
            }
            "QUERY" => {
                finish_query(&mut expected_funcs, &mut actual_funcs, &query_label);
                expected_funcs.clear();
                actual_funcs.clear();
                query_label = format!("{} {}", cols[1], cols[2]);
                let db = &query_db;
                let result: Vec<Arc<FunctionRecord>> = match cols[1] {
                    "LIBRARY_AND_NAME" => {
                        let (id, name) = cols[2].split_once('|').unwrap();
                        let id: i64 = id.parse().unwrap();
                        let lib = db.get_all_libraries().into_iter().find(|l| l.get_library_id() == id).unwrap();
                        db.find_functions_by_library_and_name(&lib, name).unwrap_or_default()
                    }
                    "NAME_SUBSTRING" => db.find_functions_by_name_substring(cols[2]).unwrap_or_default(),
                    "FULL_HASH" => db.find_functions_by_full_hash(parse_hex(cols[2])).unwrap_or_default(),
                    "SPECIFIC_HASH" => db.find_functions_by_specific_hash(parse_hex(cols[2])).unwrap_or_default(),
                    "ID" => db.get_function_by_id(cols[2].parse().unwrap()).into_iter().collect(),
                    "DOMAIN_PATH_SUBSTRING" => db.find_functions_by_domain_path_substring(cols[2]).unwrap_or_default(),
                    other => panic!("unknown query kind {other}"),
                };
                assert_eq!(result.len().to_string(), cols[3], "result count of {query_label}");
                actual_funcs = result.iter().map(|f| func_line(f, db)).collect();
                checked += 1;
            }
            "FUNC" => {
                expected_funcs.push(line.to_string());
            }
            "HASHAT" => {
                finish_query(&mut expected_funcs, &mut actual_funcs, &query_label);
                expected_funcs.clear();
                actual_funcs.clear();
                let got = query_db.find_full_hash_value_at_or_after(parse_hex(cols[1]));
                let got = got.map_or("null".to_string(), |v| format!("{:x}", v as u64));
                assert_eq!(got, cols[2], "findFullHashValueAtOrAfter({})", cols[1]);
                checked += 1;
            }
            other => panic!("unknown oracle row {other}"),
        }
    }
    finish_query(&mut expected_funcs, &mut actual_funcs, &query_label);
    let oracle_files: Vec<&str> = ORACLE.lines().filter(|l| l.starts_with("FILE\t")).map(|l| l.split('\t').nth(1).unwrap()).collect();
    assert_eq!(files.iter().map(|f| f.get_name()).collect::<Vec<_>>(), oracle_files, "the file list");
    assert!(checked > 150, "only {checked} oracle rows checked");
}
