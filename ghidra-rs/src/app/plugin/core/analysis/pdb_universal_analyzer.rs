//! Port of `ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer` ("PDB Universal"): applies the PDB of a PE
//! program -- its data types, and the names, signatures and data types of its functions and data -- to the
//! program.
//!
//! The analyzer is a byte analyzer that runs just after format analysis, on by default, and supports one time
//! analysis. It only analyzes a program once (the program records `PDB Loaded`).
//!
//! The PDB is the file the executable's CodeView debug record (`RSDS`: a GUID, an age and a path) names, found in
//! the directory of the executable file the program was imported from, and used when its GUID and age are the
//! record's.
//!
//! # Not ported
//!
//! * The symbol server search (`PdbPlugin.findPdb` with `FindOption`s: the local symbol store, the configured
//!   servers, the program's `PDB File` option and the force-load options): only the executable's directory is
//!   searched.
//! * The follow-on commands `ProcessPdbFunctionInternalsCommand` and `PdbReportingBackgroundCommand` (see
//!   [`DefaultPdbApplicator`](crate::app::util::pdb::pdbapplicator::default_pdb_applicator::DefaultPdbApplicator)).
//! * The analyzer options (`Search remote symbol servers`, `PDB Reader Options`, `PDB Applicator Options`):
//!   the defaults apply.
//! * The legacy XML based `PdbAnalyzer`, and PDB files of the 2.00 format.

use std::path::{Path, PathBuf};

use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::opinion::pe_loader::PE_NAME;
use crate::app::util::pdb::pdbapplicator::default_pdb_applicator::DefaultPdbApplicator;
use crate::format::pdb::pdb_parser_constants::PDB_LOADED;
use crate::format::pdb2::pdbreader::abstract_pdb::AbstractPdb;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// `PdbUniversalAnalyzer.NAME`.
pub const PDB_UNIVERSAL_ANALYZER_NAME: &str = "PDB Universal";
/// `PdbUniversalAnalyzer.DESCRIPTION`.
pub const PDB_UNIVERSAL_ANALYZER_DESCRIPTION: &str = "Platform-independent PDB analyzer (No XML support).\nNOTE: still undergoing development, so options may change.\nPDB Symbol Server searching is configured in Edit -> Symbol Server Config.\n";

/// What the CodeView debug record of a PE file names: the PDB's GUID (as the 16 bytes the record holds), age and
/// path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeViewPdbInfo {
    /// The PDB's GUID.
    pub guid: [u8; 16],
    /// The PDB's age.
    pub age: u32,
    /// The PDB's path as the linker wrote it.
    pub path: String,
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    data.get(at..at + 2).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

/// The CodeView (`RSDS`) debug record of the PE file `bytes`, if it has one: the debug directory
/// (`IMAGE_DEBUG_DIRECTORY` of type 2) read through the data directory of the optional header.
pub fn code_view_pdb_info(bytes: &[u8]) -> Option<CodeViewPdbInfo> {
    let pe = u32_at(bytes, 0x3c)?;
    if bytes.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let sections = u16_at(bytes, pe + 6)?;
    let optional_size = u16_at(bytes, pe + 20)?;
    let optional = pe + 24;
    let data_directories = match u16_at(bytes, optional)? {
        0x10b => optional + 96,
        0x20b => optional + 112,
        _ => return None,
    };
    let debug_rva = u32_at(bytes, data_directories + 6 * 8)?;
    let debug_size = u32_at(bytes, data_directories + 6 * 8 + 4)?;
    if debug_rva == 0 {
        return None;
    }
    let section_table = optional + optional_size;
    let to_file_offset = |rva: usize| -> Option<usize> {
        (0..sections).find_map(|i| {
            let section = section_table + i * 40;
            let size = u32_at(bytes, section + 8)?.max(u32_at(bytes, section + 16)?);
            let virtual_address = u32_at(bytes, section + 12)?;
            let raw = u32_at(bytes, section + 20)?;
            (rva >= virtual_address && rva < virtual_address + size).then(|| raw + (rva - virtual_address))
        })
    };
    let directory = to_file_offset(debug_rva)?;
    for entry in 0..debug_size / 28 {
        let at = directory + entry * 28;
        if u32_at(bytes, at + 12)? != 2 {
            continue;
        }
        let raw = u32_at(bytes, at + 24)?;
        let record = bytes.get(raw..)?;
        if record.get(..4)? != b"RSDS" {
            continue;
        }
        let guid: [u8; 16] = record.get(4..20)?.try_into().ok()?;
        let age = u32_at(record, 20)? as u32;
        let rest = record.get(24..)?;
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        return Some(CodeViewPdbInfo { guid, age, path: String::from_utf8_lossy(&rest[..end]).into_owned() });
    }
    None
}

/// Whether the PDB file `candidate` is the PDB the record `info` names (`LocalSymbolStore.hasSymbolFileInfoMatch` with no
/// find options): the GUID of its information stream is the record's and its age (`AbstractPdb.getIdentifiers`) is the
/// record's. A file that is not a readable PDB matches nothing.
fn pdb_matches(candidate: &Path, info: &CodeViewPdbInfo) -> bool {
    let Ok(bytes) = std::fs::read(candidate) else { return false };
    matches!(AbstractPdb::identifiers(&bytes), Ok((guid, age)) if guid == info.guid && age == info.age)
}

/// The PDB file of the executable at `executable` (`PdbAnalyzerCommon.findPdb` through `SameDirSymbolStore.find`): the
/// file of the CodeView record's name in the executable's directory when its GUID and age are the record's; failing
/// that, the executable's own name with `.pdb` appended, and its base name with `.pdb`, under the same identity check.
/// A PDB of another build (GUID or age differ) is never returned.
pub fn find_pdb(executable: &Path, info: &CodeViewPdbInfo) -> Option<PathBuf> {
    let directory = executable.parent()?;
    let recorded = info.path.rsplit(['\\', '/']).next().filter(|n| !n.is_empty());
    let program_name = executable.file_name()?.to_string_lossy().into_owned();
    let base_name = Path::new(&program_name).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let alternatives = [format!("{program_name}.pdb"), format!("{base_name}.pdb")];
    recorded
        .map(str::to_owned)
        .into_iter()
        .chain(alternatives)
        .map(|name| directory.join(name))
        .find(|candidate| candidate.is_file() && pdb_matches(candidate, info))
}

/// The PDB Universal analyzer. See the module docs.
pub struct PdbUniversalAnalyzer {
    base: AbstractAnalyzerBase,
}

impl PdbUniversalAnalyzer {
    /// `PdbUniversalAnalyzer()`.
    pub fn new() -> Self {
        let mut base =
            AbstractAnalyzerBase::new(PDB_UNIVERSAL_ANALYZER_NAME, PDB_UNIVERSAL_ANALYZER_DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_default_enablement(true);
        base.set_priority(AnalysisPriority::format_analysis().after());
        base.set_supports_one_time_analysis(true);
        PdbUniversalAnalyzer { base }
    }

    /// `PdbUniversalAnalyzer.doAnalysis`'s first phase over the PDB at `pdb_file`: the types and the main symbols.
    fn apply_pdb(
        db: &ProgramDB,
        pdb_file: &Path,
        log: &mut MessageLog,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, CancelledException> {
        let bytes = match std::fs::read(pdb_file) {
            Ok(bytes) => bytes,
            Err(error) => {
                log.append_msg(format!("Issue processing PDB file:  {}:\n   {error}", pdb_file.display()));
                return Ok(false);
            }
        };
        monitor.set_message(&format!("PDB: Parsing {}...", pdb_file.display()));
        let pdb = match AbstractPdb::parse(&bytes) {
            Ok(pdb) => pdb,
            Err(error) => {
                log.append_msg(format!("Issue processing PDB file:  {}:\n   {error}", pdb_file.display()));
                return Ok(false);
            }
        };
        let file_name = pdb_file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let Some(mut applicator) = DefaultPdbApplicator::new(&pdb, &file_name, db) else {
            log.append_msg("PDB: the program has no image base".to_string());
            return Ok(false);
        };
        let result = applicator.apply_data_types_and_main_symbols(monitor);
        for message in applicator.log() {
            Msg::info("PdbUniversalAnalyzer", &message);
        }
        result?;
        db.set_program_info_flag(PDB_LOADED);
        Ok(true)
    }
}

impl Default for PdbUniversalAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for PdbUniversalAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        _set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let executable = program.get_executable_path();
        let Some(db) = program.as_program_db() else { return Ok(false) };

        if db.is_program_info_flag_set(PDB_LOADED) {
            Msg::info("PdbUniversalAnalyzer", &"Skipping PDB analysis since it has previously run.");
            return Ok(true);
        }

        let executable = PathBuf::from(executable);
        let info = std::fs::read(&executable).ok().and_then(|bytes| code_view_pdb_info(&bytes));
        let Some(info) = info else {
            Msg::info("PdbUniversalAnalyzer", &"Skipping PDB processing: missing PDB information in program metadata");
            return Ok(false);
        };
        let Some(pdb_file) = find_pdb(&executable, &info) else {
            Msg::info("PdbUniversalAnalyzer", &"Skipping PDB processing: failed to locate PDB file in configured locations");
            log.append_msg(format!("{PDB_UNIVERSAL_ANALYZER_NAME}: Warning: Could not find an appropriate PDB file; see log"));
            return Ok(false);
        };
        Msg::info("PdbUniversalAnalyzer", &format!("PDB analyzer parsing file: {}", pdb_file.display()));
        Self::apply_pdb(db, &pdb_file, log, monitor)
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        program.get_executable_format().contains(PE_NAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::analyzer::Analyzer;

    #[test]
    fn the_analyzer_is_a_default_on_one_time_byte_analyzer_just_after_format_analysis() {
        let analyzer = PdbUniversalAnalyzer::new();
        assert_eq!(Analyzer::get_name(&analyzer), "PDB Universal");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::ByteAnalyzer);
        assert!(analyzer.base().default_enablement());
        assert!(Analyzer::supports_one_time_analysis(&analyzer));
        assert_eq!(
            Analyzer::get_priority(&analyzer).priority(),
            AnalysisPriority::format_analysis().after().priority()
        );
    }

    /// A PE32+ image with one section holding a debug directory with one CodeView record.
    fn pe_with_code_view(path: &str) -> Vec<u8> {
        let mut image = vec![0u8; 0x400];
        image[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        image[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        image[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let optional = 0x98;
        image[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        // debug data directory: rva 0x1000, size 28
        let directory = optional + 112 + 6 * 8;
        image[directory..directory + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        image[directory + 4..directory + 8].copy_from_slice(&28u32.to_le_bytes());
        // one section: rva 0x1000, size 0x200, raw 0x200
        let section = optional + 240;
        image[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
        image[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        image[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        image[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        // the debug directory at the section's start; the record at 0x300
        image[0x200 + 12..0x200 + 16].copy_from_slice(&2u32.to_le_bytes());
        image[0x200 + 24..0x200 + 28].copy_from_slice(&0x300u32.to_le_bytes());
        image[0x300..0x304].copy_from_slice(b"RSDS");
        image[0x304..0x314].copy_from_slice(&[7u8; 16]);
        image[0x314..0x318].copy_from_slice(&3u32.to_le_bytes());
        image[0x318..0x318 + path.len()].copy_from_slice(path.as_bytes());
        image
    }

    #[test]
    fn the_code_view_record_names_the_guid_age_and_path_of_the_pdb() {
        let info = code_view_pdb_info(&pe_with_code_view("C:\\build\\app.pdb")).unwrap();
        assert_eq!((info.guid, info.age, info.path.as_str()), ([7; 16], 3, "C:\\build\\app.pdb"));
    }

    #[test]
    fn an_image_without_a_debug_directory_names_no_pdb() {
        let mut image = pe_with_code_view("app.pdb");
        let directory = 0x98 + 112 + 6 * 8;
        image[directory..directory + 8].fill(0);
        assert_eq!(code_view_pdb_info(&image), None);
        assert_eq!(code_view_pdb_info(b"MZ"), None);
    }

    #[test]
    fn a_file_that_is_not_a_pdb_or_is_missing_names_no_pdb() {
        let directory = std::env::temp_dir().join(format!("pdb_universal_{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("app.pdb"), b"x").unwrap();
        let info = CodeViewPdbInfo { guid: [0; 16], age: 1, path: "C:\\build\\app.pdb".into() };
        assert_eq!(find_pdb(&directory.join("app.exe"), &info), None, "a file that is no PDB has no identity");
        let missing = CodeViewPdbInfo { guid: [0; 16], age: 1, path: "other.pdb".into() };
        assert_eq!(find_pdb(&directory.join("app.exe"), &missing), None);
        std::fs::remove_file(directory.join("app.pdb")).unwrap();
        let _ = std::fs::remove_dir(&directory);
    }

    fn pe_fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pe").join(name)
    }

    fn scratch(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("pdb_universal_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    /// The record of a fixture image, and the image copied into `directory`.
    fn fixture_in(directory: &Path, image: &str) -> (PathBuf, CodeViewPdbInfo) {
        let bytes = std::fs::read(pe_fixture(image)).unwrap();
        let info = code_view_pdb_info(&bytes).expect("the fixture names its PDB");
        let copy = directory.join(image);
        std::fs::write(&copy, bytes).unwrap();
        (copy, info)
    }

    #[test]
    fn the_pdb_of_the_build_is_found_by_its_guid_and_age() {
        let directory = scratch("match");
        let (exe, info) = fixture_in(&directory, "shapes-pdb-O2.exe");
        std::fs::copy(pe_fixture("shapes-pdb-O2.pdb"), directory.join("shapes-pdb-O2.pdb")).unwrap();
        assert_eq!(find_pdb(&exe, &info), Some(directory.join("shapes-pdb-O2.pdb")));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_pdb_of_another_build_is_not_applied() {
        let directory = scratch("mismatch");
        let (exe, info) = fixture_in(&directory, "shapes-pdb-O2.exe");
        // the i386 build's PDB under the name the record gives: another GUID
        std::fs::copy(pe_fixture("shapes-pdb-x86-O2.pdb"), directory.join("shapes-pdb-O2.pdb")).unwrap();
        assert_eq!(find_pdb(&exe, &info), None);
        // and the right PDB, for a record of another age
        std::fs::copy(pe_fixture("shapes-pdb-O2.pdb"), directory.join("shapes-pdb-O2.pdb")).unwrap();
        assert!(find_pdb(&exe, &info).is_some());
        let aged = CodeViewPdbInfo { age: info.age + 1, ..info.clone() };
        assert_eq!(find_pdb(&exe, &aged), None);
        let other = CodeViewPdbInfo { guid: [9; 16], ..info };
        assert_eq!(find_pdb(&exe, &other), None);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_pdb_is_also_found_under_the_programs_own_name() {
        let directory = scratch("renamed");
        let (exe, info) = fixture_in(&directory, "shapes-pdb-O2.exe");
        // renamed copies are tried when the recorded name is absent: "<program file>.pdb", then "<base name>.pdb"
        std::fs::copy(pe_fixture("shapes-pdb-O2.pdb"), directory.join("shapes-pdb-O2.exe.pdb")).unwrap();
        let recorded = CodeViewPdbInfo { path: "C:\\build\\gone.pdb".into(), ..info };
        assert_eq!(find_pdb(&exe, &recorded), Some(directory.join("shapes-pdb-O2.exe.pdb")));
        let _ = std::fs::remove_dir_all(&directory);
    }
}
