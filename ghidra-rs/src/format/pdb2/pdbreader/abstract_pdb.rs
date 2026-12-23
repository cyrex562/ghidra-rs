//! A PDB opened for reading (`AbstractPdb` with `Pdb700`, `PdbParser.parse`, `PdbNewDebugInfo` and the
//! symbol-information classes): the identity of the file, its type and item tables, and the debug information
//! (modules, image section headers, the global and public symbol tables).
//!
//! # Rust shape
//!
//! Java deserializes lazily (`pdb.deserialize()` then on-demand reads through `PdbByteReader`s per stream) and keeps
//! the class hierarchy `AbstractPdb` / `Pdb200` / `Pdb400` / `Pdb700` and `PdbOldDebugInfo` / `PdbNewDebugInfo`
//! for the formats' versions. One reader of the 7.00 format that compilers have written since 2000 is one struct;
//! everything is read when the file is opened.
//!
//! # Not ported
//!
//! The 2.00 and 4.00 formats, the OMAP tables of optimised images (`debugData.getOmapFromSource`), the C13 line,
//! file-checksum and inlinee sections of the module streams, the section contributions, the segment map and the
//! source-file table, the `PdbReaderOptions` and the metrics.

use crate::format::pdb2::pdbreader::pdb_exception::PdbException;
use crate::format::pdb2::pdbreader::pdb_msf::MsfFile;
use crate::format::pdb2::pdbreader::pdb_symbol_records::{MsSymbol, SymbolRecords};
use crate::format::pdb2::pdbreader::pdb_type_records::TypeTable;

/// The stream numbers the container fixes (`AbstractPdb`): the PDB information, the type and the debug information.
const INFO_STREAM: usize = 1;
const TPI_STREAM: usize = 2;
const DBI_STREAM: usize = 3;
const IPI_STREAM: usize = 4;

/// `PdbDebugInfo`'s `NIL_STREAM_NUMBER` as the 16-bit stream numbers of the debug information header hold it.
const NIL_STREAM: u16 = 0xffff;

/// `ImageSectionHeader`: the part of a PE section header the address computation needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSectionHeader {
    /// The section's name (`getName`).
    pub name: String,
    /// The section's virtual size.
    pub virtual_size: u32,
    /// The section's relative virtual address (`getVirtualAddress`).
    pub virtual_address: u32,
    /// The section's size on disk (`getRawDataSize`).
    pub raw_data_size: u32,
}

/// `ModuleInformation`: one object file or library the image was linked from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleInformation {
    /// The module's name (`getModuleName`): an object file, or a library member.
    pub module_name: String,
    /// The object file or library of the module (`getObjectFileName`).
    pub object_file_name: String,
    /// The stream of the module's symbols, `None` when it has none.
    pub stream: Option<u16>,
    /// The size in bytes of the symbols at the start of the module's stream (including its 4-byte signature).
    pub symbols_size: u32,
}

/// The debug information of a PDB (`PdbNewDebugInfo`).
#[derive(Debug, Clone, Default)]
pub struct DebugInfo {
    /// The modules, in order (module numbers are 1-based).
    pub modules: Vec<ModuleInformation>,
    /// The image's section headers (`getImageSectionHeaders`, or the original ones when the PDB has them).
    pub section_headers: Vec<ImageSectionHeader>,
    /// The symbol record stream the global and public tables point into (`getSymbolRecords`).
    pub symbol_records: Vec<u8>,
    /// The offsets in [`DebugInfo::symbol_records`] of the global symbols, in the order of their hash records
    /// (`GlobalSymbolInformation.getModifiedHashRecordSymbolOffsets`).
    pub global_symbol_offsets: Vec<usize>,
    /// The offsets of the public symbols (`PublicSymbolInformation.getModifiedHashRecordSymbolOffsets`).
    pub public_symbol_offsets: Vec<usize>,
}

/// An opened PDB.
#[derive(Debug, Clone)]
pub struct AbstractPdb {
    msf: MsfFile,
    /// The PDB's age (`getAge`).
    pub age: u32,
    /// The PDB's GUID (`getGuid`), as the 16 bytes the file holds.
    pub guid: [u8; 16],
    /// The type records (`getTypeProgramInterface`).
    pub types: TypeTable,
    /// The item (id) records (`getItemProgramInterface`).
    pub items: TypeTable,
    /// The debug information, when the PDB has it.
    pub debug_info: Option<DebugInfo>,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn cstring_at(data: &[u8], at: usize) -> (String, usize) {
    let rest = data.get(at..).unwrap_or(&[]);
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    (String::from_utf8_lossy(&rest[..end]).into_owned(), at + end + 1)
}

/// The hash records of a global or public symbol information stream, as offsets of the symbol records
/// (`AbstractSymbolInformation.generateModifiedSymbolOffsets`): the records are a sorted set (`TreeSet`) of
/// (offset, reference count), each offset one more than the offset of the record's length field.
fn hash_record_offsets(stream: &[u8], hash_start: usize) -> Vec<usize> {
    const HEADER_SIGNATURE: u32 = 0xffff_ffff;
    let (Some(signature), Some(records_length)) = (u32_at(stream, hash_start), u32_at(stream, hash_start + 8)) else {
        return Vec::new();
    };
    if signature != HEADER_SIGNATURE {
        return Vec::new();
    }
    let records_start = hash_start + 16;
    let Some(records) = stream.get(records_start..records_start + records_length as usize) else { return Vec::new() };
    let mut pairs: Vec<(u32, i32)> = records
        .chunks_exact(8)
        .map(|c| (u32::from_le_bytes([c[0], c[1], c[2], c[3]]), i32::from_le_bytes([c[4], c[5], c[6], c[7]])))
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    pairs.into_iter().map(|(offset, _)| offset as usize).filter(|&o| o > 0).map(|o| o - 1).collect()
}

impl AbstractPdb {
    /// A PDB holding only the type records `types`, for the tests of what reads types.
    #[cfg(test)]
    pub(crate) fn for_tests(types: TypeTable) -> AbstractPdb {
        AbstractPdb {
            msf: MsfFile::default(),
            age: 1,
            guid: [0; 16],
            types,
            items: TypeTable::default(),
            debug_info: None,
        }
    }

    /// `PdbParser.parse` and `AbstractPdb.deserialize`: opens the PDB in `data`.
    ///
    /// # Errors
    /// [`PdbException`] if the bytes are not a PDB of the 7.00 format, or its information stream is missing.
    pub fn parse(data: &[u8]) -> Result<AbstractPdb, PdbException> {
        let msf = MsfFile::parse(data)?;
        let info = msf.stream(INFO_STREAM);
        if info.len() < 28 {
            return Err(PdbException::new("PDB: the PDB information stream is missing"));
        }
        let age = u32_at(info, 8).unwrap_or(0);
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&info[12..28]);
        let types = TypeTable::parse(msf.stream(TPI_STREAM))?;
        let items = TypeTable::parse(msf.stream(IPI_STREAM)).unwrap_or_default();
        let debug_info = Self::read_debug_info(&msf, msf.stream(DBI_STREAM))?;
        Ok(AbstractPdb { msf, age, guid, types, items, debug_info })
    }

    /// `AbstractPdb.getIdentifiers` for the PDB in `data`, without reading its types: the GUID and the age. The age is
    /// the PDB information stream's, replaced by the age of the new-format DBI header when that is positive.
    ///
    /// # Errors
    /// [`PdbException`] if the bytes are not a PDB of the 7.00 format, or its information stream is missing.
    pub fn identifiers(data: &[u8]) -> Result<([u8; 16], u32), PdbException> {
        let msf = MsfFile::parse(data)?;
        let info = msf.stream(INFO_STREAM);
        if info.len() < 28 {
            return Err(PdbException::new("PDB: the PDB information stream is missing"));
        }
        let mut age = u32_at(info, 8).unwrap_or(0);
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&info[12..28]);
        let dbi = msf.stream(DBI_STREAM);
        if u32_at(dbi, 0) == Some(0xffff_ffff) {
            if let Some(dbi_age) = u32_at(dbi, 8).filter(|&a| (a as i32) > 0) {
                age = dbi_age;
            }
        }
        Ok((guid, age))
    }

    fn read_debug_info(msf: &MsfFile, dbi: &[u8]) -> Result<Option<DebugInfo>, PdbException> {
        if dbi.len() < 64 {
            return Ok(None);
        }
        let short = || PdbException::new("PDB: the debug information stream ends before its header says");
        let global_stream = u16_at(dbi, 12).ok_or_else(short)?;
        let public_stream = u16_at(dbi, 16).ok_or_else(short)?;
        let symbol_record_stream = u16_at(dbi, 20).ok_or_else(short)?;
        let module_info_size = u32_at(dbi, 24).ok_or_else(short)? as usize;
        let section_contribution_size = u32_at(dbi, 28).ok_or_else(short)? as usize;
        let section_map_size = u32_at(dbi, 32).ok_or_else(short)? as usize;
        let source_info_size = u32_at(dbi, 36).ok_or_else(short)? as usize;
        let type_server_map_size = u32_at(dbi, 40).ok_or_else(short)? as usize;
        let ec_size = u32_at(dbi, 52).ok_or_else(short)? as usize;

        // the module information substream
        let mut modules = Vec::new();
        let modules_end = 64 + module_info_size;
        let mut at = 64;
        while at + 64 <= modules_end.min(dbi.len()) {
            let stream = u16_at(dbi, at + 34).ok_or_else(short)?;
            let symbols_size = u32_at(dbi, at + 36).ok_or_else(short)?;
            let (module_name, next) = cstring_at(dbi, at + 64);
            let (object_file_name, next) = cstring_at(dbi, next);
            modules.push(ModuleInformation {
                module_name,
                object_file_name,
                stream: (stream != NIL_STREAM).then_some(stream),
                symbols_size,
            });
            at = (next + 3) & !3;
        }

        // the optional debug header: the stream numbers of the section headers
        let debug_header_start =
            modules_end + section_contribution_size + section_map_size + source_info_size + type_server_map_size + ec_size;
        let header_stream = |index: usize| -> Option<usize> {
            u16_at(dbi, debug_header_start + 2 * index).filter(|&s| s != NIL_STREAM).map(usize::from)
        };
        // `PdbAddressCalculator.chooseAddressCalculator` prefers the original section headers (index 10)
        let section_stream = header_stream(10).or_else(|| header_stream(5));
        let section_headers = section_stream
            .map(|s| {
                msf.stream(s)
                    .chunks_exact(40)
                    .map(|h| ImageSectionHeader {
                        name: String::from_utf8_lossy(&h[..8]).trim_end_matches('\0').to_string(),
                        virtual_size: u32::from_le_bytes([h[8], h[9], h[10], h[11]]),
                        virtual_address: u32::from_le_bytes([h[12], h[13], h[14], h[15]]),
                        raw_data_size: u32::from_le_bytes([h[16], h[17], h[18], h[19]]),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let symbol_records = if symbol_record_stream == NIL_STREAM { Vec::new() } else { msf.stream(usize::from(symbol_record_stream)).to_vec() };
        let global_symbol_offsets =
            if global_stream == NIL_STREAM { Vec::new() } else { hash_record_offsets(msf.stream(usize::from(global_stream)), 0) };
        // the public stream starts with a 28-byte header (`PSGSIHDR`) before the hash
        let public_symbol_offsets =
            if public_stream == NIL_STREAM { Vec::new() } else { hash_record_offsets(msf.stream(usize::from(public_stream)), 28) };
        Ok(Some(DebugInfo { modules, section_headers, symbol_records, global_symbol_offsets, public_symbol_offsets }))
    }

    /// The symbol at `offset` of the symbol record stream (`MsSymbolIterator.initGetByOffset` then `peek`).
    pub fn symbol_at(&self, offset: usize) -> Option<MsSymbol> {
        let info = self.debug_info.as_ref()?;
        SymbolRecords::new(&info.symbol_records, offset).next().map(|(_, symbol)| symbol)
    }

    /// The top-level symbols of module `number` (1-based) (`SymbolGroup.getSymbolIterator` of a module): the
    /// bytes of its symbol stream and the offset where its records start. Empty for a module with no symbols.
    pub fn module_symbol_stream(&self, number: usize) -> (Vec<u8>, usize) {
        let Some(module) = self.debug_info.as_ref().and_then(|d| d.modules.get(number.wrapping_sub(1))) else { return (Vec::new(), 4) };
        let Some(stream) = module.stream else { return (Vec::new(), 4) };
        let bytes = self.msf.stream(usize::from(stream));
        let end = (module.symbols_size as usize).min(bytes.len());
        (bytes[..end].to_vec(), 4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::pdb2::pdbreader::pdb_msf::tests::build_msf;

    fn info_stream(age: u32) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend(20000404u32.to_le_bytes());
        s.extend(0x1234u32.to_le_bytes());
        s.extend(age.to_le_bytes());
        s.extend([7u8; 16]);
        s
    }

    fn tpi_stream(records: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, bytes) in records {
            body.extend((bytes.len() as u16 + 2).to_le_bytes());
            body.extend(kind.to_le_bytes());
            body.extend(bytes);
        }
        let mut s = Vec::new();
        s.extend(20040203u32.to_le_bytes());
        s.extend(56u32.to_le_bytes());
        s.extend(0x1000u32.to_le_bytes());
        s.extend((0x1000 + records.len() as u32).to_le_bytes());
        s.extend((body.len() as u32).to_le_bytes());
        s.resize(56, 0);
        s.extend(body);
        s
    }

    #[test]
    fn identity_and_types_of_a_minimal_pdb_are_read() {
        let mut modifier = Vec::new();
        modifier.extend(0x74u32.to_le_bytes());
        modifier.extend(1u16.to_le_bytes());
        let file = build_msf(&[&b""[..], &info_stream(3)[..], &tpi_stream(&[(0x1001, modifier)])[..], &b""[..]]);
        let pdb = AbstractPdb::parse(&file).unwrap();
        assert_eq!(pdb.age, 3);
        assert_eq!(pdb.guid, [7u8; 16]);
        assert_eq!(pdb.types.type_index_min, 0x1000);
        assert!(pdb.types.record(0x1000).is_some());
        assert!(pdb.types.record(0x74).is_none(), "a primitive has no record");
        assert!(pdb.debug_info.is_none());
    }

    #[test]
    fn hash_records_are_sorted_by_offset_and_point_at_the_record_start() {
        let mut stream = Vec::new();
        stream.extend(0xffff_ffffu32.to_le_bytes());
        stream.extend(0xf12f_091au32.to_le_bytes());
        stream.extend(24u32.to_le_bytes());
        stream.extend(0u32.to_le_bytes());
        for offset in [41u32, 1, 41] {
            stream.extend(offset.to_le_bytes());
            stream.extend(1i32.to_le_bytes());
        }
        assert_eq!(hash_record_offsets(&stream, 0), vec![0, 40]);
        assert!(hash_record_offsets(&[1, 2, 3], 0).is_empty());
    }

    /// The linker's PDBs of `shapes.c` built for the three Windows targets: the module streams hold one procedure
    /// or thunk symbol for each function stock Ghidra finds in the program (x86-64: 574 functions).
    fn fixture(name: &str) -> Option<AbstractPdb> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pe").join(name);
        let bytes = std::fs::read(path).ok()?;
        Some(AbstractPdb::parse(&bytes).expect("the fixture PDB parses"))
    }

    #[test]
    fn the_fixture_pdbs_read_their_types_symbols_and_modules() {
        use crate::format::pdb2::pdbreader::pdb_symbol_records::{MsSymbol, SymbolRecords};
        // (file, first type, after the last type, modules, global symbols, public symbols)
        let expected = [
            ("shapes-pdb-O2.pdb", 4096, 5186, 51, 768, 1153),
            ("shapes-pdb-x86-O2.pdb", 4096, 5187, 51, 770, 1153),
            ("shapes-pdb-arm64-O2.pdb", 4096, 5236, 50, 877, 1349),
        ];
        for (name, first, end, modules, globals, publics) in expected {
            let Some(pdb) = fixture(name) else { return };
            assert_eq!((pdb.types.type_index_min, pdb.types.type_index_max_exclusive), (first, end), "{name} type range");
            assert_eq!(pdb.types.len() as u32, end - first, "{name} type records");
            let info = pdb.debug_info.as_ref().expect("debug info");
            assert_eq!(info.modules.len(), modules, "{name} modules");
            assert_eq!(info.global_symbol_offsets.len(), globals, "{name} global symbols");
            assert_eq!(info.public_symbol_offsets.len(), publics, "{name} public symbols");
            assert!(!info.section_headers.is_empty(), "{name} sections");
            for offset in &info.public_symbol_offsets {
                assert!(matches!(pdb.symbol_at(*offset), Some(MsSymbol::Public { .. })), "{name} public at {offset}");
            }
            let mut functions = 0;
            for module in 1..=modules {
                let (bytes, start) = pdb.module_symbol_stream(module);
                functions += SymbolRecords::new(&bytes, start)
                    .filter(|(_, s)| matches!(s, MsSymbol::Procedure { .. } | MsSymbol::Thunk { .. }))
                    .count();
            }
            if name == "shapes-pdb-O2.pdb" {
                assert_eq!(functions, 574, "one procedure or thunk symbol for each function of the x86-64 program");
            } else {
                assert!(functions > 400, "{name}: {functions} procedures and thunks");
            }
        }
    }
}
