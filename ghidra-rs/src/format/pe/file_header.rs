//! Port of `ghidra.app.util.bin.format.pe.FileHeader`.
//!
//! ```text
//! typedef struct _IMAGE_FILE_HEADER {
//!     WORD    Machine;                            // MANDATORY
//!     WORD    NumberOfSections;                   // USED
//!     DWORD   TimeDateStamp;
//!     DWORD   PointerToSymbolTable;
//!     DWORD   NumberOfSymbols;
//!     WORD    SizeOfOptionalHeader;                // USED
//!     WORD    Characteristics;                     // MANDATORY
//! } IMAGE_FILE_HEADER, *PIMAGE_FILE_HEADER;
//! ```
//!
//! **Ownership.** Java's `FileHeader` keeps the `BinaryReader` and the owning `NTHeader` so that
//! `processSymbols`/`processSections` can reach them. Here the header is a plain value:
//! [`FileHeader::new`] only parses the fixed 20 bytes (as Java's constructor does), and
//! [`process_symbols`](FileHeader::process_symbols) and
//! [`process_sections`](FileHeader::process_sections) -- which
//! [`NTHeader`](crate::format::pe::nt_header::NTHeader) calls once the optional header exists --
//! take the reader (and the [`OptionalHeader`]) as arguments. The one fact the header consults
//! on its `NTHeader`, whether RVAs resolve against a file or a memory layout, is the
//! [`SectionLayout`] it is constructed with.
//!
//! **Not ported:** the PE *writing* path (`writeHeader`, `addSection`,
//! `computeAlignedNewPosition`, `setSectionHeaders`), which needs `RandomAccessFile`,
//! `MemoryBlock` and `PortableExecutable` template support that nothing in the import/analysis
//! path uses.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::debug::debug_coff_symbol::DebugCOFFSymbol;
use crate::format::pe::machine_constants::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_I386,
};
use crate::format::pe::machine_name;
use crate::format::pe::nt_header::MAX_SANE_COUNT;
use crate::format::pe::optional_header::OptionalHeader;
use crate::format::pe::pe_type_builder as tb;
use crate::format::pe::portable_executable::{compute_alignment, SectionLayout};
use crate::format::pe::section_header::{self, SectionHeader};
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::util::msg::Msg;

/// Port of `FileHeader.NAME`.
pub const NAME: &str = "IMAGE_FILE_HEADER";
/// Port of `FileHeader.IMAGE_SIZEOF_FILE_HEADER`.
pub const IMAGE_SIZEOF_FILE_HEADER: i32 = 20;

/// Port of `FileHeader.IMAGE_FILE_RELOCS_STRIPPED`.
pub const IMAGE_FILE_RELOCS_STRIPPED: i16 = 0x0001;
/// Port of `FileHeader.IMAGE_FILE_EXECUTABLE_IMAGE`.
pub const IMAGE_FILE_EXECUTABLE_IMAGE: i16 = 0x0002;
/// Port of `FileHeader.IMAGE_FILE_LINE_NUMS_STRIPPED`.
pub const IMAGE_FILE_LINE_NUMS_STRIPPED: i16 = 0x0004;
/// Port of `FileHeader.IMAGE_FILE_LOCAL_SYMS_STRIPPED`.
pub const IMAGE_FILE_LOCAL_SYMS_STRIPPED: i16 = 0x0008;
/// Port of `FileHeader.IMAGE_FILE_AGGRESIVE_WS_TRIM`.
pub const IMAGE_FILE_AGGRESIVE_WS_TRIM: i16 = 0x0010;
/// Port of `FileHeader.IMAGE_FILE_LARGE_ADDRESS_AWARE`.
pub const IMAGE_FILE_LARGE_ADDRESS_AWARE: i16 = 0x0020;
/// Port of `FileHeader.IMAGE_FILE_BYTES_REVERSED_LO`.
pub const IMAGE_FILE_BYTES_REVERSED_LO: i16 = 0x0080;
/// Port of `FileHeader.IMAGE_FILE_32BIT_MACHINE`.
pub const IMAGE_FILE_32BIT_MACHINE: i16 = 0x0100;
/// Port of `FileHeader.IMAGE_FILE_DEBUG_STRIPPED`.
pub const IMAGE_FILE_DEBUG_STRIPPED: i16 = 0x0200;
/// Port of `FileHeader.IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP`.
pub const IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP: i16 = 0x0400;
/// Port of `FileHeader.IMAGE_FILE_NET_RUN_FROM_SWAP`.
pub const IMAGE_FILE_NET_RUN_FROM_SWAP: i16 = 0x0800;
/// Port of `FileHeader.IMAGE_FILE_SYSTEM`.
pub const IMAGE_FILE_SYSTEM: i16 = 0x1000;
/// Port of `FileHeader.IMAGE_FILE_DLL`.
pub const IMAGE_FILE_DLL: i16 = 0x2000;
/// Port of `FileHeader.IMAGE_FILE_UP_SYSTEM_ONLY`.
pub const IMAGE_FILE_UP_SYSTEM_ONLY: i16 = 0x4000;
/// Port of `FileHeader.IMAGE_FILE_BYTES_REVERSED_HI`.
pub const IMAGE_FILE_BYTES_REVERSED_HI: i16 = 0x8000u16 as i16;

/// Port of `FileHeader.LORDPE_SYMBOL_TABLE`.
const LORDPE_SYMBOL_TABLE: i32 = 0x726F_4C5B;
/// Port of `FileHeader.LORDPE_NUMBER_OF_SYMBOLS`.
const LORDPE_NUMBER_OF_SYMBOLS: i32 = 0x5D45_5064u32 as i32;

/// The size of a Java `DebugCOFFSymbolAux.IMAGE_SIZEOF_AUX_SYMBOL`. `DebugCOFFSymbolAux` is not
/// ported yet (only a minimal marker-ish trait placeholder exists), so this constant is
/// reproduced directly (its value never changes: it is the fixed size of an `IMAGE_AUX_SYMBOL`
/// record), same convention as `CliStreamHeader`'s `DWORD_LEN`.
const IMAGE_SIZEOF_AUX_SYMBOL: i32 = 18;

/// Port of `ghidra.app.util.bin.format.pe.FileHeader`.
pub struct FileHeader {
    pub machine: i16,
    pub number_of_sections: i32,
    pub time_date_stamp: i32,
    pub pointer_to_symbol_table: i32,
    pub number_of_symbols: i32,
    pub size_of_optional_header: i16,
    pub characteristics: i16,
    section_headers: Vec<SectionHeader>,
    symbols: Vec<DebugCOFFSymbol>,
    start_index: i64,
    layout: SectionLayout,
}

impl FileHeader {
    /// Port of `FileHeader(BinaryReader, int, NTHeader)` and `parse()`: reads the fixed 20-byte
    /// header at `start_index`. Symbols and sections are read later by
    /// [`process_symbols`](Self::process_symbols) / [`process_sections`](Self::process_sections).
    pub fn new(reader: &mut BinaryReader, start_index: u64, layout: SectionLayout) -> io::Result<Self> {
        reader.set_pointer_index(start_index);

        let machine = reader.read_next_short()?;
        let number_of_sections = reader.read_next_unsigned_short()? as i32;
        let time_date_stamp = reader.read_next_int()?;
        let pointer_to_symbol_table = reader.read_next_int()?;
        let number_of_symbols = reader.read_next_int()?;
        let size_of_optional_header = reader.read_next_short()?;
        let characteristics = reader.read_next_short()?;

        Ok(FileHeader {
            machine,
            number_of_sections,
            time_date_stamp,
            pointer_to_symbol_table,
            number_of_symbols,
            size_of_optional_header,
            characteristics,
            section_headers: Vec::new(),
            symbols: Vec::new(),
            start_index: start_index as i64,
            layout,
        })
    }

    /// Port of `FileHeader.getMachine()`.
    pub fn get_machine(&self) -> i16 {
        self.machine
    }

    /// Port of `FileHeader.getMachineName()`.
    pub fn get_machine_name(&self) -> String {
        machine_name::get_name_i16(self.machine)
    }

    /// Port of `FileHeader.isX86()`.
    pub fn is_x86(&self) -> bool {
        matches!(
            self.machine as u16,
            IMAGE_FILE_MACHINE_I386 | IMAGE_FILE_MACHINE_AMD64
        )
    }

    /// Port of `FileHeader.isArm()`.
    pub fn is_arm(&self) -> bool {
        matches!(
            self.machine as u16,
            IMAGE_FILE_MACHINE_ARM | IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_ARMNT
        )
    }

    /// Port of `FileHeader.getNumberOfSections()`.
    pub fn get_number_of_sections(&self) -> i32 {
        self.number_of_sections
    }

    /// Port of `FileHeader.getSectionHeaders()`: empty until
    /// [`process_sections`](Self::process_sections) has run (or if it skipped them).
    pub fn get_section_headers(&self) -> &[SectionHeader] {
        &self.section_headers
    }

    /// Port of `FileHeader.getSymbols()`.
    pub fn get_symbols(&self) -> &[DebugCOFFSymbol] {
        &self.symbols
    }

    /// Port of `FileHeader.getSectionHeaderContaining(int)`: the section whose virtual range
    /// holds `virtual_addr`.
    pub fn get_section_header_containing(&self, virtual_addr: i32) -> Option<&SectionHeader> {
        self.section_headers.iter().find(|s| {
            let start = s.get_virtual_address();
            let end = s.get_virtual_address().wrapping_add(s.get_virtual_size()).wrapping_sub(1);
            virtual_addr >= start && virtual_addr <= end
        })
    }

    /// Port of `FileHeader.getSectionHeader(int)`: `None` for an out-of-range index.
    pub fn get_section_header(&self, index: i32) -> Option<&SectionHeader> {
        if index >= 0 {
            self.section_headers.get(index as usize)
        } else {
            None
        }
    }

    /// Port of `FileHeader.getSectionHeader(String)`: the first section named `name`.
    pub fn get_section_header_by_name(&self, name: &str) -> Option<&SectionHeader> {
        self.section_headers.iter().find(|s| s.get_name() == name)
    }

    /// Port of `FileHeader.getTimeDateStamp()`.
    pub fn get_time_date_stamp(&self) -> i32 {
        self.time_date_stamp
    }

    /// Port of `FileHeader.getPointerToSymbolTable()`.
    pub fn get_pointer_to_symbol_table(&self) -> i32 {
        self.pointer_to_symbol_table
    }

    /// Port of `FileHeader.getNumberOfSymbols()`.
    pub fn get_number_of_symbols(&self) -> i32 {
        self.number_of_symbols
    }

    /// Port of `FileHeader.getSizeOfOptionalHeader()`.
    pub fn get_size_of_optional_header(&self) -> i16 {
        self.size_of_optional_header
    }

    /// Port of `FileHeader.getCharacteristics()`.
    pub fn get_characteristics(&self) -> i16 {
        self.characteristics
    }

    /// Port of `FileHeader.getPointerToSections()`: the file offset of the section table.
    /// `is64bit` is `ntHeader.getOptionalHeader().is64bit()`.
    pub fn get_pointer_to_sections(&self, is64bit: bool) -> i32 {
        let size_opt_hdr = self.size_of_optional_header;
        let ptr_to_sections = (self.start_index as i32)
            .wrapping_add(IMAGE_SIZEOF_FILE_HEADER)
            .wrapping_add(size_opt_hdr as i32);
        let test_size = if is64bit {
            crate::format::pe::constants::IMAGE_SIZEOF_NT_OPTIONAL64_HEADER
        } else {
            crate::format::pe::constants::IMAGE_SIZEOF_NT_OPTIONAL32_HEADER
        };
        if size_opt_hdr as i32 != test_size as i32 {
            Msg::warn("FileHeader", &format!("Non-standard optional header size: {size_opt_hdr} bytes"));
        }
        ptr_to_sections
    }

    /// Port of `FileHeader.processSections(OptionalHeader, boolean)`: reads the section table
    /// and normalizes each header against the file length and section alignment. The reader's
    /// position is restored.
    pub fn process_sections(
        &mut self,
        reader: &mut BinaryReader,
        opt_header: &OptionalHeader,
        symbols_processed: bool,
    ) -> io::Result<()> {
        let old_index = reader.get_pointer_index();

        let mut tmp_index = self.get_pointer_to_sections(opt_header.is64bit());
        if opt_header.get_file_alignment() == 0 {
            Msg::error("FileHeader", &"File alignment == 0: section processing skipped");
        } else {
            let string_table_offset = if symbols_processed { self.get_string_table_offset(reader)? } else { -1 };
            let length = reader.length()? as i64;
            let mut sections = Vec::with_capacity(self.number_of_sections.max(0) as usize);
            for _ in 0..self.number_of_sections {
                let mut section = SectionHeader::read_section_header(
                    reader,
                    tmp_index as u32 as u64,
                    string_table_offset,
                )?;

                let pointer_to_raw_data = section.get_pointer_to_raw_data();
                let mut size_of_raw_data = section.get_size_of_raw_data();

                // Ensure PointerToRawData + SizeOfRawData doesn't exceed the length of the file
                if pointer_to_raw_data as i64 >= length {
                    size_of_raw_data = 0;
                    Msg::warn(
                        "FileHeader",
                        &format!("Section {} begins after end of file!", section.get_name()),
                    );
                } else if pointer_to_raw_data.wrapping_add(size_of_raw_data) as i64 > length {
                    size_of_raw_data = (length - pointer_to_raw_data as i64) as i32;
                    Msg::warn(
                        "FileHeader",
                        &format!(
                            "Section {} exceeds file length...truncating from {} to {}",
                            section.get_name(),
                            section.get_size_of_raw_data(),
                            size_of_raw_data
                        ),
                    );
                }
                section.set_size_of_raw_data(size_of_raw_data);

                // Ensure VirtualSize is large enough to accommodate SizeOfRawData, but do not
                // exceed the next alignment boundary. We can only do this if the VirtualAddress
                // is already properly aligned, since we currently don't support moving sections
                // to different addresses to enforce alignment.
                let virtual_address = section.get_virtual_address();
                let virtual_size = section.get_virtual_size();
                let aligned_virtual_address =
                    compute_alignment(virtual_address, opt_header.get_section_alignment());
                let aligned_virtual_size = compute_alignment(virtual_size, opt_header.get_section_alignment());
                if virtual_address == aligned_virtual_address {
                    if size_of_raw_data > virtual_size {
                        section.set_virtual_size(size_of_raw_data.min(aligned_virtual_size));
                    }
                } else {
                    Msg::warn("FileHeader", &format!("Section {} is not aligned!", section.get_name()));
                }

                sections.push(section);
                tmp_index = tmp_index.wrapping_add(section_header::IMAGE_SIZEOF_SECTION_HEADER);
            }
            self.section_headers = sections;
        }

        reader.set_pointer_index(old_index);
        Ok(())
    }

    /// Port of `FileHeader.processSymbols()`: reads the COFF symbol table. Does nothing for a
    /// memory-layout image (the symbol table is only valid in the file), or a LordPE-modified
    /// header.
    pub fn process_symbols(&mut self, reader: &mut BinaryReader) -> io::Result<()> {
        if self.layout == SectionLayout::Memory {
            // Symbol table offsets are only valid when parsing from file, not memory.
            return Ok(());
        }

        if self.is_lord_pe() {
            return Ok(());
        }

        let old_index = reader.get_pointer_index();

        let symbol_table_offset = self.get_pointer_to_symbol_table();
        if symbol_table_offset == 0 {
            return Ok(());
        }
        if self.number_of_symbols < 0 || self.number_of_symbols > MAX_SANE_COUNT {
            Msg::error("FileHeader", &format!("Invalid symbol count: {:x}", self.number_of_symbols));
            return Ok(());
        }

        let string_table_offset = self.get_string_table_offset(reader)?;

        let mut symbol_table_offset = symbol_table_offset as i64;
        let mut i = 0;
        while i < self.number_of_symbols {
            if symbol_table_offset < 0 || symbol_table_offset as u64 >= reader.length()? {
                Msg::error(
                    "FileHeader",
                    &format!("Invalid symbol table file index: {symbol_table_offset:x}"),
                );
                break;
            }

            // Java passes a possibly-negative `long` `stringTableOffset` straight through; a
            // negative value only matters if a symbol turns out to need string-table indirection
            // (`longVal > 0` inside `DebugCOFFSymbol`'s constructor), which added to Java's
            // silently-wrapping `long` arithmetic would produce a small/garbage offset. Rust's
            // `u64` addition panics on overflow instead of wrapping, so a negative sentinel is
            // clamped to 0 here rather than reproducing the bit pattern of -1 -- this only
            // affects the already-degenerate case where `pointerToSymbolTable` is invalid.
            let string_table_index = string_table_offset.max(0) as u64;
            let symbol = DebugCOFFSymbol::new(reader, symbol_table_offset as u64, string_table_index)?;

            let number_of_aux_symbols = symbol.get_number_of_aux_symbols();

            symbol_table_offset += DebugCOFFSymbol::IMAGE_SIZEOF_SYMBOL as i64;
            symbol_table_offset += IMAGE_SIZEOF_AUX_SYMBOL as i64 * number_of_aux_symbols as i64;

            if number_of_aux_symbols > 0 {
                i += number_of_aux_symbols;
            }

            self.symbols.push(symbol);
            i += 1;
        }

        reader.set_pointer_index(old_index);
        Ok(())
    }

    /// Port of `FileHeader.getStringTableOffset()`: the file offset of the COFF string table, or
    /// `-1` if it is invalid or absent.
    pub fn get_string_table_offset(&self, reader: &BinaryReader) -> io::Result<i64> {
        if self.layout == SectionLayout::Memory {
            // String table offsets are only valid when parsing from file, not memory.
            return Ok(-1);
        }
        if self.pointer_to_symbol_table <= 0 || self.number_of_symbols < 0 {
            return Ok(-1);
        }
        let symbol_table_len =
            self.number_of_symbols.wrapping_mul(DebugCOFFSymbol::IMAGE_SIZEOF_SYMBOL as i32);
        let end = self.pointer_to_symbol_table.wrapping_add(symbol_table_len);
        if end as i64 > reader.length()? as i64 {
            return Ok(-1);
        }
        Ok(end as i64)
    }

    /// Port of `FileHeader.isLordPE()`.
    pub fn is_lord_pe(&self) -> bool {
        self.get_pointer_to_symbol_table() == LORDPE_SYMBOL_TABLE
            && self.get_number_of_symbols() == LORDPE_NUMBER_OF_SYMBOLS
    }
}

impl StructConverter for FileHeader {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(NAME);
        s.add_with_length_and_name(tb::word(), 2, Some("Machine".to_string()), Some(self.get_machine_name()))
            .map_err(tb::invalid)?;
        tb::add(&mut s, tb::word(), "NumberOfSections", None)?;
        tb::add(&mut s, tb::dword(), "TimeDateStamp", None)?;
        tb::add(&mut s, tb::dword(), "PointerToSymbolTable", None)?;
        tb::add(&mut s, tb::dword(), "NumberOfSymbols", None)?;
        tb::add(&mut s, tb::word(), "SizeOfOptionalHeader", None)?;
        tb::add(&mut s, tb::word(), "Characteristics", None)?;
        tb::finish_struct(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_bytes(machine: i16, number_of_sections: i16, size_of_optional_header: i16, characteristics: i16) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&machine.to_le_bytes());
        bytes.extend_from_slice(&number_of_sections.to_le_bytes());
        bytes.extend_from_slice(&0i32.to_le_bytes()); // TimeDateStamp
        bytes.extend_from_slice(&0i32.to_le_bytes()); // PointerToSymbolTable
        bytes.extend_from_slice(&0i32.to_le_bytes()); // NumberOfSymbols
        bytes.extend_from_slice(&size_of_optional_header.to_le_bytes());
        bytes.extend_from_slice(&characteristics.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_fixed_20_byte_header() {
        let bytes = header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 3, 0xe0, IMAGE_FILE_EXECUTABLE_IMAGE);
        let mut reader = BinaryReader::from_bytes(bytes, true);

        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();

        assert_eq!(fh.get_machine(), IMAGE_FILE_MACHINE_I386 as i16);
        assert_eq!(fh.get_number_of_sections(), 3);
        assert_eq!(fh.get_size_of_optional_header(), 0xe0);
        assert_eq!(fh.get_characteristics(), IMAGE_FILE_EXECUTABLE_IMAGE);
        assert_eq!(fh.get_pointer_to_symbol_table(), 0);
        assert_eq!(fh.get_number_of_symbols(), 0);
        assert!(fh.get_symbols().is_empty());
        assert!(fh.get_section_headers().is_empty());
    }

    #[test]
    fn truncated_header_is_an_io_error() {
        let mut bytes = header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0);
        bytes.truncate(19);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        assert!(FileHeader::new(&mut reader, 0, SectionLayout::File).is_err());
    }

    #[test]
    fn is_x86_and_is_arm_classify_known_machines() {
        let mut reader = BinaryReader::from_bytes(header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0), true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert!(fh.is_x86());
        assert!(!fh.is_arm());

        let mut reader = BinaryReader::from_bytes(header_bytes(IMAGE_FILE_MACHINE_AMD64 as i16, 0, 0, 0), true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert!(fh.is_x86());

        let mut reader = BinaryReader::from_bytes(header_bytes(IMAGE_FILE_MACHINE_ARM64 as i16, 0, 0, 0), true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert!(fh.is_arm());
        assert!(!fh.is_x86());
    }

    #[test]
    fn get_machine_name_delegates_to_machine_name_module() {
        let mut reader = BinaryReader::from_bytes(header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0), true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert_eq!(fh.get_machine_name(), machine_name::get_name_i16(IMAGE_FILE_MACHINE_I386 as i16));
    }

    #[test]
    fn symbols_are_not_parsed_when_the_layout_is_memory() {
        // Non-zero pointerToSymbolTable/numberOfSymbols, but the image is laid out as in memory,
        // so Java skips symbol table parsing entirely.
        let mut bytes = header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0);
        bytes[8..12].copy_from_slice(&100i32.to_le_bytes()); // PointerToSymbolTable
        bytes[12..16].copy_from_slice(&1i32.to_le_bytes()); // NumberOfSymbols
        let mut reader = BinaryReader::from_bytes(bytes, true);

        let mut fh = FileHeader::new(&mut reader, 0, SectionLayout::Memory).unwrap();
        fh.process_symbols(&mut reader).unwrap();
        assert!(fh.get_symbols().is_empty());
        assert_eq!(fh.get_string_table_offset(&reader).unwrap(), -1);
    }

    #[test]
    fn insane_symbol_counts_are_ignored() {
        let mut bytes = header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0);
        bytes[8..12].copy_from_slice(&20i32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0x7fff_0000i32.to_le_bytes());
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let mut fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        fh.process_symbols(&mut reader).unwrap();
        assert!(fh.get_symbols().is_empty());
    }

    #[test]
    fn is_lord_pe_detects_magic_values() {
        let mut bytes = header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0);
        bytes[8..12].copy_from_slice(&LORDPE_SYMBOL_TABLE.to_le_bytes());
        bytes[12..16].copy_from_slice(&LORDPE_NUMBER_OF_SYMBOLS.to_le_bytes());
        let mut reader = BinaryReader::from_bytes(bytes, true);

        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert!(fh.is_lord_pe());
    }

    #[test]
    fn string_table_follows_the_symbol_table_when_it_fits_in_the_file() {
        let mut bytes = header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0);
        bytes[8..12].copy_from_slice(&20i32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2i32.to_le_bytes());
        bytes.resize(20 + 2 * 18 + 8, 0);
        let mut reader = BinaryReader::from_bytes(bytes.clone(), true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert_eq!(fh.get_string_table_offset(&reader).unwrap(), 20 + 2 * 18);

        // A symbol table running past the end of the file has no string table.
        bytes.truncate(30);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert_eq!(fh.get_string_table_offset(&reader).unwrap(), -1);
    }

    #[test]
    fn pointer_to_sections_skips_the_optional_header() {
        let mut reader = BinaryReader::from_bytes(header_bytes(IMAGE_FILE_MACHINE_AMD64 as i16, 1, 0xf0, 0), true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert_eq!(fh.get_pointer_to_sections(true), 20 + 0xf0);
    }

    #[test]
    fn data_type_is_the_twenty_byte_structure() {
        let mut reader = BinaryReader::from_bytes(header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0), true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        let dt = fh.to_data_type().unwrap();
        assert_eq!(dt.get_name(), NAME);
        assert_eq!(dt.get_length(), IMAGE_SIZEOF_FILE_HEADER);
    }

    #[test]
    fn section_lookups_are_empty_before_sections_are_processed() {
        let mut reader = BinaryReader::from_bytes(header_bytes(IMAGE_FILE_MACHINE_I386 as i16, 0, 0, 0), true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        assert!(fh.get_section_header(0).is_none());
        assert!(fh.get_section_header(-1).is_none());
        assert!(fh.get_section_header_by_name(".text").is_none());
        assert!(fh.get_section_header_containing(0x1000).is_none());
    }
}
