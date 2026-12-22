use std::io;
use std::sync::Arc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::coff::coff_constants::{SECTION_NAME_LENGTH, SYMBOL_SIZEOF};
use crate::format::coff::coff_line_number::CoffLineNumber;
use crate::format::coff::coff_machine_type::{
    IMAGE_FILE_MACHINE_I960RWMAGIC, IMAGE_FILE_MACHINE_I960ROMAGIC, TICOFF1MAGIC, TICOFF2MAGIC,
};
use crate::format::coff::coff_relocation::CoffRelocation;
use crate::format::coff::coff_section_header_flags::{
    STYP_BSS, STYP_COPY, STYP_DATA, STYP_DSECT, STYP_GROUP, STYP_PAD, STYP_TEXT,
};
use crate::format::coff::coff_section_header_reserved::EXPLICITLY_BYTE_ALIGNED;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::address::{Address, AddressSpace};
use crate::program::model::data::data_type::DataType;
use crate::program::model::lang::Language;
use crate::util::task::TaskMonitor;

/// Which on-disk layout a section header has. Java picks one of four classes with
/// `CoffSectionHeaderFactory` from the file magic; they differ only in how the fields after the
/// name are read and in the structure `toDataType` builds, so they are one struct here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoffSectionHeaderLayout {
    /// `CoffSectionHeader`: the 0x28-byte header of Microsoft and most other COFF files.
    Standard,
    /// `CoffSectionHeader1`: TI COFF1, 0x28 bytes with 16-bit counts and flags.
    Ti1,
    /// `CoffSectionHeader2`: TI COFF2, 0x30 bytes with 32-bit counts.
    Ti2,
    /// `CoffSectionHeader3`: Intel i960, the standard header and a 4-byte alignment.
    I960,
}

impl CoffSectionHeaderLayout {
    /// `CoffSectionHeaderFactory.createSectionHeader`'s choice for a file `magic`.
    pub fn for_magic(magic: i16) -> Self {
        match magic as u16 {
            TICOFF1MAGIC => Self::Ti1,
            TICOFF2MAGIC => Self::Ti2,
            IMAGE_FILE_MACHINE_I960ROMAGIC | IMAGE_FILE_MACHINE_I960RWMAGIC => Self::I960,
            _ => Self::Standard,
        }
    }

    fn class_name(self) -> &'static str {
        match self {
            Self::Standard => "CoffSectionHeader",
            Self::Ti1 => "CoffSectionHeader1",
            Self::Ti2 => "CoffSectionHeader2",
            Self::I960 => "CoffSectionHeader3",
        }
    }
}

/// The fields of the file header a section header (and its relocations) is read with.
#[derive(Debug, Clone, Copy)]
pub struct CoffHeaderInfo {
    /// `getMagic()`.
    pub magic: i16,
    /// `getSymbolTablePointer()`.
    pub symbol_table_pointer: i32,
    /// `getSymbolTableEntries()`.
    pub symbol_table_entries: i32,
}

/// A COFF section header (`CoffSectionHeader` and its `1`/`2`/`3` variants).
#[derive(Debug, Clone)]
pub struct CoffSectionHeader {
    layout: CoffSectionHeaderLayout,
    s_name: String,
    s_paddr: i32,
    s_vaddr: i32,
    s_size: i32,
    s_scnptr: i32,
    s_relptr: i32,
    s_lnnoptr: i32,
    s_nreloc: i32,
    s_nlnno: i32,
    s_flags: i32,
    s_reserved: i16,
    s_page: i16,
    relocations: Vec<CoffRelocation>,
    line_numbers: Vec<CoffLineNumber>,
}

impl CoffSectionHeader {
    /// `CoffSectionHeaderFactory.createSectionHeader`: reads one section header at the
    /// reader's position. Relocations and line numbers are read by [`parse`](Self::parse).
    pub fn read(reader: &mut BinaryReader, header: &CoffHeaderInfo) -> io::Result<Self> {
        let layout = CoffSectionHeaderLayout::for_magic(header.magic);
        let s_name = Self::read_name(reader, header)?;
        let s_paddr = reader.read_next_int()?;
        let s_vaddr = reader.read_next_int()?;
        let s_size = reader.read_next_int()?;
        let s_scnptr = reader.read_next_int()?;
        let s_relptr = reader.read_next_int()?;
        let s_lnnoptr = reader.read_next_int()?;
        let (s_nreloc, s_nlnno, s_flags, s_reserved, s_page);
        match layout {
            CoffSectionHeaderLayout::Standard | CoffSectionHeaderLayout::I960 => {
                s_nreloc = reader.read_next_unsigned_short()? as i32;
                s_nlnno = reader.read_next_unsigned_short()? as i32;
                s_flags = reader.read_next_int()?;
                if layout == CoffSectionHeaderLayout::I960 {
                    reader.read_next_unsigned_int()?; // s_align: section alignment, currently unused
                }
                s_reserved = 0;
                s_page = 0;
            }
            CoffSectionHeaderLayout::Ti1 => {
                s_nreloc = reader.read_next_unsigned_short()? as i32;
                s_nlnno = reader.read_next_unsigned_short()? as i32;
                s_flags = reader.read_next_unsigned_short()? as i32;
                s_reserved = i16::from(reader.read_next_byte()?);
                s_page = i16::from(reader.read_next_byte()?);
            }
            CoffSectionHeaderLayout::Ti2 => {
                s_nreloc = reader.read_next_int()?;
                s_nlnno = reader.read_next_int()?;
                s_flags = reader.read_next_int()?;
                s_reserved = reader.read_next_short()?;
                s_page = reader.read_next_short()?;
            }
        }
        Ok(Self {
            layout,
            s_name,
            s_paddr,
            s_vaddr,
            s_size,
            s_scnptr,
            s_relptr,
            s_lnnoptr,
            s_nreloc,
            s_nlnno,
            s_flags,
            s_reserved,
            s_page,
            relocations: Vec::new(),
            line_numbers: Vec::new(),
        })
    }

    /// `readName`: an 8-byte in-place name, or (first four bytes zero) an offset into the string
    /// table that follows the symbol table.
    fn read_name(reader: &mut BinaryReader, header: &CoffHeaderInfo) -> io::Result<String> {
        if reader.peek_next_int()? == 0 {
            reader.read_next_int()?; // skip the 0
            let name_index = reader.read_next_int()?;
            let string_table_index = i64::from(header.symbol_table_pointer)
                + i64::from(header.symbol_table_entries) * SYMBOL_SIZEOF as i64;
            reader.read_ascii_string((string_table_index + i64::from(name_index)) as u64)
        } else {
            Ok(reader.read_next_ascii_string_fixed(SECTION_NAME_LENGTH)?.trim_matches(|c: char| c <= ' ').to_string())
        }
    }

    /// `parse(reader, header, monitor)`: reads the relocations and the line numbers.
    pub fn parse(
        &mut self,
        reader: &mut BinaryReader,
        header: &CoffHeaderInfo,
        monitor: &dyn TaskMonitor,
    ) -> io::Result<()> {
        let original = reader.get_pointer_index();
        let result = self.parse_tables(reader, header, monitor);
        reader.set_pointer_index(original);
        result
    }

    fn parse_tables(
        &mut self,
        reader: &mut BinaryReader,
        header: &CoffHeaderInfo,
        monitor: &dyn TaskMonitor,
    ) -> io::Result<()> {
        reader.set_pointer_index(self.s_relptr as u32 as u64);
        for _ in 0..self.s_nreloc {
            if monitor.is_cancelled() {
                break;
            }
            self.relocations.push(CoffRelocation::read(reader, header.magic)?);
        }
        reader.set_pointer_index(self.s_lnnoptr as u32 as u64);
        for _ in 0..self.s_nlnno {
            if monitor.is_cancelled() {
                break;
            }
            self.line_numbers.push(CoffLineNumber::read(reader)?);
        }
        Ok(())
    }

    /// `getName()`.
    pub fn name(&self) -> &str {
        &self.s_name
    }

    /// `getPhysicalAddress()`.
    pub fn physical_address(&self) -> i32 {
        self.s_paddr
    }

    /// `move(offset)`: adds `offset` to the physical address; done before relocating.
    pub fn add_offset(&mut self, offset: i32) {
        self.s_paddr = self.s_paddr.wrapping_add(offset);
    }

    /// `getPhysicalAddress(Language)`.
    pub fn physical_address_in(&self, language: &dyn Language) -> Address {
        Self::get_address(language, i64::from(self.s_paddr), Some(self))
    }

    /// `getVirtualAddress()`.
    pub fn virtual_address(&self) -> i32 {
        self.s_vaddr
    }

    /// `isExplicitlyByteAligned()`.
    pub fn is_explicitly_byte_aligned(&self) -> bool {
        (self.s_reserved as u32 & EXPLICITLY_BYTE_ALIGNED) != 0
    }

    /// `getSize(Language)`: the size in addressable units of the section's space.
    pub fn size_in(&self, language: &dyn Language) -> i32 {
        if self.is_explicitly_byte_aligned() {
            return self.s_size;
        }
        let physical = self.physical_address_in(language);
        self.s_size.wrapping_mul(physical.space().unit_size())
    }

    /// `getPointerToRawData()`.
    pub fn pointer_to_raw_data(&self) -> i32 {
        self.s_scnptr
    }

    /// `getPointerToRelocations()`.
    pub fn pointer_to_relocations(&self) -> i32 {
        self.s_relptr
    }

    /// `getPointerToLineNumbers()`.
    pub fn pointer_to_line_numbers(&self) -> i32 {
        self.s_lnnoptr
    }

    /// `getRelocationCount()`.
    pub fn relocation_count(&self) -> i32 {
        self.s_nreloc
    }

    /// `getLineNumberCount()`.
    pub fn line_number_count(&self) -> i32 {
        self.s_nlnno
    }

    /// `getFlags()`.
    pub fn flags(&self) -> i32 {
        self.s_flags
    }

    /// `getReserved()`.
    pub fn reserved(&self) -> i16 {
        self.s_reserved
    }

    /// `getPage()`.
    pub fn page(&self) -> i16 {
        self.s_page
    }

    /// `isProcessedBytes(Language)`: the section's bytes need unit-size byte swapping.
    pub fn is_processed_bytes(&self, language: &dyn Language) -> bool {
        language.get_default_space().unit_size() > 1 && language.is_big_endian()
    }

    /// `isUninitializedData()`.
    pub fn is_uninitialized_data(&self) -> bool {
        (self.s_flags as u32 & STYP_BSS) != 0 || self.s_scnptr == 0
    }

    /// `isInitializedData()`.
    pub fn is_initialized_data(&self) -> bool {
        (self.s_flags as u32 & STYP_DATA) != 0 && (self.s_flags as u32 & STYP_TEXT) == 0
    }

    /// `isData()`.
    pub fn is_data(&self) -> bool {
        self.is_initialized_data() || self.is_uninitialized_data()
    }

    /// `isReadable()`.
    pub fn is_readable(&self) -> bool {
        true
    }

    /// `isGroup()`.
    pub fn is_group(&self) -> bool {
        (self.s_flags as u32 & STYP_GROUP) != 0
    }

    /// `isWritable()`.
    pub fn is_writable(&self) -> bool {
        (self.s_flags as u32 & STYP_TEXT) == 0
    }

    /// `isExecutable()`.
    pub fn is_executable(&self) -> bool {
        (self.s_flags as u32 & STYP_TEXT) != 0
    }

    /// `isAllocated()`.
    pub fn is_allocated(&self) -> bool {
        (self.s_flags as u32 & STYP_COPY) == 0
            && (self.s_flags as u32 & STYP_PAD) == 0
            && (self.s_flags as u32 & STYP_DSECT) == 0
    }

    /// `getRelocations()`.
    pub fn relocations(&self) -> &[CoffRelocation] {
        &self.relocations
    }

    /// `getLineNumbers()`.
    pub fn line_numbers(&self) -> &[CoffLineNumber] {
        &self.line_numbers
    }

    /// `getOffsetUnitSize(Language, CoffSectionHeader)`.
    fn offset_unit_size(language: &dyn Language, section: Option<&CoffSectionHeader>) -> i64 {
        // Assumes all offsets use a consistent unit size based upon the code space.
        match section {
            Some(s) if s.is_explicitly_byte_aligned() => 1,
            _ => i64::from(language.get_default_space().unit_size()),
        }
    }

    /// `getAddress(Language, long, CoffSectionHeader)`: converts an address offset to an
    /// address. The default data space is used when `section` is `None` or a data section, the
    /// default (code) space otherwise; if the offset does not fit, the other space is tried so
    /// that the block can still load.
    pub fn get_address(language: &dyn Language, offset: i64, section: Option<&CoffSectionHeader>) -> Address {
        let is_data = section.map_or(true, CoffSectionHeader::is_data);
        let pick = |data: bool| -> Arc<AddressSpace> {
            if data {
                language.get_default_data_space()
            } else {
                language.get_default_space()
            }
        };
        let mut space = pick(is_data);
        if offset > space.max_address().addressable_word_offset() {
            space = pick(!is_data);
        }
        space.address(offset.wrapping_mul(Self::offset_unit_size(language, section)))
    }

    /// `getAddress(Language, long, AddressSpace)`.
    pub fn get_address_in_space(language: &dyn Language, offset: i64, space: &Arc<AddressSpace>) -> Address {
        space.address(offset.wrapping_mul(Self::offset_unit_size(language, None)))
    }
}

impl StructConverter for CoffSectionHeader {
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(self.layout.class_name());
        tb::add(&mut s, tb::ascii_array(SECTION_NAME_LENGTH as i32)?, "s_name", None)?;
        for field in ["s_paddr", "s_vaddr", "s_size", "s_scnptr", "s_relptr", "s_lnnoptr"] {
            tb::add(&mut s, tb::dword(), field, None)?;
        }
        match self.layout {
            CoffSectionHeaderLayout::Standard | CoffSectionHeaderLayout::I960 => {
                tb::add(&mut s, tb::word(), "s_nreloc", None)?;
                tb::add(&mut s, tb::word(), "s_nlnno", None)?;
                tb::add(&mut s, tb::dword(), "s_flags", None)?;
                if self.layout == CoffSectionHeaderLayout::I960 {
                    tb::add(&mut s, tb::dword(), "s_align", None)?;
                }
            }
            CoffSectionHeaderLayout::Ti1 => {
                tb::add(&mut s, tb::word(), "s_nreloc", None)?;
                tb::add(&mut s, tb::word(), "s_nlnno", None)?;
                tb::add(&mut s, tb::word(), "s_flags", None)?;
                tb::add(&mut s, tb::byte(), "s_reserved", None)?;
                tb::add(&mut s, tb::byte(), "s_page", None)?;
            }
            CoffSectionHeaderLayout::Ti2 => {
                tb::add(&mut s, tb::dword(), "s_nreloc", None)?;
                tb::add(&mut s, tb::dword(), "s_nlnno", None)?;
                tb::add(&mut s, tb::dword(), "s_flags", None)?;
                tb::add(&mut s, tb::word(), "s_reserved", None)?;
                tb::add(&mut s, tb::word(), "s_page", None)?;
            }
        }
        Ok(Box::new(s))
    }
}

impl std::fmt::Display for CoffSectionHeader {
    /// `toString()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} PhysAddr:0x{:x} Size:0x{:x} Flags:0x{:x} ",
            self.s_name, self.s_paddr as u32, self.s_size as u32, self.s_flags as u32
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> CoffHeaderInfo {
        CoffHeaderInfo { magic: 0x8664u16 as i16, symbol_table_pointer: 0, symbol_table_entries: 0 }
    }

    fn standard_bytes(name: &[u8; 8], size: i32, scnptr: i32, flags: u32) -> Vec<u8> {
        let mut b = name.to_vec();
        for v in [0i32, 0, size, scnptr, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b
    }

    #[test]
    fn reads_the_standard_forty_byte_header() {
        let bytes = standard_bytes(b".text\0\0\0", 0x20, 0x64, 0x6050_0020);
        assert_eq!(bytes.len(), 40);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = CoffSectionHeader::read(&mut reader, &info()).unwrap();
        assert_eq!(s.name(), ".text");
        assert_eq!((s.flags() as u32, s.pointer_to_raw_data()), (0x6050_0020, 0x64));
        assert!(s.is_executable() && !s.is_writable() && s.is_allocated() && !s.is_uninitialized_data());
        assert_eq!(s.to_string(), ".text PhysAddr:0x0 Size:0x20 Flags:0x60500020 ");
        assert_eq!(s.to_data_type().unwrap().get_length(), 40);
    }

    #[test]
    fn a_header_without_raw_data_is_uninitialized_and_copy_sections_are_not_allocated() {
        let bytes = standard_bytes(b".bss\0\0\0\0", 8, 0, 0xc030_0080);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = CoffSectionHeader::read(&mut reader, &info()).unwrap();
        assert!(s.is_uninitialized_data() && s.is_data() && s.is_writable());
        let bytes = standard_bytes(b".drect\0\0", 8, 1, 0x10);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        assert!(!CoffSectionHeader::read(&mut reader, &info()).unwrap().is_allocated());
    }

    #[test]
    fn a_zero_name_prefix_names_the_section_from_the_string_table() {
        // symbol table at 40 with no symbols: the string table starts at 40; the name at +4
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0i32.to_le_bytes());
        bytes.extend_from_slice(&4i32.to_le_bytes());
        for v in [0i32; 6] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        bytes.extend_from_slice(&[0; 8]);
        assert_eq!(bytes.len(), 40);
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(b".long_section_name\0");
        let header = CoffHeaderInfo { magic: 0x8664u16 as i16, symbol_table_pointer: 40, symbol_table_entries: 0 };
        let mut reader = BinaryReader::from_bytes(bytes, true);
        assert_eq!(CoffSectionHeader::read(&mut reader, &header).unwrap().name(), ".long_section_name");
    }

    #[test]
    fn the_layout_follows_the_magic() {
        use CoffSectionHeaderLayout::*;
        assert_eq!(CoffSectionHeaderLayout::for_magic(0x00c1), Ti1);
        assert_eq!(CoffSectionHeaderLayout::for_magic(0x00c2), Ti2);
        assert_eq!(CoffSectionHeaderLayout::for_magic(0x0160), I960);
        assert_eq!(CoffSectionHeaderLayout::for_magic(0x014c), Standard);
    }
}
