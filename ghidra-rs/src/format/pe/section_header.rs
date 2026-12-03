//! Port of `ghidra.app.util.bin.format.pe.SectionHeader`.
//!
//! ```text
//! typedef struct _IMAGE_SECTION_HEADER {
//!    BYTE    Name[IMAGE_SIZEOF_SHORT_NAME];
//!    union {
//!            DWORD   PhysicalAddress;
//!            DWORD   VirtualSize;                 // MANDATORY
//!    } Misc;
//!    DWORD   VirtualAddress;                      // MANDATORY
//!    DWORD   SizeOfRawData;                       // MANDATORY
//!    DWORD   PointerToRawData;                    // MANDATORY
//!    DWORD   PointerToRelocations;
//!    DWORD   PointerToLinenumbers;
//!    WORD    NumberOfRelocations;
//!    WORD    NumberOfLinenumbers;
//!    DWORD   Characteristics;                     // MANDATORY
//! } IMAGE_SECTION_HEADER, *PIMAGE_SECTION_HEADER;
//! ```
//!
//! **Ownership.** Java's `SectionHeader` keeps a reference to the `BinaryReader` it was read from
//! so that `toBytes`/`getDataStream`/`getDataByteProvider` can reach the section's raw bytes.
//! A header that owns a reader would make the whole [`NTHeader`](crate::format::pe::nt_header::NTHeader)
//! `!Send`, so those accessors take the reader (or provider) as an argument instead.
//!
//! **Not ported** (PE *writing*, which nothing in the import/analysis path calls): the
//! package-private `SectionHeader(MemoryBlock, OptionalHeader, int)` constructor,
//! `writeHeader`, `writeBytes` and `updatePointers`.

use std::fmt;
use std::sync::OnceLock;

use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::optional_header::OptionalHeader;
use crate::format::pe::pe_utils::align_up;
use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::format::pe::section_flags::SectionFlags;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::enum_::Enum;
use crate::program::model::data::enum_data_type::EnumDataType;

/// Port of `SectionHeader.NAME`: the name to use when converting into a structure data type.
pub const NAME: &str = "IMAGE_SECTION_HEADER";
/// Port of `SectionHeader.IMAGE_SIZEOF_SHORT_NAME`.
pub const IMAGE_SIZEOF_SHORT_NAME: usize = 8;
/// Port of `SectionHeader.IMAGE_SIZEOF_SECTION_HEADER`.
pub const IMAGE_SIZEOF_SECTION_HEADER: i32 = 40;
/// Port of `SectionHeader.NOT_SET`.
pub const NOT_SET: i32 = -1;

/// Section contains code.
pub const IMAGE_SCN_CNT_CODE: i32 = 0x0000_0020;
/// Section contains initialized data.
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: i32 = 0x0000_0040;
/// Section contains uninitialized data.
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: i32 = 0x0000_0080;
/// Section contains information for use by the linker. Only exists in OBJs.
pub const IMAGE_SCN_LNK_INFO: i32 = 0x0000_0200;
/// Section contents will not become part of the image. This only appears in OBJ files.
pub const IMAGE_SCN_LNK_REMOVE: i32 = 0x0000_0800;
/// Section contents is communal data (comdat).
pub const IMAGE_SCN_LNK_COMDAT: i32 = 0x0000_1000;
/// Reset speculative exceptions handling bits in the TLB entries for this section.
pub const IMAGE_SCN_NO_DEFER_SPEC_EXC: i32 = 0x0000_4000;
/// Section content can be accessed relative to GP.
pub const IMAGE_SCN_GPREL: i32 = 0x0000_8000;
/// Align on 1-byte boundary.
pub const IMAGE_SCN_ALIGN_1BYTES: i32 = 0x0010_0000;
/// Align on 2-byte boundary.
pub const IMAGE_SCN_ALIGN_2BYTES: i32 = 0x0020_0000;
/// Align on 4-byte boundary.
pub const IMAGE_SCN_ALIGN_4BYTES: i32 = 0x0030_0000;
/// Align on 8-byte boundary.
pub const IMAGE_SCN_ALIGN_8BYTES: i32 = 0x0040_0000;
/// Align on 16-byte boundary.
pub const IMAGE_SCN_ALIGN_16BYTES: i32 = 0x0050_0000;
/// Align on 32-byte boundary.
pub const IMAGE_SCN_ALIGN_32BYTES: i32 = 0x0060_0000;
/// Align on 64-byte boundary.
pub const IMAGE_SCN_ALIGN_64BYTES: i32 = 0x0070_0000;
/// Align on 128-byte boundary.
pub const IMAGE_SCN_ALIGN_128BYTES: i32 = 0x0080_0000;
/// Align on 256-byte boundary.
pub const IMAGE_SCN_ALIGN_256BYTES: i32 = 0x0090_0000;
/// Align on 512-byte boundary.
pub const IMAGE_SCN_ALIGN_512BYTES: i32 = 0x00A0_0000;
/// Align on 1024-byte boundary.
pub const IMAGE_SCN_ALIGN_1024BYTES: i32 = 0x00B0_0000;
/// Align on 2048-byte boundary.
pub const IMAGE_SCN_ALIGN_2048BYTES: i32 = 0x00C0_0000;
/// Align on 4096-byte boundary.
pub const IMAGE_SCN_ALIGN_4096BYTES: i32 = 0x00D0_0000;
/// Align on 8192-byte boundary.
pub const IMAGE_SCN_ALIGN_8192BYTES: i32 = 0x00E0_0000;
/// Mask for alignment flags.
pub const IMAGE_SCN_ALIGN_MASK: i32 = 0x00F0_0000;
/// Section contains extended relocations.
pub const IMAGE_SCN_LNK_NRELOC_OVFL: i32 = 0x0100_0000;
/// The section can be discarded from the final executable.
pub const IMAGE_SCN_MEM_DISCARDABLE: i32 = 0x0200_0000;
/// Section is not cachable.
pub const IMAGE_SCN_MEM_NOT_CACHED: i32 = 0x0400_0000;
/// The section is not pageable.
pub const IMAGE_SCN_MEM_NOT_PAGED: i32 = 0x0800_0000;
/// Section is shareable.
pub const IMAGE_SCN_MEM_SHARED: i32 = 0x1000_0000;
/// Section is executable.
pub const IMAGE_SCN_MEM_EXECUTE: i32 = 0x2000_0000;
/// Section is readable.
pub const IMAGE_SCN_MEM_READ: i32 = 0x4000_0000;
/// Section is writeable.
pub const IMAGE_SCN_MEM_WRITE: i32 = 0x8000_0000_u32 as i32;

/// Port of `ghidra.app.util.bin.format.pe.SectionHeader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionHeader {
    name: String,
    physical_address: i32,
    virtual_size: i32,
    virtual_address: i32,
    size_of_raw_data: i32,
    pointer_to_raw_data: i32,
    pointer_to_relocations: i32,
    pointer_to_linenumbers: i32,
    number_of_relocations: i16,
    number_of_linenumbers: i16,
    characteristics: i32,
    /// Index of this header in the section table (names a blank section `SECTION.<n>`).
    section_number: usize,
    /// Length of the file the header was read from (`reader.length()`).
    file_length: i64,
    // The release caches each aligned value (so a note is logged once); see `getAligned*`.
    aligned_virtual_size: OnceLock<i32>,
    aligned_virtual_address: OnceLock<i32>,
    aligned_size_of_raw_data: OnceLock<i32>,
    aligned_pointer_to_raw_data: OnceLock<i32>,
}

/// `String.trim()`: strips every leading/trailing char `<= U+0020`.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// `Integer.parseInt(String)` for the radix-10 forms a section-name offset can take (optional
/// sign, then digits).
fn parse_java_int(s: &str) -> Option<i32> {
    s.parse::<i32>().ok()
}

impl SectionHeader {
    /// Port of `SectionHeader.readSectionHeader(BinaryReader, long, long)`: reads a header from
    /// `index`. `string_table_offset` is the offset of the COFF string table, or `-1` when it is
    /// not available (names of the form `/NN` are then left as written).
    pub fn read_section_header(
        reader: &mut BinaryReader,
        index: u64,
        string_table_offset: i64,
        section_number: usize,
    ) -> io::Result<Self> {
        let mut name = java_trim(&reader.read_ascii_string_fixed(index, IMAGE_SIZEOF_SHORT_NAME)?).to_string();
        if name.starts_with('/') && string_table_offset != -1 {
            if let Some(name_offset) = parse_java_int(&name[1..]) {
                let long_name_index = string_table_offset + name_offset as i64;
                if long_name_index >= 0 {
                    // Format or out-of-bounds errors are ignored: the name stays as it was.
                    if let Ok(long_name) = reader.read_ascii_string(long_name_index as u64) {
                        name = long_name;
                    }
                }
            }
        }

        // The IMAGE_SIZEOF_SHORT_NAME bytes are always allocated, whatever the name length.
        reader.set_pointer_index(index + IMAGE_SIZEOF_SHORT_NAME as u64);

        let virtual_size = reader.read_next_int()?;
        let virtual_address = reader.read_next_int()?;
        let size_of_raw_data = reader.read_next_int()?;
        let pointer_to_raw_data = reader.read_next_int()?;
        let pointer_to_relocations = reader.read_next_int()?;
        let pointer_to_linenumbers = reader.read_next_int()?;
        let number_of_relocations = reader.read_next_short()?;
        let number_of_linenumbers = reader.read_next_short()?;
        let characteristics = reader.read_next_int()?;

        Ok(SectionHeader {
            name,
            physical_address: virtual_size,
            virtual_size,
            virtual_address,
            size_of_raw_data,
            pointer_to_raw_data,
            pointer_to_relocations,
            pointer_to_linenumbers,
            number_of_relocations,
            number_of_linenumbers,
            characteristics,
            section_number,
            file_length: reader.length()? as i64,
            aligned_virtual_size: OnceLock::new(),
            aligned_virtual_address: OnceLock::new(),
            aligned_size_of_raw_data: OnceLock::new(),
            aligned_pointer_to_raw_data: OnceLock::new(),
        })
    }

    /// Port of `getName()`: the ASCII name of the section (not guaranteed to be NUL-terminated
    /// on disk, and truncated to eight characters unless resolved through the string table).
    pub fn get_name(&self) -> &str {
        &self.name
    }

    /// Port of `getReadableName()`: the name with every non-printable-ASCII character replaced
    /// by an underscore.
    pub fn get_readable_name(&self) -> String {
        if self.name.trim().is_empty() {
            return format!("SECTION.{}", self.section_number);
        }
        self.name
            .chars()
            .map(|c| if (' '..='~').contains(&c) { c } else { '_' })
            .collect()
    }

    /// Port of `getPhysicalAddress()`.
    pub fn get_physical_address(&self) -> i32 {
        self.physical_address
    }

    /// Port of `getVirtualAddress()`: the RVA where the section begins in memory.
    pub fn get_virtual_address(&self) -> i32 {
        self.virtual_address
    }

    /// Port of `getAlignedVirtualAddress(OptionalHeader)` (the release): the RVA rounded up to
    /// the section alignment of `optional_header`.
    pub fn get_aligned_virtual_address(&self, optional_header: &OptionalHeader) -> i32 {
        *self
            .aligned_virtual_address
            .get_or_init(|| align_up(self.virtual_address, optional_header.get_section_alignment()))
    }

    /// Port of `getVirtualSize()` (the release): the `VirtualSize` field as it is on disk.
    pub fn get_virtual_size(&self) -> i32 {
        self.virtual_size
    }

    /// Port of `getAlignedVirtualSize(OptionalHeader, MessageLog)`: the virtual size rounded up to
    /// the section alignment; the aligned `SizeOfRawData` when the header says zero.
    pub fn get_aligned_virtual_size(&self, optional_header: &OptionalHeader, log: &MessageLog) -> i32 {
        if let Some(size) = self.aligned_virtual_size.get() {
            return *size;
        }
        let size = if self.virtual_size != 0 {
            align_up(self.virtual_size, optional_header.get_section_alignment())
        } else {
            self.get_aligned_size_of_raw_data(optional_header, log)
        };
        *self.aligned_virtual_size.get_or_init(|| size)
    }

    /// Port of `getSizeOfRawData()`.
    pub fn get_size_of_raw_data(&self) -> i32 {
        self.size_of_raw_data
    }

    /// Port of `getAlignedSizeOfRawData(OptionalHeader, MessageLog)`: `SizeOfRawData` rounded up
    /// to the file alignment, no larger than the aligned virtual size and not extending past the
    /// end of the file (each adjustment is noted in `log`).
    pub fn get_aligned_size_of_raw_data(&self, optional_header: &OptionalHeader, log: &MessageLog) -> i32 {
        if let Some(size) = self.aligned_size_of_raw_data.get() {
            return *size;
        }
        let file_alignment = optional_header.get_file_alignment();
        if file_alignment != 0 && self.size_of_raw_data.wrapping_rem(file_alignment) != 0 {
            log.append_msg(format!(
                "NOTE: Section '{}' has SizeOfRawData (0x{:x}) that is not a multiple of the file alignment (0x{:x})",
                self.name, self.size_of_raw_data, file_alignment
            ));
        }
        let mut size = if file_alignment > 0 {
            align_up(self.size_of_raw_data, file_alignment)
        } else {
            self.size_of_raw_data
        };

        // Malware can deliberately set invalid or abnormally large values of SizeOfRawData to
        // break static analysis. If we suspect that is happening, default to the VirtualSize. This
        // may result in padding bytes being replaced by garbage bytes, but it will allow the
        // binary to be imported and analyzed.
        if self.size_of_raw_data < 0 {
            log.append_msg(format!(
                "NOTE: Section '{}' has negative SizeOfRawData (0x{:x})",
                self.name, self.size_of_raw_data
            ));
            log.append_msg(format!("Using '{}' VirtualSize (0x{:x}) in its place", self.name, self.virtual_size));
            size = self.virtual_size;
        }

        // Ensure SizeOfRawData does not exceed the aligned VirtualSize. (With a zero VirtualSize the
        // aligned virtual size *is* the aligned raw size, which the release computes by calling
        // `getAlignedVirtualSize` from here and back until the stack overflows; the bound is then
        // the value itself.)
        if self.virtual_size != 0 {
            size = size.min(self.get_aligned_virtual_size(optional_header, log));
        }

        // Ensure aligned PointerToRawData + SizeOfRawData doesn't exceed the length of the file
        let ptr = self.get_aligned_pointer_to_raw_data(log);
        if i64::from(ptr) + i64::from(size) > self.file_length {
            let new_size = (self.file_length - i64::from(ptr)) as i32;
            log.append_msg(format!(
                "NOTE: Section '{}' exceeds file length...truncating aligned SizeOfRawData from {} to {}",
                self.name, size, new_size
            ));
            size = new_size;
        }
        *self.aligned_size_of_raw_data.get_or_init(|| size)
    }

    /// Port of `getPointerToRawData()` (the release): the `PointerToRawData` field as it is on disk.
    pub fn get_pointer_to_raw_data(&self) -> i32 {
        self.pointer_to_raw_data
    }

    /// Port of `getAlignedPointerToRawData(OptionalHeader, MessageLog)`: the file offset of the
    /// section data, or `0` (with a note) when it begins after the end of the file.
    ///
    /// The release computes `alignDown(pointerToRawData, 0x200)` for a file alignment of at least
    /// `0x200` but discards the result, so the value is not changed.
    pub fn get_aligned_pointer_to_raw_data(&self, log: &MessageLog) -> i32 {
        if let Some(ptr) = self.aligned_pointer_to_raw_data.get() {
            return *ptr;
        }
        let mut ptr = self.pointer_to_raw_data;
        // Ensure aligned PointerToRawData is within file bounds
        if i64::from(ptr) >= self.file_length {
            log.append_msg(format!("NOTE: Section '{}' begins after end of file!", self.name));
            ptr = 0;
        }
        *self.aligned_pointer_to_raw_data.get_or_init(|| ptr)
    }

    /// Port of `getPointerToRelocations()`.
    pub fn get_pointer_to_relocations(&self) -> i32 {
        self.pointer_to_relocations
    }

    /// Port of `getNumberOfRelocations()`.
    pub fn get_number_of_relocations(&self) -> i16 {
        self.number_of_relocations
    }

    /// Port of `getPointerToLinenumbers()`.
    pub fn get_pointer_to_linenumbers(&self) -> i32 {
        self.pointer_to_linenumbers
    }

    /// Port of `getCharacteristics()`: the section attribute flags.
    pub fn get_characteristics(&self) -> i32 {
        self.characteristics
    }

    /// Port of `getNumberOfLinenumbers()`.
    pub fn get_number_of_linenumbers(&self) -> i16 {
        self.number_of_linenumbers
    }

    /// Port of `toBytes(DataConverter)`: the section's raw bytes, read through `reader`.
    pub fn to_bytes(&self, reader: &BinaryReader) -> io::Result<Vec<u8>> {
        reader.read_byte_array(
            self.get_pointer_to_raw_data() as u64,
            self.get_size_of_raw_data().max(0) as usize,
        )
    }
}

impl fmt::Display for SectionHeader {
    /// Port of `toString()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Section Header:")?;
        writeln!(f, "\tname:                 {}", self.name)?;
        writeln!(f, "\tphysicalAddress:      {:x}", self.physical_address)?;
        writeln!(f, "\tvirtualSize:          {:x}", self.virtual_size)?;
        writeln!(f, "\tvirtualAddress:       {:x}", self.virtual_address)?;
        writeln!(f, "\tsizeOfRawData:        {:x}", self.size_of_raw_data)?;
        writeln!(f, "\tpointerToRawData:     {:x}", self.pointer_to_raw_data)?;
        writeln!(f, "\tpointerToRelocations: {:x}", self.pointer_to_relocations)?;
        writeln!(f, "\tpointerToLinenumbers: {:x}", self.pointer_to_linenumbers)?;
        writeln!(f, "\tnumberOfRelocations:  {:x}", self.number_of_relocations)?;
        writeln!(f, "\tnumberOfLinenumbers:  {:x}", self.number_of_linenumbers)?;
        writeln!(f, "\tcharacteristics:      {:x}", self.characteristics)
    }
}

impl StructConverter for SectionHeader {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut union = tb::new_union("Misc");
        tb::add(&mut union, tb::dword(), "PhysicalAddress", None)?;
        tb::add(&mut union, tb::dword(), "VirtualSize", None)?;
        let union = tb::finish_union(union)?;

        let mut s = tb::new_struct(NAME);
        tb::add(&mut s, tb::ascii_array(8)?, "Name", None)?;
        tb::add(&mut s, union, "Misc", None)?;
        tb::add(&mut s, tb::ibo32(), "VirtualAddress", None)?;
        tb::add(&mut s, tb::dword(), "SizeOfRawData", None)?;
        tb::add(&mut s, tb::dword(), "PointerToRawData", None)?;
        tb::add(&mut s, tb::dword(), "PointerToRelocations", None)?;
        tb::add(&mut s, tb::dword(), "PointerToLinenumbers", None)?;
        tb::add(&mut s, tb::word(), "NumberOfRelocations", None)?;
        tb::add(&mut s, tb::word(), "NumberOfLinenumbers", None)?;

        let mut flags = EnumDataType::new_in_category(
            CategoryPath::parse("/PE").map_err(tb::invalid)?,
            "SectionFlags",
            4,
        );
        for flag in SectionFlags::ALL {
            flags.add(flag.alias(), flag.mask() as i64);
        }
        tb::add(&mut s, Box::new(flags), "Characteristics", None)?;
        tb::finish_struct(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_bytes(name: &[u8; 8], vsize: i32, va: i32, raw_size: i32, raw_ptr: i32, ch: i32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(name);
        for v in [vsize, va, raw_size, raw_ptr, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&0i16.to_le_bytes());
        b.extend_from_slice(&0i16.to_le_bytes());
        b.extend_from_slice(&ch.to_le_bytes());
        b
    }

    #[test]
    fn reads_all_fields_and_trims_the_name() {
        let bytes = header_bytes(b".text\0\0\0", 0x1234, 0x1000, 0x1400, 0x400, 0x60000020);
        assert_eq!(bytes.len(), IMAGE_SIZEOF_SECTION_HEADER as usize);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        assert_eq!(s.get_name(), ".text");
        assert_eq!(s.get_virtual_size(), 0x1234);
        assert_eq!(s.get_physical_address(), 0x1234);
        assert_eq!(s.get_virtual_address(), 0x1000);
        assert_eq!(s.get_size_of_raw_data(), 0x1400);
        assert_eq!(s.get_pointer_to_raw_data(), 0x400);
        assert_eq!(s.get_characteristics(), 0x60000020);
        assert_ne!(s.get_characteristics() & IMAGE_SCN_MEM_EXECUTE, 0);
        assert_eq!(s.get_characteristics() & IMAGE_SCN_MEM_WRITE, 0);
    }

    #[test]
    fn the_getters_give_the_fields_as_on_disk_in_the_release() {
        // the development snapshot answered a zero virtual size with SizeOfRawData and a raw
        // pointer below 0x200 with zero; the release does neither
        let bytes = header_bytes(b".bss\0\0\0\0", 0, 0x5000, 0x800, 0x100, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        assert_eq!(s.get_virtual_size(), 0);
        assert_eq!(s.get_pointer_to_raw_data(), 0x100);
    }

    /// A 64-bit optional header with the given alignments (`x86_64` PE32+ layout).
    fn optional_header(section_alignment: i32, file_alignment: i32) -> OptionalHeader {
        OptionalHeader::for_alignment_tests(section_alignment, file_alignment)
    }

    #[test]
    fn aligned_values_follow_the_release_rules() {
        // .text: VirtualSize 0x1234 at 0x1000, 0x1400 raw bytes at 0x400 in a 0x2000 byte file
        let mut bytes = header_bytes(b".text\0\0\0", 0x1234, 0x1000, 0x1400, 0x400, 0);
        bytes.resize(0x2000, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        let oh = optional_header(0x1000, 0x200);
        let log = MessageLog::new();

        assert_eq!(s.get_aligned_virtual_address(&oh), 0x1000);
        assert_eq!(s.get_aligned_virtual_size(&oh, &log), 0x2000);
        assert_eq!(s.get_aligned_pointer_to_raw_data(&log), 0x400);
        assert_eq!(s.get_aligned_size_of_raw_data(&oh, &log), 0x1400);
        assert!(log.to_string().is_empty(), "nothing to note: {log}");
    }

    #[test]
    fn a_zero_virtual_size_takes_the_aligned_raw_size_and_a_short_file_truncates_it() {
        // 0x300 raw bytes (not a multiple of 0x200) at 0x400, but the file ends at 0x600
        let mut bytes = header_bytes(b".data\0\0\0", 0, 0x3000, 0x300, 0x400, 0);
        bytes.resize(0x600, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        let oh = optional_header(0x1000, 0x200);
        let log = MessageLog::new();

        // (the release recurses without end for a zero VirtualSize; here the aligned virtual size is
        // the aligned raw size, truncated to the file)
        assert_eq!(s.get_aligned_virtual_size(&oh, &log), 0x200);
        assert_eq!(s.get_aligned_size_of_raw_data(&oh, &log), 0x200);
        let text = log.to_string();
        assert!(text.contains("not a multiple of the file alignment (0x200)"), "{text}");
        assert!(text.contains("truncating aligned SizeOfRawData from 1024 to 512"), "{text}");
    }

    #[test]
    fn a_section_that_begins_after_the_end_of_the_file_has_no_raw_data() {
        let mut bytes = header_bytes(b".late\0\0\0", 0x100, 0x4000, 0x200, 0x5000, 0);
        bytes.resize(0x400, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        let oh = optional_header(0x1000, 0x200);
        let log = MessageLog::new();

        assert_eq!(s.get_aligned_pointer_to_raw_data(&log), 0);
        // the size is then checked against the file from offset 0 (as the release does), so it
        // survives: 0x200 fits in the 0x400 byte file
        assert_eq!(s.get_aligned_size_of_raw_data(&oh, &log), 0x200);
        assert!(log.to_string().contains("begins after end of file"));
    }

    #[test]
    fn a_blank_name_is_named_by_its_position_in_the_section_table() {
        let bytes = header_bytes(&[0; 8], 1, 1, 1, 1, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 3).unwrap();
        assert_eq!(s.get_readable_name(), "SECTION.3");
    }

    #[test]
    fn slash_name_resolves_through_the_string_table() {
        // Header at 0, string table at 0x30 holding ".long_section" at offset 4.
        let mut bytes = header_bytes(b"/4\0\0\0\0\0\0", 0x10, 0x1000, 0, 0, 0);
        bytes.resize(0x30, 0);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes.extend_from_slice(b".long_section\0");
        let mut reader = BinaryReader::from_bytes(bytes.clone(), true);
        let s = SectionHeader::read_section_header(&mut reader, 0, 0x30, 0).unwrap();
        assert_eq!(s.get_name(), ".long_section");

        // Without a string table the name is left as written.
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        assert_eq!(s.get_name(), "/4");
    }

    #[test]
    fn unparsable_or_out_of_range_slash_name_is_kept() {
        let bytes = header_bytes(b"/zz\0\0\0\0\0", 1, 1, 1, 1, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, 0x30, 0).unwrap();
        assert_eq!(s.get_name(), "/zz");

        let bytes = header_bytes(b"/999999\0", 1, 1, 1, 1, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, 0x30, 0).unwrap();
        assert_eq!(s.get_name(), "/999999");
    }

    #[test]
    fn readable_name_replaces_non_printable_characters() {
        let bytes = header_bytes(b".te\x01t\x7f\0\0", 1, 1, 1, 1, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        assert_eq!(s.get_readable_name(), ".te_t_");
    }

    #[test]
    fn truncated_header_is_an_io_error() {
        let mut bytes = header_bytes(b".text\0\0\0", 1, 1, 1, 1, 0);
        bytes.truncate(30);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        assert!(SectionHeader::read_section_header(&mut reader, 0, -1, 0).is_err());
    }

    #[test]
    fn to_bytes_reads_the_raw_section_data() {
        let mut bytes = header_bytes(b".data\0\0\0", 4, 0x1000, 4, 0x200, 0);
        bytes.resize(0x200, 0);
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        assert_eq!(s.to_bytes(&reader).unwrap(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn to_data_type_builds_the_section_structure() {
        let bytes = header_bytes(b".text\0\0\0", 1, 1, 1, 1, 0);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        let dt = s.to_data_type().unwrap();
        assert_eq!(dt.get_name(), NAME);
        assert_eq!(dt.get_length(), IMAGE_SIZEOF_SECTION_HEADER);
    }

    #[test]
    fn display_uses_hex_fields() {
        let bytes = header_bytes(b".text\0\0\0", 0x10, 0x1000, 0x10, 0x200, 0x20);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let s = SectionHeader::read_section_header(&mut reader, 0, -1, 0).unwrap();
        let text = s.to_string();
        assert!(text.contains("virtualAddress:       1000"));
        assert!(text.contains("name:                 .text"));
    }
}
