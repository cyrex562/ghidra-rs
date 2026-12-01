//! Port of `ghidra.app.util.bin.format.pe.BaseRelocation`.
//!
//! ```text
//! typedef struct _IMAGE_BASE_RELOCATION {
//!     DWORD   VirtualAddress;
//!     DWORD   SizeOfBlock;
//!     //  WORD    TypeOffset[1];
//! } IMAGE_BASE_RELOCATION;
//! ```
//!
//! **Markup not ported.** Java's `markup(...)` lays the block header and each `TypeOffset` word
//! down as listing data; the parsed model is complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_array_converter::ByteArrayConverter;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::nt_header::MAX_SANE_COUNT;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;
use crate::util::DataConverter;

/// Port of `BaseRelocation.NAME`.
pub const NAME: &str = "IMAGE_BASE_RELOCATION";
/// Port of `BaseRelocation.IMAGE_SIZEOF_BASE_RELOCATION`.
pub const IMAGE_SIZEOF_BASE_RELOCATION: i32 = 8;

/// Port of `BaseRelocation.IMAGE_REL_BASED_NOOP`.
pub const IMAGE_REL_BASED_NOOP: i32 = 0;
/// Port of `BaseRelocation.IMAGE_REL_BASED_ABSOLUTE`.
pub const IMAGE_REL_BASED_ABSOLUTE: i32 = 0;
/// Port of `BaseRelocation.IMAGE_REL_BASED_HIGH`.
pub const IMAGE_REL_BASED_HIGH: i32 = 1;
/// Port of `BaseRelocation.IMAGE_REL_BASED_LOW`.
pub const IMAGE_REL_BASED_LOW: i32 = 2;
/// Port of `BaseRelocation.IMAGE_REL_BASED_HIGHLOW`.
pub const IMAGE_REL_BASED_HIGHLOW: i32 = 3;
/// Port of `BaseRelocation.IMAGE_REL_BASED_HIGHADJ`.
pub const IMAGE_REL_BASED_HIGHADJ: i32 = 4;
/// Port of `BaseRelocation.IMAGE_REL_BASED_MIPS_JMPADDR`.
pub const IMAGE_REL_BASED_MIPS_JMPADDR: i32 = 5;
/// Port of `BaseRelocation.IMAGE_REL_BASED_SECTION`.
pub const IMAGE_REL_BASED_SECTION: i32 = 6;
/// Port of `BaseRelocation.IMAGE_REL_BASED_REL32`.
pub const IMAGE_REL_BASED_REL32: i32 = 7;
/// Port of `BaseRelocation.IMAGE_REL_BASED_MIPS_JMPADDR16`.
pub const IMAGE_REL_BASED_MIPS_JMPADDR16: i32 = 9;
/// Port of `BaseRelocation.IMAGE_REL_BASED_IA64_IMM64`.
pub const IMAGE_REL_BASED_IA64_IMM64: i32 = 9;
/// Port of `BaseRelocation.IMAGE_REL_BASED_DIR64`.
pub const IMAGE_REL_BASED_DIR64: i32 = 10;
/// Port of `BaseRelocation.IMAGE_REL_BASED_HIGH3ADJ`.
pub const IMAGE_REL_BASED_HIGH3ADJ: i32 = 11;

/// Port of `BaseRelocation.TYPE_STRINGS`.
pub const TYPE_STRINGS: [&str; 11] = [
    "ABSOLUTE",
    "HIGH",
    "LOW",
    "HIGHLOW",
    "HIGHADJ",
    "MIPS_JMPADDR",
    "RESERVED",
    "THUMB_MOV32",
    "RISCV_LOW12S",
    "MIPS_JMPADDR16",
    "DIR64",
];

/// Port of the inner class `BaseRelocation.TypeOffset`: one 16-bit relocation word, a 4-bit type
/// in the high nibble and a 12-bit offset into the block's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeOffset {
    type_offset: i16,
    type_: i32,
    offset: i32,
}

impl TypeOffset {
    /// Port of `TypeOffset(short)`: splits the raw word into its type and offset.
    pub fn from_raw(type_offset: i16) -> Self {
        TypeOffset {
            type_offset,
            type_: (((type_offset as i32) & 0xF000) >> 12) & 0x000F,
            offset: (type_offset as i32) & 0x0FFF,
        }
    }

    /// Port of `TypeOffset(int, int)`: packs a type and an offset into the raw word.
    pub fn new(type_: i32, offset: i32) -> Self {
        TypeOffset {
            type_offset: (((type_ & 0xf) << 12) | (offset & 0xfff)) as i16,
            type_,
            offset,
        }
    }

    /// The relocation type (`IMAGE_REL_BASED_*`).
    pub fn get_type(&self) -> i32 {
        self.type_
    }

    /// The offset of the relocated location within the block's page.
    pub fn get_offset(&self) -> i32 {
        self.offset
    }

    /// The raw 16-bit word.
    pub fn get_type_offset(&self) -> i16 {
        self.type_offset
    }
}

impl StructConverter for TypeOffset {
    /// Port of `TypeOffset.toDataType()`: a `WORD`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        Ok(tb::word())
    }
}

/// Port of `ghidra.app.util.bin.format.pe.BaseRelocation`: one page's block of relocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseRelocation {
    virtual_address: i32,
    size_of_block: i32,
    type_offset_list: Vec<TypeOffset>,
}

impl BaseRelocation {
    /// Port of the public `BaseRelocation(BinaryReader)`: reads sequentially from the reader's
    /// current position.
    pub fn read_next(reader: &mut BinaryReader) -> io::Result<Self> {
        let virtual_address = reader.read_next_int()?;
        let size_of_block = reader.read_next_int()?;
        let len = (size_of_block - IMAGE_SIZEOF_BASE_RELOCATION) / 2;
        let mut type_offset_list = Vec::new();
        for _ in 0..len {
            type_offset_list.push(TypeOffset::from_raw(reader.read_next_short()?));
        }
        Ok(BaseRelocation { virtual_address, size_of_block, type_offset_list })
    }

    /// Port of the package-private `BaseRelocation(BinaryReader, int)`: reads the block at
    /// `index`. A negative page address, or a block size that is negative or larger than
    /// [`MAX_SANE_COUNT`], leaves the block without entries.
    pub fn read(reader: &BinaryReader, index: u64) -> io::Result<Self> {
        let virtual_address = reader.read_int(index)?;
        let size_of_block = reader.read_int(index + 4)?;
        let mut reloc = BaseRelocation { virtual_address, size_of_block, type_offset_list: Vec::new() };
        if virtual_address < 0 {
            return Ok(reloc);
        }
        if size_of_block < 0 || size_of_block > MAX_SANE_COUNT {
            return Ok(reloc);
        }
        let len = (size_of_block - IMAGE_SIZEOF_BASE_RELOCATION) / 2;
        let mut index = index + 8;
        for _ in 0..len {
            reloc.type_offset_list.push(TypeOffset::from_raw(reader.read_short(index)?));
            index += 2;
        }
        Ok(reloc)
    }

    /// Port of the package-private `BaseRelocation(int)`: an empty block for the page at
    /// `virtual_address`.
    pub fn new(virtual_address: i32) -> Self {
        BaseRelocation {
            virtual_address,
            size_of_block: IMAGE_SIZEOF_BASE_RELOCATION,
            type_offset_list: Vec::new(),
        }
    }

    /// Port of `addRelocation(int, int)`.
    pub fn add_relocation(&mut self, type_: i32, offset: i32) {
        self.type_offset_list.push(TypeOffset::new(type_, offset));
        self.size_of_block += 2;
    }

    /// Port of `getVirtualAddress()`: the RVA of the page this block relocates.
    pub fn get_virtual_address(&self) -> i32 {
        self.virtual_address
    }

    /// Port of `getSizeOfBlock()`: the header plus every `TypeOffset` word.
    pub fn get_size_of_block(&self) -> i32 {
        self.size_of_block
    }

    /// Port of `getCount()`.
    pub fn get_count(&self) -> usize {
        self.type_offset_list.len()
    }

    /// Port of `getTypeOffset(int)`. Panics on an out-of-range index, as Java throws.
    pub fn get_type_offset(&self, index: usize) -> TypeOffset {
        self.type_offset_list[index]
    }

    /// Port of `getOffset(int)`.
    pub fn get_offset(&self, index: usize) -> i32 {
        self.type_offset_list[index].offset
    }

    /// Port of `getType(int)`.
    pub fn get_type(&self, index: usize) -> i32 {
        self.type_offset_list[index].type_
    }

    /// All the block's relocation words, in file order.
    pub fn get_type_offsets(&self) -> &[TypeOffset] {
        &self.type_offset_list
    }

    /// Port of `getName(int)`: the display name of relocation type `type_`.
    pub fn get_name(type_: i32) -> &'static str {
        if type_ >= 0 && (type_ as usize) < TYPE_STRINGS.len() {
            TYPE_STRINGS[type_ as usize]
        } else {
            "<UNKNOWN TYPE>"
        }
    }
}

impl StructConverter for BaseRelocation {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(NAME);
        tb::add(&mut s, tb::dword(), "VirtualAddress", None)?;
        tb::add(&mut s, tb::dword(), "SizeOfBlock", None)?;
        tb::finish_struct(s)
    }
}

impl ByteArrayConverter for BaseRelocation {
    /// Port of `toBytes(DataConverter)`.
    fn to_bytes(&self, dc: &dyn DataConverter) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0u8; self.size_of_block.max(0) as usize];
        if bytes.len() < IMAGE_SIZEOF_BASE_RELOCATION as usize + 2 * self.type_offset_list.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SizeOfBlock is too small for the relocation entries",
            ));
        }
        dc.put_int_at(&mut bytes, 0, self.virtual_address);
        dc.put_int_at(&mut bytes, 4, self.size_of_block);
        let mut pos = 8;
        for entry in &self.type_offset_list {
            dc.put_short_at(&mut bytes, pos, entry.type_offset);
            pos += 2;
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::little_endian_data_converter::INSTANCE;

    fn block(va: i32, words: &[u16]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&va.to_le_bytes());
        b.extend_from_slice(&((8 + 2 * words.len()) as i32).to_le_bytes());
        for w in words {
            b.extend_from_slice(&w.to_le_bytes());
        }
        b
    }

    #[test]
    fn type_offset_splits_nibble_and_twelve_bit_offset() {
        let t = TypeOffset::from_raw(0xA123u16 as i16);
        assert_eq!(t.get_type(), IMAGE_REL_BASED_DIR64);
        assert_eq!(t.get_offset(), 0x123);
        let packed = TypeOffset::new(IMAGE_REL_BASED_HIGHLOW, 0x456);
        assert_eq!(packed.get_type_offset(), 0x3456);
        assert_eq!(TypeOffset::from_raw(packed.get_type_offset()), packed);
    }

    #[test]
    fn reads_a_block_by_index() {
        let reader = BinaryReader::from_bytes(block(0x2000, &[0xA010, 0xA020, 0x0000]), true);
        let r = BaseRelocation::read(&reader, 0).unwrap();
        assert_eq!(r.get_virtual_address(), 0x2000);
        assert_eq!(r.get_size_of_block(), 14);
        assert_eq!(r.get_count(), 3);
        assert_eq!(r.get_type(0), IMAGE_REL_BASED_DIR64);
        assert_eq!(r.get_offset(1), 0x20);
        assert_eq!(r.get_type(2), IMAGE_REL_BASED_ABSOLUTE);
    }

    #[test]
    fn reads_a_block_sequentially() {
        let mut reader = BinaryReader::from_bytes(block(0x3000, &[0x3001]), true);
        let r = BaseRelocation::read_next(&mut reader).unwrap();
        assert_eq!(r.get_count(), 1);
        assert_eq!(r.get_type(0), IMAGE_REL_BASED_HIGHLOW);
        assert_eq!(reader.get_pointer_index(), 10);
    }

    #[test]
    fn insane_sizes_and_negative_pages_leave_the_block_empty() {
        let mut b = block(0x2000, &[0x1000]);
        b[4..8].copy_from_slice(&0x7fff_0000i32.to_le_bytes());
        let reader = BinaryReader::from_bytes(b, true);
        let r = BaseRelocation::read(&reader, 0).unwrap();
        assert_eq!(r.get_count(), 0);
        assert_eq!(r.get_size_of_block(), 0x7fff_0000);

        let reader = BinaryReader::from_bytes(block(-5, &[0x1000]), true);
        assert_eq!(BaseRelocation::read(&reader, 0).unwrap().get_count(), 0);
    }

    #[test]
    fn block_running_past_the_end_is_an_error() {
        let mut b = block(0x2000, &[1, 2]);
        b.truncate(10);
        let reader = BinaryReader::from_bytes(b, true);
        assert!(BaseRelocation::read(&reader, 0).is_err());
    }

    #[test]
    fn names_cover_the_table_and_unknown_types() {
        assert_eq!(BaseRelocation::get_name(0), "ABSOLUTE");
        assert_eq!(BaseRelocation::get_name(10), "DIR64");
        assert_eq!(BaseRelocation::get_name(11), "<UNKNOWN TYPE>");
        assert_eq!(BaseRelocation::get_name(-1), "<UNKNOWN TYPE>");
    }

    #[test]
    fn building_and_serialising_a_block_round_trips() {
        let mut r = BaseRelocation::new(0x4000);
        r.add_relocation(IMAGE_REL_BASED_DIR64, 0x18);
        r.add_relocation(IMAGE_REL_BASED_HIGHLOW, 0x20);
        assert_eq!(r.get_size_of_block(), 12);
        let bytes = r.to_bytes(&INSTANCE).unwrap();
        assert_eq!(bytes, block(0x4000, &[0xA018, 0x3020]));
        let reader = BinaryReader::from_bytes(bytes, true);
        assert_eq!(BaseRelocation::read(&reader, 0).unwrap(), r);
    }

    #[test]
    fn data_type_is_the_eight_byte_header() {
        assert_eq!(BaseRelocation::new(0).to_data_type().unwrap().get_length(), 8);
        assert_eq!(TypeOffset::new(0, 0).to_data_type().unwrap().get_length(), 2);
    }
}
