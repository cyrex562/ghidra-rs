//! Port of `ghidra.app.util.bin.format.mz.OldDOSHeader`: the 28-byte `OLD_IMAGE_DOS_HEADER` of a
//! DOS MZ executable.
//!
//! [`DOSHeader`](crate::format::mz::dos_header::DOSHeader) (the full 64-byte PE-era header)
//! extends this class in Java; in Rust it embeds an `OldDOSHeader`.
//!
//! Java's `OldDOSHeader` keeps the `BinaryReader` (used by the subclass to read the DOS stub);
//! the readers are passed explicitly instead. The `Writeable.write(RandomAccessFile,
//! DataConverter)` method (PE writing) is not ported.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::structure_data_type::StructureDataType;

/// Port of `OldDOSHeader.NAME`.
pub const NAME: &str = "OLD_IMAGE_DOS_HEADER";
/// Port of `OldDOSHeader.IMAGE_DOS_SIGNATURE`: `MZ`.
pub const IMAGE_DOS_SIGNATURE: i16 = 0x5A4D;

/// The `(field name, comment)` of each `WORD` field after the magic, in file order.
const FIELDS: [(&str, &str); 14] = [
    ("e_magic", "Magic number"),
    ("e_cblp", "Bytes of last page"),
    ("e_cp", "Pages in file"),
    ("e_crlc", "Relocations"),
    ("e_cparhdr", "Size of header in paragraphs"),
    ("e_minalloc", "Minimum extra paragraphs needed"),
    ("e_maxalloc", "Maximum extra paragraphs needed"),
    ("e_ss", "Initial (relative) SS value"),
    ("e_sp", "Initial SP value"),
    ("e_csum", "Checksum"),
    ("e_ip", "Initial IP value"),
    ("e_cs", "Initial (relative) CS value"),
    ("e_lfarlc", "File address of relocation table"),
    ("e_ovno", "Overlay number"),
];

/// Port of `ghidra.app.util.bin.format.mz.OldDOSHeader`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OldDOSHeader {
    e_magic: i16,
    e_cblp: i16,
    e_cp: i16,
    e_crlc: i16,
    e_cparhdr: i16,
    e_minalloc: i16,
    e_maxalloc: i16,
    e_ss: i16,
    e_sp: i16,
    e_csum: i16,
    e_ip: i16,
    e_cs: i16,
    e_lfarlc: i16,
    e_ovno: i16,
}

impl OldDOSHeader {
    /// Port of `OldDOSHeader(BinaryReader)` and `parse()`: reads from offset 0. When the first
    /// word is not `MZ` the remaining fields are left zero.
    pub fn new(reader: &mut BinaryReader) -> io::Result<Self> {
        let mut h = OldDOSHeader::default();
        h.parse(reader)?;
        Ok(h)
    }

    /// Port of `OldDOSHeader.parse()`.
    pub(crate) fn parse(&mut self, reader: &mut BinaryReader) -> io::Result<()> {
        reader.set_pointer_index(0);
        self.e_magic = reader.read_next_short()?;
        if !self.is_dos_signature() {
            return Ok(());
        }
        self.e_cblp = reader.read_next_short()?;
        self.e_cp = reader.read_next_short()?;
        self.e_crlc = reader.read_next_short()?;
        self.e_cparhdr = reader.read_next_short()?;
        self.e_minalloc = reader.read_next_short()?;
        self.e_maxalloc = reader.read_next_short()?;
        self.e_ss = reader.read_next_short()?;
        self.e_sp = reader.read_next_short()?;
        self.e_csum = reader.read_next_short()?;
        self.e_ip = reader.read_next_short()?;
        self.e_cs = reader.read_next_short()?;
        self.e_lfarlc = reader.read_next_short()?;
        self.e_ovno = reader.read_next_short()?;
        Ok(())
    }

    /// Port of `getProcessorName()`.
    pub fn get_processor_name(&self) -> &'static str {
        "x86"
    }

    /// Port of `e_magic()`.
    pub fn e_magic(&self) -> i16 {
        self.e_magic
    }

    /// Port of `e_cblp()`: bytes on the last page of the file.
    pub fn e_cblp(&self) -> i16 {
        self.e_cblp
    }

    /// Port of `e_cp()`: pages in the file.
    pub fn e_cp(&self) -> i16 {
        self.e_cp
    }

    /// Port of `e_crlc()`: number of relocations.
    pub fn e_crlc(&self) -> i16 {
        self.e_crlc
    }

    /// Port of `e_cparhdr()`: header size in paragraphs.
    pub fn e_cparhdr(&self) -> i16 {
        self.e_cparhdr
    }

    /// Port of `e_minalloc()`.
    pub fn e_minalloc(&self) -> i16 {
        self.e_minalloc
    }

    /// Port of `e_maxalloc()`.
    pub fn e_maxalloc(&self) -> i16 {
        self.e_maxalloc
    }

    /// Port of `e_ss()`.
    pub fn e_ss(&self) -> i16 {
        self.e_ss
    }

    /// Port of `e_sp()`.
    pub fn e_sp(&self) -> i16 {
        self.e_sp
    }

    /// Port of `e_csum()`.
    pub fn e_csum(&self) -> i16 {
        self.e_csum
    }

    /// Port of `e_ip()`.
    pub fn e_ip(&self) -> i16 {
        self.e_ip
    }

    /// Port of `e_cs()`.
    pub fn e_cs(&self) -> i16 {
        self.e_cs
    }

    /// Port of `e_lfarlc()`: file address of the relocation table.
    pub fn e_lfarlc(&self) -> i16 {
        self.e_lfarlc
    }

    /// Port of `e_ovno()`: overlay number.
    pub fn e_ovno(&self) -> i16 {
        self.e_ovno
    }

    /// Port of `isDosSignature()`.
    pub fn is_dos_signature(&self) -> bool {
        self.e_magic == IMAGE_DOS_SIGNATURE
    }

    /// Builds the shared leading structure of `toDataType()`, named `name`: an `ASCII[2]` magic
    /// followed by the thirteen `WORD`s, each named and commented as in Java.
    pub(crate) fn build_data_type(name: &str) -> Result<StructureDataType, ToDataTypeError> {
        let mut s = tb::new_struct(name);
        for (i, (field, comment)) in FIELDS.iter().enumerate() {
            let dt = if i == 0 { tb::ascii_array(2)? } else { tb::word() };
            s.add_with_name(dt, Some((*field).to_string()), Some((*comment).to_string()))
                .map_err(tb::invalid)?;
        }
        Ok(s)
    }
}

impl StructConverter for OldDOSHeader {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        use crate::program::model::data::category_path::CategoryPath;
        let mut s = OldDOSHeader::build_data_type(NAME)?;
        s.set_category_path(CategoryPath::parse("/DOS").map_err(tb::invalid)?)?;
        Ok(Box::new(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(words: [u16; 14]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn reads_the_fourteen_words() {
        let mut w = [0u16; 14];
        for (i, v) in w.iter_mut().enumerate() {
            *v = 0x100 + i as u16;
        }
        w[0] = 0x5A4D;
        let mut reader = BinaryReader::from_bytes(header(w), true);
        let h = OldDOSHeader::new(&mut reader).unwrap();
        assert!(h.is_dos_signature());
        assert_eq!(h.e_cblp(), 0x101);
        assert_eq!(h.e_cp(), 0x102);
        assert_eq!(h.e_crlc(), 0x103);
        assert_eq!(h.e_cparhdr(), 0x104);
        assert_eq!(h.e_minalloc(), 0x105);
        assert_eq!(h.e_maxalloc(), 0x106);
        assert_eq!(h.e_ss(), 0x107);
        assert_eq!(h.e_sp(), 0x108);
        assert_eq!(h.e_csum(), 0x109);
        assert_eq!(h.e_ip(), 0x10a);
        assert_eq!(h.e_cs(), 0x10b);
        assert_eq!(h.e_lfarlc(), 0x10c);
        assert_eq!(h.e_ovno(), 0x10d);
        assert_eq!(h.get_processor_name(), "x86");
    }

    #[test]
    fn a_non_mz_header_stops_after_the_magic() {
        let mut w = [0x1111u16; 14];
        w[0] = 0x4D5A;
        let mut reader = BinaryReader::from_bytes(header(w), true);
        let h = OldDOSHeader::new(&mut reader).unwrap();
        assert!(!h.is_dos_signature());
        assert_eq!(h.e_cblp(), 0);
        assert_eq!(h.e_magic(), 0x4D5A);
    }

    #[test]
    fn an_empty_file_is_an_error() {
        let mut reader = BinaryReader::from_bytes(Vec::<u8>::new(), true);
        assert!(OldDOSHeader::new(&mut reader).is_err());
    }

    #[test]
    fn data_type_is_twenty_eight_bytes_with_named_fields() {
        let mut reader = BinaryReader::from_bytes(header([0x5A4D; 14]), true);
        let dt = OldDOSHeader::new(&mut reader).unwrap().to_data_type().unwrap();
        assert_eq!(dt.get_name(), NAME);
        assert_eq!(dt.get_length(), 28);
    }
}
