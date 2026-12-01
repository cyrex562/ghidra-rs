//! Port of `ghidra.app.util.bin.format.mz.DOSHeader`: the 64-byte `IMAGE_DOS_HEADER` that starts
//! every PE file, plus the DOS stub program that follows it up to `e_lfanew`.
//!
//! Java's `DOSHeader extends OldDOSHeader`; this embeds an [`OldDOSHeader`] and forwards the
//! base-class accessors. The reader Java keeps for `decrementStub` is passed in instead.
//! `write(RandomAccessFile, DataConverter)` (PE writing) is not ported.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::mz::old_dos_header::OldDOSHeader;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;

/// Port of `DOSHeader.NAME`.
pub const NAME: &str = "IMAGE_DOS_HEADER";
/// Port of `DOSHeader.SIZEOF_DOS_HEADER`.
pub const SIZEOF_DOS_HEADER: i32 = 64;

/// Port of `ghidra.app.util.bin.format.mz.DOSHeader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DOSHeader {
    old: OldDOSHeader,
    e_res: [i16; 4],
    e_oemid: i16,
    e_oeminfo: i16,
    e_res2: [i16; 10],
    e_lfanew: i32,
    stub_bytes: Option<Vec<u8>>,
}

impl DOSHeader {
    /// Port of `DOSHeader(BinaryReader)` and `parse()`: the old header, then (for an `MZ`
    /// signature) the reserved words, `e_lfanew`, and the DOS stub bytes between the header and
    /// the new-exe header. The stub is only read when `e_lfanew` is below `0x10000`, and read
    /// failures leave it empty.
    pub fn new(reader: &mut BinaryReader) -> io::Result<Self> {
        let old = OldDOSHeader::new(reader)?;
        let mut h = DOSHeader {
            old,
            e_res: [0; 4],
            e_oemid: 0,
            e_oeminfo: 0,
            e_res2: [0; 10],
            e_lfanew: 0,
            stub_bytes: None,
        };
        if !h.old.is_dos_signature() {
            return Ok(h);
        }

        for r in h.e_res.iter_mut() {
            *r = reader.read_next_short()?;
        }
        h.e_oemid = reader.read_next_short()?;
        h.e_oeminfo = reader.read_next_short()?;
        for r in h.e_res2.iter_mut() {
            *r = reader.read_next_short()?;
        }
        h.e_lfanew = reader.read_next_int()?;

        if h.e_lfanew < 0x10000 {
            h.stub_bytes = Some(if h.e_lfanew > SIZEOF_DOS_HEADER {
                reader
                    .read_byte_array(SIZEOF_DOS_HEADER as u64, (h.e_lfanew - SIZEOF_DOS_HEADER) as usize)
                    .unwrap_or_default()
            } else {
                Vec::new()
            });
        } else {
            h.stub_bytes = Some(Vec::new());
        }
        Ok(h)
    }

    /// The embedded base-class header.
    pub fn old_header(&self) -> &OldDOSHeader {
        &self.old
    }

    /// Port of `e_magic()`.
    pub fn e_magic(&self) -> i16 {
        self.old.e_magic()
    }

    /// Port of `e_cblp()`.
    pub fn e_cblp(&self) -> i16 {
        self.old.e_cblp()
    }

    /// Port of `e_cp()`.
    pub fn e_cp(&self) -> i16 {
        self.old.e_cp()
    }

    /// Port of `e_crlc()`.
    pub fn e_crlc(&self) -> i16 {
        self.old.e_crlc()
    }

    /// Port of `e_cparhdr()`.
    pub fn e_cparhdr(&self) -> i16 {
        self.old.e_cparhdr()
    }

    /// Port of `e_minalloc()`.
    pub fn e_minalloc(&self) -> i16 {
        self.old.e_minalloc()
    }

    /// Port of `e_maxalloc()`.
    pub fn e_maxalloc(&self) -> i16 {
        self.old.e_maxalloc()
    }

    /// Port of `e_ss()`.
    pub fn e_ss(&self) -> i16 {
        self.old.e_ss()
    }

    /// Port of `e_sp()`.
    pub fn e_sp(&self) -> i16 {
        self.old.e_sp()
    }

    /// Port of `e_csum()`.
    pub fn e_csum(&self) -> i16 {
        self.old.e_csum()
    }

    /// Port of `e_ip()`.
    pub fn e_ip(&self) -> i16 {
        self.old.e_ip()
    }

    /// Port of `e_cs()`.
    pub fn e_cs(&self) -> i16 {
        self.old.e_cs()
    }

    /// Port of `e_lfarlc()`.
    pub fn e_lfarlc(&self) -> i16 {
        self.old.e_lfarlc()
    }

    /// Port of `e_ovno()`.
    pub fn e_ovno(&self) -> i16 {
        self.old.e_ovno()
    }

    /// Port of `getProcessorName()`.
    pub fn get_processor_name(&self) -> &'static str {
        self.old.get_processor_name()
    }

    /// Port of `isDosSignature()`.
    pub fn is_dos_signature(&self) -> bool {
        self.old.is_dos_signature()
    }

    /// Port of `e_res()`: four reserved words.
    pub fn e_res(&self) -> &[i16; 4] {
        &self.e_res
    }

    /// Port of `e_oemid()`.
    pub fn e_oemid(&self) -> i16 {
        self.e_oemid
    }

    /// Port of `e_oeminfo()`.
    pub fn e_oeminfo(&self) -> i16 {
        self.e_oeminfo
    }

    /// Port of `e_res2()`: ten reserved words.
    pub fn e_res2(&self) -> &[i16; 10] {
        &self.e_res2
    }

    /// Port of `e_lfanew()`: the file offset of the NT header.
    pub fn e_lfanew(&self) -> i32 {
        self.e_lfanew
    }

    /// Port of `getProgramLen()`: the length of the DOS stub program.
    pub fn get_program_len(&self) -> i32 {
        self.stub_bytes.as_ref().map_or(0, |b| b.len() as i32)
    }

    /// Port of `decrementStub(int)`: shortens the stub so that it ends at `start` (where, for
    /// example, a Rich header begins). `reader` is the reader the header was parsed from.
    pub fn decrement_stub(&mut self, reader: &BinaryReader, start: i32) {
        let Some(stub) = &self.stub_bytes else {
            // Java dereferences `stubBytes` unconditionally; it is non-null after a successful
            // parse of an MZ header, which is the only time this is meaningful.
            return;
        };
        if !stub.is_empty() {
            self.stub_bytes = Some(if start > SIZEOF_DOS_HEADER {
                reader
                    .read_byte_array(SIZEOF_DOS_HEADER as u64, (start - SIZEOF_DOS_HEADER) as usize)
                    .unwrap_or_default()
            } else {
                Vec::new()
            });
        }
    }

    /// The DOS stub program bytes.
    pub fn get_stub_bytes(&self) -> &[u8] {
        self.stub_bytes.as_deref().unwrap_or(&[])
    }
}

impl StructConverter for DOSHeader {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = OldDOSHeader::build_data_type(NAME)?;
        let word_array = |n: i32| -> Result<Box<dyn DataType>, ToDataTypeError> {
            Ok(Box::new(ArrayDataType::new(tb::word(), n).map_err(tb::invalid)?))
        };
        let program_len = self.get_program_len();

        let mut add = |dt: Box<dyn DataType>, name: &str, comment: &str| -> Result<(), ToDataTypeError> {
            s.add_with_name(dt, Some(name.to_string()), Some(comment.to_string()))
                .map(|_| ())
                .map_err(tb::invalid)
        };
        add(word_array(4)?, "e_res[4]", "Reserved words")?;
        add(tb::word(), "e_oemid", "OEM identifier (for e_oeminfo)")?;
        add(tb::word(), "e_oeminfo", "OEM information; e_oemid specific")?;
        add(word_array(10)?, "e_res2[10]", "Reserved words")?;
        add(tb::dword(), "e_lfanew", "File address of new exe header")?;
        if program_len > 0 {
            add(tb::byte_array(program_len)?, "e_program", "Actual DOS program")?;
        }

        s.set_category_path(CategoryPath::parse("/DOS").map_err(tb::invalid)?)?;
        Ok(Box::new(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 64-byte DOS header with `e_lfanew` = `lfanew`, followed by `lfanew - 64` stub bytes.
    fn dos_image(lfanew: i32, magic: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&magic.to_le_bytes());
        for i in 1..14u16 {
            b.extend_from_slice(&(0x10 + i).to_le_bytes());
        }
        for i in 0..4u16 {
            b.extend_from_slice(&(0x20 + i).to_le_bytes());
        }
        b.extend_from_slice(&0x30u16.to_le_bytes());
        b.extend_from_slice(&0x31u16.to_le_bytes());
        for i in 0..10u16 {
            b.extend_from_slice(&(0x40 + i).to_le_bytes());
        }
        b.extend_from_slice(&lfanew.to_le_bytes());
        assert_eq!(b.len(), 64);
        if lfanew > 64 {
            b.extend((0..(lfanew - 64)).map(|i| i as u8));
        }
        b
    }

    #[test]
    fn reads_the_header_and_stub() {
        let mut reader = BinaryReader::from_bytes(dos_image(0x80, 0x5A4D), true);
        let h = DOSHeader::new(&mut reader).unwrap();
        assert!(h.is_dos_signature());
        assert_eq!(h.e_lfanew(), 0x80);
        assert_eq!(h.e_cblp(), 0x11);
        assert_eq!(h.e_res(), &[0x20, 0x21, 0x22, 0x23]);
        assert_eq!(h.e_oemid(), 0x30);
        assert_eq!(h.e_oeminfo(), 0x31);
        assert_eq!(h.e_res2()[9], 0x49);
        assert_eq!(h.get_program_len(), 0x40);
        assert_eq!(h.get_stub_bytes()[0], 0);
        assert_eq!(h.get_stub_bytes()[0x3f], 0x3f);
    }

    #[test]
    fn small_e_lfanew_means_an_empty_stub() {
        let mut reader = BinaryReader::from_bytes(dos_image(0x40, 0x5A4D), true);
        let h = DOSHeader::new(&mut reader).unwrap();
        assert_eq!(h.e_lfanew(), 0x40);
        assert_eq!(h.get_program_len(), 0);
    }

    #[test]
    fn huge_e_lfanew_skips_the_stub() {
        let mut bytes = dos_image(0x40, 0x5A4D);
        bytes[60..64].copy_from_slice(&0x20000i32.to_le_bytes());
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let h = DOSHeader::new(&mut reader).unwrap();
        assert_eq!(h.e_lfanew(), 0x20000);
        assert_eq!(h.get_program_len(), 0);
    }

    #[test]
    fn stub_past_the_end_of_the_file_is_empty() {
        let mut bytes = dos_image(0x40, 0x5A4D);
        bytes[60..64].copy_from_slice(&0x1000i32.to_le_bytes());
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let h = DOSHeader::new(&mut reader).unwrap();
        assert_eq!(h.get_program_len(), 0);
    }

    #[test]
    fn non_mz_file_has_no_further_fields() {
        let mut reader = BinaryReader::from_bytes(dos_image(0x80, 0x4D5A), true);
        let h = DOSHeader::new(&mut reader).unwrap();
        assert!(!h.is_dos_signature());
        assert_eq!(h.e_lfanew(), 0);
        assert_eq!(h.get_program_len(), 0);
    }

    #[test]
    fn decrement_stub_trims_it_to_the_given_offset() {
        let bytes = dos_image(0x80, 0x5A4D);
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let mut h = DOSHeader::new(&mut reader).unwrap();
        h.decrement_stub(&reader, 0x60);
        assert_eq!(h.get_program_len(), 0x20);
        h.decrement_stub(&reader, 0x40);
        assert_eq!(h.get_program_len(), 0);
        // An already-empty stub stays untouched.
        h.decrement_stub(&reader, 0x70);
        assert_eq!(h.get_program_len(), 0);
    }

    #[test]
    fn data_type_includes_the_stub_when_present() {
        let mut reader = BinaryReader::from_bytes(dos_image(0x80, 0x5A4D), true);
        let h = DOSHeader::new(&mut reader).unwrap();
        let dt = h.to_data_type().unwrap();
        assert_eq!(dt.get_name(), NAME);
        assert_eq!(dt.get_length(), 0x80);

        let mut reader = BinaryReader::from_bytes(dos_image(0x40, 0x5A4D), true);
        let dt = DOSHeader::new(&mut reader).unwrap().to_data_type().unwrap();
        assert_eq!(dt.get_length(), 64);
    }
}
