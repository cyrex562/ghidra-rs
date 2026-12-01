//! Port of `ghidra.app.util.bin.format.mz.MzExecutable`: a DOS MZ executable's header and
//! relocation table.

use std::io;
use std::rc::Rc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::format::mz::mz_relocation::MzRelocation;
use crate::format::mz::old_dos_header::OldDOSHeader;

/// Port of `ghidra.app.util.bin.format.mz.MzExecutable`.
pub struct MzExecutable {
    reader: BinaryReader,
    header: OldDOSHeader,
    relocations: Vec<MzRelocation>,
}

impl MzExecutable {
    /// Port of `MzExecutable(ByteProvider)`: reads the header, then `e_crlc` relocations from
    /// `e_lfarlc`.
    pub fn new(provider: Rc<dyn ByteProvider>) -> io::Result<Self> {
        let mut reader = BinaryReader::new(provider, true);
        let header = OldDOSHeader::new(&mut reader)?;
        reader.set_pointer_index(header.e_lfarlc() as i64 as u64);
        let mut relocations = Vec::new();
        for _ in 0..header.e_crlc() {
            relocations.push(MzRelocation::new(&mut reader)?);
        }
        Ok(MzExecutable { reader, header, relocations })
    }

    /// Port of `getBinaryReader()`.
    pub fn get_binary_reader(&self) -> &BinaryReader {
        &self.reader
    }

    /// Port of `getHeader()`.
    pub fn get_header(&self) -> &OldDOSHeader {
        &self.header
    }

    /// Port of `getRelocations()`.
    pub fn get_relocations(&self) -> &[MzRelocation] {
        &self.relocations
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::util::bin::byte_array_provider::ByteArrayProvider;

    #[test]
    fn reads_the_relocation_table() {
        let mut words = [0u16; 14];
        words[0] = 0x5A4D;
        words[3] = 2; // e_crlc
        words[12] = 0x1c; // e_lfarlc
        let mut bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        for (off, seg) in [(0x0010u16, 0x0001u16), (0x0020, 0x0002)] {
            bytes.extend_from_slice(&off.to_le_bytes());
            bytes.extend_from_slice(&seg.to_le_bytes());
        }
        let mz = MzExecutable::new(Rc::new(ByteArrayProvider::new(bytes))).unwrap();
        assert!(mz.get_header().is_dos_signature());
        assert_eq!(mz.get_relocations().len(), 2);
        assert_eq!(mz.get_relocations()[1].get_offset(), 0x20);
        assert_eq!(mz.get_relocations()[1].get_segment(), 2);
        assert_eq!(mz.get_binary_reader().length().unwrap(), 36);
    }

    #[test]
    fn relocation_table_past_the_end_is_an_error() {
        let mut words = [0u16; 14];
        words[0] = 0x5A4D;
        words[3] = 5;
        words[12] = 0x1c;
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert!(MzExecutable::new(Rc::new(ByteArrayProvider::new(bytes))).is_err());
    }
}
