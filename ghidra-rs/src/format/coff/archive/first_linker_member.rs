use crate::app::util::bin::binary_reader::{BinaryReader, SIZEOF_INT};
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::coff::archive::coff_archive_member_header::CoffArchiveMemberHeader;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use std::sync::Arc;

/// The first linker member of an MS COFF archive: the archive's symbol table with big-endian
/// offsets (in the format of the Unix `ar` symbol table).
///
/// Port of `ghidra.app.util.bin.format.coff.archive.FirstLinkerMember`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstLinkerMember {
    number_of_symbols: i32,
    offsets: Option<Vec<i32>>,
    string_table: Vec<String>,
    file_offset: u64,
    string_lengths: Vec<i32>,
}

impl FirstLinkerMember {
    /// Reads the member whose payload starts at `reader`'s position, leaving `reader` at the end
    /// of the payload. With `skip` the offsets and names are only measured, not kept.
    pub fn new(reader: &mut BinaryReader, header: &CoffArchiveMemberHeader, skip: bool) -> std::io::Result<Self> {
        let file_offset = reader.get_pointer_index();
        // this entire structure is stored as big-endian..
        let mut be = reader.as_big_endian();

        let number_of_symbols = be.read_next_int()?;
        let count = usize::try_from(number_of_symbols).ok();

        let mut offsets = None;
        if skip {
            let skipped = number_of_symbols.wrapping_mul(SIZEOF_INT as i32) as i64;
            be.set_pointer_index((be.get_pointer_index() as i64).wrapping_add(skipped) as u64);
        }
        else {
            offsets = Some(be.read_next_int_array(count.ok_or_else(negative_count)?)?);
        }

        let mut string_table = Vec::new();
        let mut string_lengths = Vec::new();
        for _ in 0..number_of_symbols.max(0) {
            let s = be.read_next_ascii_string()?;
            string_lengths.push(s.chars().count() as i32 + 1);
            if !skip {
                string_table.push(s);
            }
        }

        reader.set_pointer_index(file_offset + header.size() as u64);
        Ok(Self { number_of_symbols, offsets, string_table, file_offset, string_lengths })
    }

    /// File offset of the member's payload.
    pub fn file_offset(&self) -> u64 {
        self.file_offset
    }

    /// Number of symbols.
    pub fn number_of_symbols(&self) -> i32 {
        self.number_of_symbols
    }

    /// Offsets of the archive members that define each symbol.
    ///
    /// # Errors
    /// Errors when the member was read with `skip` (Java throws `RuntimeException`).
    pub fn offsets(&self) -> Result<&[i32], String> {
        self.offsets.as_deref().ok_or_else(|| "FirstLinkerMember::getOffsets() has been skipped.".to_string())
    }

    /// The symbol names.
    ///
    /// # Errors
    /// Errors when the member was read with `skip` (Java throws `RuntimeException`).
    pub fn string_table(&self) -> Result<Vec<String>, String> {
        if self.string_table.is_empty() {
            return Err("FirstLinkerMember::getStringTable() has been skipped.".to_string());
        }
        Ok(self.string_table.clone())
    }
}

fn negative_count() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "negative element count")
}

impl StructConverter for FirstLinkerMember {
    fn to_data_type(&self) -> Result<Box<dyn crate::program::model::data::data_type::DataType>, ToDataTypeError> {
        use crate::program::model::data::string_data_type::StringDataType;
        let mut strukt = tb::new_struct(&format!("FirstLinkerMember_{}", self.number_of_symbols));
        tb::add(&mut strukt, tb::dword(), "numberOfSymbols", None)?;
        let offsets = ArrayDataType::new(Arc::new(DWordDataType::new(None)), self.number_of_symbols).map_err(tb::invalid)?;
        tb::add(&mut strukt, Box::new(offsets), "offsets", None)?;
        for (i, len) in self.string_lengths.iter().enumerate() {
            use crate::program::model::data::composite::Composite;
            strukt.add_with_length_and_name(
                Box::new(StringDataType::new(None)),
                *len,
                Some(format!("string[{i}]")),
                None,
            )?;
        }
        Ok(Box::new(strukt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2 symbols, offsets 0x100 and 0x200, names "_a" and "_bc"; all big-endian.
    fn payload() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(2i32.to_be_bytes());
        v.extend(0x100i32.to_be_bytes());
        v.extend(0x200i32.to_be_bytes());
        v.extend(b"_a\0_bc\0");
        v
    }

    fn header(size: usize) -> CoffArchiveMemberHeader {
        CoffArchiveMemberHeader::new("/", 0, "", "", "", size as i64, 0, 0)
    }

    #[test]
    fn reads_big_endian_offsets_and_names() {
        let p = payload();
        // The reader's own endianness does not matter: the member is always big-endian.
        let mut reader = BinaryReader::from_bytes(p.clone(), true);
        let m = FirstLinkerMember::new(&mut reader, &header(p.len()), false).unwrap();
        assert_eq!(m.number_of_symbols(), 2);
        assert_eq!(m.offsets().unwrap(), &[0x100, 0x200]);
        assert_eq!(m.string_table().unwrap(), vec!["_a".to_string(), "_bc".to_string()]);
        assert_eq!(reader.get_pointer_index(), p.len() as u64);
        let dt = m.to_data_type().unwrap();
        assert_eq!(dt.get_name(), "FirstLinkerMember_2");
        assert_eq!(dt.get_length(), 4 + 8 + 3 + 4);
    }

    #[test]
    fn skip_measures_but_keeps_nothing() {
        let p = payload();
        let mut reader = BinaryReader::from_bytes(p.clone(), false);
        let m = FirstLinkerMember::new(&mut reader, &header(p.len()), true).unwrap();
        assert_eq!(m.number_of_symbols(), 2);
        assert!(m.offsets().unwrap_err().contains("skipped"));
        assert!(m.string_table().unwrap_err().contains("skipped"));
        assert_eq!(reader.get_pointer_index(), p.len() as u64);
        assert_eq!(m.to_data_type().unwrap().get_length(), 4 + 8 + 3 + 4);
    }
}
