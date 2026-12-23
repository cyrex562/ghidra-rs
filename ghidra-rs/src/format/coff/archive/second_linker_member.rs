use crate::app::util::bin::binary_reader::{BinaryReader, SIZEOF_INT, SIZEOF_SHORT};
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::coff::archive::coff_archive_member_header::CoffArchiveMemberHeader;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::word_data_type::WordDataType;
use std::sync::Arc;

/// The second linker member of an MS COFF archive: a sorted symbol table whose member offsets are
/// little-endian (the endianness is detected from the member count).
///
/// Port of `ghidra.app.util.bin.format.coff.archive.SecondLinkerMember`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondLinkerMember {
    number_of_members: i32,
    offsets: Option<Vec<i32>>,
    number_of_symbols: i32,
    indices: Option<Vec<i16>>,
    string_table: Vec<String>,
    file_offset: u64,
    string_lengths: Vec<i32>,
}

impl SecondLinkerMember {
    /// Reads the member whose payload starts at `reader`'s position, leaving `reader` at the end
    /// of the payload (and with its endianness restored). With `skip` the tables are only
    /// measured, not kept.
    pub fn new(reader: &mut BinaryReader, header: &CoffArchiveMemberHeader, skip: bool) -> std::io::Result<Self> {
        let file_offset = reader.get_pointer_index();
        let mut number_of_members = reader.peek_next_int()?;
        let is_little_endian = reader.is_little_endian();

        if (number_of_members & 0xff00_0000u32 as i32) != 0 && (number_of_members & 0x0000_00ff) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid COFF: unable to determine big-endian or little-endian; too many members detected.",
            ));
        }
        if (number_of_members & 0xff00_0000u32 as i32) != 0 {
            // invert the endian
            reader.set_little_endian(!reader.is_little_endian());
        }

        number_of_members = reader.read_next_int()?;

        let mut offsets = None;
        if skip {
            skip_ahead(reader, number_of_members.wrapping_mul(SIZEOF_INT as i32));
        }
        else {
            offsets = Some(reader.read_next_int_array(count(number_of_members)?)?);
        }

        let number_of_symbols = reader.read_next_int()?;

        let mut indices = None;
        if skip {
            skip_ahead(reader, number_of_symbols.wrapping_mul(SIZEOF_SHORT as i32));
        }
        else {
            indices = Some(reader.read_next_short_array(count(number_of_symbols)?)?);
        }

        let mut string_table = Vec::new();
        let mut string_lengths = Vec::new();
        for _ in 0..number_of_symbols.max(0) {
            let s = reader.read_next_ascii_string()?;
            string_lengths.push(s.chars().count() as i32 + 1);
            if !skip {
                string_table.push(s);
            }
        }

        reader.set_pointer_index(file_offset + header.size() as u64);
        reader.set_little_endian(is_little_endian);
        Ok(Self {
            number_of_members,
            offsets,
            number_of_symbols,
            indices,
            string_table,
            file_offset,
            string_lengths,
        })
    }

    /// File offset of the member's payload.
    pub fn file_offset(&self) -> u64 {
        self.file_offset
    }

    /// Number of archive members.
    pub fn number_of_members(&self) -> i32 {
        self.number_of_members
    }

    /// File offsets of the archive members.
    ///
    /// # Errors
    /// Errors when the member was read with `skip` (Java throws `RuntimeException`).
    pub fn offsets(&self) -> Result<&[i32], String> {
        self.offsets.as_deref().ok_or_else(|| "SecondLinkerMember::getOffsets() has been skipped.".to_string())
    }

    /// Number of symbols.
    pub fn number_of_symbols(&self) -> i32 {
        self.number_of_symbols
    }

    /// For each symbol, the 1-based index of the member that defines it.
    ///
    /// # Errors
    /// Errors when the member was read with `skip` (Java throws `RuntimeException`).
    pub fn indices(&self) -> Result<&[i16], String> {
        self.indices.as_deref().ok_or_else(|| "SecondLinkerMember::getIndices() has been skipped.".to_string())
    }

    /// The symbol names.
    ///
    /// # Errors
    /// Errors when the member was read with `skip` (Java throws `RuntimeException`).
    pub fn string_table(&self) -> Result<Vec<String>, String> {
        if self.string_table.is_empty() {
            return Err("SecondLinkerMember::getStringTable() has been skipped.".to_string());
        }
        Ok(self.string_table.clone())
    }
}

/// `reader.setPointerIndex(reader.getPointerIndex() + n)` with Java's `int` overflow of `n`.
fn skip_ahead(reader: &mut BinaryReader, n: i32) {
    reader.set_pointer_index((reader.get_pointer_index() as i64).wrapping_add(n as i64) as u64);
}

fn count(n: i32) -> std::io::Result<usize> {
    usize::try_from(n).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "negative element count"))
}

impl StructConverter for SecondLinkerMember {
    fn to_data_type(&self) -> Result<Box<dyn crate::program::model::data::data_type::DataType>, ToDataTypeError> {
        use crate::program::model::data::composite::Composite;
        use crate::program::model::data::string_data_type::StringDataType;
        let unique_name = format!("SecondLinkerMember_{}_{}", self.number_of_members, self.number_of_symbols);
        let mut strukt = tb::new_struct(&unique_name);
        tb::add(&mut strukt, tb::dword(), "numberOfMembers", None)?;
        let offsets = ArrayDataType::new(Arc::new(DWordDataType::new(None)), self.number_of_members).map_err(tb::invalid)?;
        tb::add(&mut strukt, Box::new(offsets), "offsets", None)?;
        tb::add(&mut strukt, tb::dword(), "numberOfSymbols", None)?;
        let indices = ArrayDataType::new(Arc::new(WordDataType::new(None)), self.number_of_symbols).map_err(tb::invalid)?;
        tb::add(&mut strukt, Box::new(indices), "indices", None)?;
        for (i, len) in self.string_lengths.iter().enumerate() {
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

    /// 2 members at 0x100 and 0x200; 3 symbols indexing them; the MS layout is little-endian.
    fn payload_le() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(2i32.to_le_bytes());
        v.extend(0x100i32.to_le_bytes());
        v.extend(0x200i32.to_le_bytes());
        v.extend(3i32.to_le_bytes());
        for i in [1i16, 2, 1] {
            v.extend(i.to_le_bytes());
        }
        v.extend(b"_a\0_b\0_c\0");
        v
    }

    fn header(size: usize) -> CoffArchiveMemberHeader {
        CoffArchiveMemberHeader::new("/", 0, "", "", "", size as i64, 0, 0)
    }

    #[test]
    fn detects_little_endian_from_a_big_endian_reader_and_restores_it() {
        let p = payload_le();
        // CoffArchiveHeader hands the member a big-endian reader.
        let mut reader = BinaryReader::from_bytes(p.clone(), false);
        let m = SecondLinkerMember::new(&mut reader, &header(p.len()), false).unwrap();
        assert!(reader.is_big_endian());
        assert_eq!(m.number_of_members(), 2);
        assert_eq!(m.offsets().unwrap(), &[0x100, 0x200]);
        assert_eq!(m.number_of_symbols(), 3);
        assert_eq!(m.indices().unwrap(), &[1, 2, 1]);
        assert_eq!(m.string_table().unwrap(), vec!["_a".to_string(), "_b".to_string(), "_c".to_string()]);
        assert_eq!(reader.get_pointer_index(), p.len() as u64);
        let dt = m.to_data_type().unwrap();
        assert_eq!(dt.get_name(), "SecondLinkerMember_2_3");
        assert_eq!(dt.get_length(), 4 + 8 + 4 + 6 + 9);
    }

    #[test]
    fn big_endian_payload_is_read_as_is() {
        let mut v = Vec::new();
        v.extend(1i32.to_be_bytes());
        v.extend(0x40i32.to_be_bytes());
        v.extend(1i32.to_be_bytes());
        v.extend(1i16.to_be_bytes());
        v.extend(b"_x\0");
        let mut reader = BinaryReader::from_bytes(v.clone(), false);
        let m = SecondLinkerMember::new(&mut reader, &header(v.len()), false).unwrap();
        assert_eq!(m.offsets().unwrap(), &[0x40]);
        assert_eq!(m.indices().unwrap(), &[1]);
    }

    #[test]
    fn skip_keeps_nothing_and_still_advances() {
        let p = payload_le();
        let mut reader = BinaryReader::from_bytes(p.clone(), false);
        let m = SecondLinkerMember::new(&mut reader, &header(p.len()), true).unwrap();
        assert!(m.offsets().unwrap_err().contains("skipped"));
        assert!(m.indices().unwrap_err().contains("skipped"));
        assert!(m.string_table().unwrap_err().contains("skipped"));
        assert_eq!(m.number_of_symbols(), 3);
        assert_eq!(reader.get_pointer_index(), p.len() as u64);
    }

    #[test]
    fn ambiguous_endianness_is_rejected() {
        let mut v = 0x0100_0001i32.to_be_bytes().to_vec();
        v.extend([0u8; 16]);
        let mut reader = BinaryReader::from_bytes(v.clone(), false);
        let err = SecondLinkerMember::new(&mut reader, &header(v.len()), true).unwrap_err();
        assert!(err.to_string().contains("too many members"));
    }
}
