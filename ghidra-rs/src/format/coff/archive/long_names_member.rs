use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::coff::archive::coff_archive_member_header::{CoffArchiveMemberHeader, SLASH};
use crate::format::pe::pe_type_builder as tb;

/// Entries in the long file names string table are terminated either with `\0` (mslib) or `\n`
/// (linux ar).
const LONGNAME_STR_TERM_CHARS: &[u8] = b"\0\n";

/// A string table that contains the full filenames of COFF archive members whose actual
/// filenames can not fit in the fixed-length name
/// [field](CoffArchiveMemberHeader::name).
///
/// This string table is held in a special archive member named `//` and is usually one of the
/// first members of the archive. With MS libs, this will typically be the 3rd member in the
/// archive, right after the first and second `/` special members.
///
/// Port of `ghidra.app.util.bin.format.coff.archive.LongNamesMember`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongNamesMember {
    n_strings: i32,
    file_offset: u64,
    lengths: Vec<i32>,
}

impl LongNamesMember {
    /// Reads the string table whose payload starts at `reader`'s position, leaving the reader at
    /// the end of the table.
    pub fn new(reader: &mut BinaryReader, header: &CoffArchiveMemberHeader) -> std::io::Result<Self> {
        let file_offset = reader.get_pointer_index();
        let mut tmp_offset = file_offset;
        let end_of_strings = tmp_offset + header.size() as u64;
        reader.set_pointer_index(end_of_strings);

        let mut n_strings = 0;
        let mut lengths = Vec::new();
        while tmp_offset < end_of_strings {
            let s = read_terminated_string(reader.get_byte_provider().as_ref(), tmp_offset)?;
            let len = s.chars().count() as u64;
            tmp_offset += len + 1;
            n_strings += 1;
            lengths.push(len as i32 + 1);
        }
        Ok(Self { n_strings, file_offset, lengths })
    }

    /// File offset of the first string of the table.
    pub fn file_offset(&self) -> u64 {
        self.file_offset
    }

    /// Number of strings in the table.
    pub fn number_of_strings(&self) -> i32 {
        self.n_strings
    }

    /// The string that starts at `offset` within the table.
    ///
    /// Port of `LongNamesMember.getStringAtOffset(ByteProvider, long)`.
    pub fn get_string_at_offset(&self, provider: &dyn ByteProvider, offset: i64) -> std::io::Result<String> {
        read_terminated_string(provider, self.file_offset.wrapping_add(offset as u64))
    }

    /// The member's real name: a `/nnn` name is looked up in the table, a trailing `/` is dropped.
    ///
    /// Port of `LongNamesMember.findName(ByteProvider, CoffArchiveMemberHeader)`.
    pub fn find_name(&self, provider: &dyn ByteProvider, header: &CoffArchiveMemberHeader) -> std::io::Result<String> {
        let mut nm = header.name().to_string();
        if nm.starts_with(SLASH) {
            // Java's Integer.parseInt: a failure is ignored and the name stays as it is.
            if let Ok(offset) = nm[1..].parse::<i32>() {
                nm = self.get_string_at_offset(provider, offset as i64)?;
            }
        }
        else if nm.ends_with(SLASH) {
            nm.pop();
        }
        Ok(nm)
    }
}

/// `LongNamesMember.readTerminatedString`: the bytes from `index` up to a `\0` or `\n` (each byte
/// widened as Java's `(char) byte` does).
fn read_terminated_string(provider: &dyn ByteProvider, mut index: u64) -> std::io::Result<String> {
    let mut buffer = String::new();
    let len = provider.length();
    while index < len {
        let b = provider.read_byte(index)?;
        index += 1;
        if LONGNAME_STR_TERM_CHARS.contains(&b) {
            break;
        }
        buffer.push(char::from_u32((b as i8 as i16 as u16) as u32).unwrap_or('\u{fffd}'));
    }
    Ok(buffer)
}

impl StructConverter for LongNamesMember {
    fn to_data_type(&self) -> Result<Box<dyn crate::program::model::data::data_type::DataType>, ToDataTypeError> {
        use crate::program::model::data::composite::Composite;
        use crate::program::model::data::string_data_type::StringDataType;
        let unique_name = format!("LongNamesMember_{}", self.n_strings);
        let mut strukt = tb::new_struct(&unique_name);
        for (i, len) in self.lengths.iter().enumerate() {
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

    fn header(size: i64) -> CoffArchiveMemberHeader {
        CoffArchiveMemberHeader::new("//", 0, "", "", "", size, 0, 0)
    }

    #[test]
    fn reads_nul_and_newline_terminated_strings() {
        // MS libs terminate with NUL, GNU ar with "/\n".
        let table = b"first_long_name.obj\0second.o/\nthird\0".to_vec();
        let mut reader = BinaryReader::from_bytes(table.clone(), true);
        let m = LongNamesMember::new(&mut reader, &header(table.len() as i64)).unwrap();
        assert_eq!(m.number_of_strings(), 3);
        assert_eq!(m.file_offset(), 0);
        assert_eq!(reader.get_pointer_index(), table.len() as u64);
        let p = reader.get_byte_provider().clone();
        assert_eq!(m.get_string_at_offset(p.as_ref(), 0).unwrap(), "first_long_name.obj");
        assert_eq!(m.get_string_at_offset(p.as_ref(), 20).unwrap(), "second.o/");
        assert_eq!(m.get_string_at_offset(p.as_ref(), 30).unwrap(), "third");
        // Past the end of the provider the string is empty.
        assert_eq!(m.get_string_at_offset(p.as_ref(), 1000).unwrap(), "");
    }

    #[test]
    fn find_name_resolves_slash_numbers_and_drops_a_trailing_slash() {
        let table = b"abc\0defgh\0".to_vec();
        let mut reader = BinaryReader::from_bytes(table.clone(), true);
        let m = LongNamesMember::new(&mut reader, &header(table.len() as i64)).unwrap();
        let p = reader.get_byte_provider().clone();
        let named = |n: &str| CoffArchiveMemberHeader::new(n, 0, "", "", "", 0, 0, 0);
        assert_eq!(m.find_name(p.as_ref(), &named("/4")).unwrap(), "defgh");
        assert_eq!(m.find_name(p.as_ref(), &named("foo.o/")).unwrap(), "foo.o");
        assert_eq!(m.find_name(p.as_ref(), &named("plain.o")).unwrap(), "plain.o");
        // "/x" is not a number: Java ignores the NumberFormatException and keeps the name.
        assert_eq!(m.find_name(p.as_ref(), &named("/x")).unwrap(), "/x");
    }

    #[test]
    fn to_data_type_has_one_string_field_per_entry() {
        let table = b"ab\0cde\0".to_vec();
        let mut reader = BinaryReader::from_bytes(table.clone(), true);
        let m = LongNamesMember::new(&mut reader, &header(table.len() as i64)).unwrap();
        let dt = m.to_data_type().unwrap();
        assert_eq!(dt.get_name(), "LongNamesMember_2");
        assert_eq!(dt.get_length(), 3 + 4);
    }
}
