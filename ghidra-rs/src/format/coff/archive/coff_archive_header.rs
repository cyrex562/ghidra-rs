use std::rc::Rc;

use thiserror::Error;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::coff::archive::coff_archive_constants::{MAGIC_BYTES, MAGIC_LEN};
use crate::format::coff::archive::coff_archive_member_header::{CoffArchiveMemberHeader, CAMH_MIN_SIZE, SLASH, SLASH_SLASH};
use crate::format::coff::archive::first_linker_member::FirstLinkerMember;
use crate::format::coff::archive::long_names_member::LongNamesMember;
use crate::format::coff::archive::second_linker_member::SecondLinkerMember;
use crate::format::coff::coff_exception::CoffException;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::string_data_type::StringDataType;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// Why a COFF archive could not be read (`CoffException` or `IOException` in Java).
#[derive(Debug, Error)]
pub enum CoffArchiveError {
    /// The archive is malformed.
    #[error(transparent)]
    Coff(#[from] CoffException),
    /// A read failed or a header field was invalid.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// A COFF archive file (MS `.lib` files, Unix `.ar` / `.a` files).
///
/// COFF archives are very primitive compared to containers like ZIP or even TAR. The name of
/// entries (files) inside the archive is limited to 16 bytes, and to support longer names a couple
/// of different schemes have been invented; see [`CoffArchiveMemberHeader::read`] for decoding the
/// name.
///
/// Port of `ghidra.app.util.bin.format.coff.archive.CoffArchiveHeader`.
#[derive(Debug, Default)]
pub struct CoffArchiveHeader {
    first_linker_member: Option<FirstLinkerMember>,
    second_linker_member: Option<SecondLinkerMember>,
    long_name_member: Option<LongNamesMember>,
    member_headers: Vec<CoffArchiveMemberHeader>,
    is_ms: bool,
}

impl CoffArchiveHeader {
    /// Whether `provider` holds a COFF archive: it starts with the `!<arch>\n` magic.
    ///
    /// Port of `CoffArchiveHeader.isMatch(ByteProvider)`.
    pub fn is_match(provider: &dyn ByteProvider) -> std::io::Result<bool> {
        Ok(provider.length() >= MAGIC_LEN as u64 && provider.read_bytes(0, MAGIC_LEN as u64)? == MAGIC_BYTES)
    }

    /// Reads and parses the headers and meta-data of a COFF archive: the list of its members.
    /// `None` when `provider` is not a COFF archive.
    ///
    /// Port of `CoffArchiveHeader.read(ByteProvider, TaskMonitor)`.
    pub fn read(provider: Rc<dyn ByteProvider>, monitor: &dyn TaskMonitor) -> Result<Option<Self>, CoffArchiveError> {
        if !Self::is_match(provider.as_ref())? {
            return Ok(None);
        }
        // `false`: "does not really matter"
        let mut reader = BinaryReader::new(Rc::clone(&provider), false);
        reader.set_pointer_index(MAGIC_LEN as u64);
        let mut member_num = 0;

        let mut cah = CoffArchiveHeader::default();

        while reader.has_next_count(CAMH_MIN_SIZE as usize) {
            if monitor.is_cancelled() {
                break;
            }

            let step = (|| -> Result<(), CoffArchiveError> {
                let camh = CoffArchiveMemberHeader::read(&mut reader, cah.long_name_member.as_ref())?;

                if camh.name() == SLASH {
                    match member_num {
                        0 => cah.first_linker_member = Some(FirstLinkerMember::new(&mut reader, &camh, true)?),
                        1 => cah.second_linker_member = Some(SecondLinkerMember::new(&mut reader, &camh, true)?),
                        _ => {
                            return Err(
                                CoffException::new("Invalid COFF: multiple 1st and 2nd linker members detected.").into()
                            )
                        }
                    }
                }
                else if camh.name() == SLASH_SLASH {
                    if cah.long_name_member.is_none() {
                        cah.long_name_member = Some(LongNamesMember::new(&mut reader, &camh)?);
                    }
                    else {
                        return Err(CoffException::new("Invalid COFF: multiple long name members detected.").into());
                    }
                }
                reader.set_pointer_index((camh.payload_offset() + camh.size()) as u64);
                cah.member_headers.push(camh);
                Ok(())
            })();
            match step {
                Ok(()) => member_num += 1,
                // if we run into bad data, return partial success if there has been at least some
                // good ones, otherwise propagate the exception upwards
                Err(CoffArchiveError::Io(e)) => {
                    if member_num <= 3 {
                        return Err(e.into());
                    }
                    Msg::warn(
                        "CoffArchiveMemberHeader",
                        &format!(
                            "Problem reading COFF archive headers in {}, only {} members found. {}",
                            provider.get_name().unwrap_or_default(),
                            member_num,
                            e
                        ),
                    );
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        cah.is_ms =
            cah.first_linker_member.is_some() && cah.second_linker_member.is_some() && cah.long_name_member.is_some();

        Ok(Some(cah))
    }

    /// The member headers in file order, the linker members and the long names member included.
    pub fn archive_member_headers(&self) -> &[CoffArchiveMemberHeader] {
        &self.member_headers
    }

    /// The first linker member, if the archive has one.
    pub fn first_linker_member(&self) -> Option<&FirstLinkerMember> {
        self.first_linker_member.as_ref()
    }

    /// The second linker member, if the archive has one.
    pub fn second_linker_member(&self) -> Option<&SecondLinkerMember> {
        self.second_linker_member.as_ref()
    }

    /// The long names member, if the archive has one.
    pub fn long_name_member(&self) -> Option<&LongNamesMember> {
        self.long_name_member.as_ref()
    }

    /// Whether this archive seems to be a Microsoft lib file (it has both linker members and a
    /// long names member).
    pub fn is_ms_format(&self) -> bool {
        self.is_ms
    }
}

impl StructConverter for CoffArchiveHeader {
    fn to_data_type(&self) -> Result<Box<dyn crate::program::model::data::data_type::DataType>, ToDataTypeError> {
        let mut strukt = tb::new_struct("CoffArchiveHeader");
        strukt.add_with_length_and_name(
            Box::new(StringDataType::new(None)),
            MAGIC_LEN as i32,
            Some("magic".to_string()),
            None,
        )?;
        Ok(Box::new(strukt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
    use crate::util::task::DummyMonitor;

    fn field(s: &str, len: usize) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.resize(len, b' ');
        v
    }

    /// One member: 60-byte header, the payload, a pad byte when the payload is odd.
    fn member(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(field(name, 16));
        v.extend(field("1700000000", 12));
        v.extend(field("0", 6));
        v.extend(field("0", 6));
        v.extend(field("100644", 8));
        v.extend(field(&payload.len().to_string(), 10));
        v.extend(b"`\n");
        v.extend(payload);
        if payload.len() % 2 == 1 {
            v.push(b'\n');
        }
        v
    }

    fn provider(bytes: Vec<u8>) -> Rc<dyn ByteProvider> {
        Rc::new(ByteArrayProvider::new(bytes))
    }

    fn names(h: &CoffArchiveHeader) -> Vec<&str> {
        h.archive_member_headers().iter().map(|m| m.name()).collect()
    }

    #[test]
    fn gnu_archive_with_long_names() {
        let mut ar = MAGIC_BYTES.to_vec();
        ar.extend(member("/", &[0, 0, 0, 0]));
        let longnames = b"a_very_long_member_name.o/\n";
        ar.extend(member("//", longnames));
        ar.extend(member("short.o/", b"abc"));
        ar.extend(member("/0", b"defg"));
        let h = CoffArchiveHeader::read(provider(ar), &DummyMonitor).unwrap().unwrap();
        assert_eq!(names(&h), vec!["/", "//", "short.o", "a_very_long_member_name.o"]);
        assert!(h.first_linker_member().is_some());
        assert!(h.second_linker_member().is_none());
        assert!(h.long_name_member().is_some());
        assert!(!h.is_ms_format());
        // The payload of the long-named member is where its header said.
        let last = &h.archive_member_headers()[3];
        assert_eq!(last.size(), 4);
        assert_eq!(h.to_data_type_name(), "CoffArchiveHeader");
    }

    #[test]
    fn ms_archive_has_both_linker_members_and_the_long_names_member() {
        let mut ar = MAGIC_BYTES.to_vec();
        let mut first = Vec::new();
        first.extend(1i32.to_be_bytes());
        first.extend(0x200i32.to_be_bytes());
        first.extend(b"_f\0");
        ar.extend(member("/", &first));
        let mut second = Vec::new();
        second.extend(1i32.to_le_bytes());
        second.extend(0x200i32.to_le_bytes());
        second.extend(1i32.to_le_bytes());
        second.extend(1i16.to_le_bytes());
        second.extend(b"_f\0");
        ar.extend(member("/", &second));
        ar.extend(member("//", b"long_object_name.obj\0"));
        ar.extend(member("/0", b"xy"));
        let h = CoffArchiveHeader::read(provider(ar), &DummyMonitor).unwrap().unwrap();
        assert!(h.is_ms_format());
        assert_eq!(names(&h), vec!["/", "/", "//", "long_object_name.obj"]);
        assert_eq!(h.first_linker_member().unwrap().number_of_symbols(), 1);
        assert_eq!(h.second_linker_member().unwrap().number_of_members(), 1);
    }

    #[test]
    fn not_an_archive_reads_as_none() {
        assert!(CoffArchiveHeader::read(provider(b"\x7fELF....".to_vec()), &DummyMonitor).unwrap().is_none());
        assert!(!CoffArchiveHeader::is_match(&ByteArrayProvider::new(b"!<arch>".to_vec())).unwrap());
    }

    #[test]
    fn a_bad_early_member_is_an_error() {
        let mut ar = MAGIC_BYTES.to_vec();
        let mut bad = member("foo.o/", b"abcd");
        bad[58] = b'X';
        ar.extend(bad);
        ar.extend(member("bar.o/", b"abcd"));
        assert!(matches!(CoffArchiveHeader::read(provider(ar), &DummyMonitor), Err(CoffArchiveError::Io(_))));
    }

    #[test]
    fn a_bad_late_member_keeps_the_good_ones() {
        let mut ar = MAGIC_BYTES.to_vec();
        for n in ["a.o/", "b.o/", "c.o/", "d.o/"] {
            ar.extend(member(n, b"abcd"));
        }
        let mut bad = member("e.o/", b"abcd");
        bad[58] = b'X';
        ar.extend(bad);
        let h = CoffArchiveHeader::read(provider(ar), &DummyMonitor).unwrap().unwrap();
        assert_eq!(names(&h), vec!["a.o", "b.o", "c.o", "d.o"]);
    }

    #[test]
    fn a_second_long_names_member_is_a_coff_exception() {
        let mut ar = MAGIC_BYTES.to_vec();
        ar.extend(member("//", b"x.o\0"));
        ar.extend(member("//", b"y.o\0"));
        assert!(matches!(CoffArchiveHeader::read(provider(ar), &DummyMonitor), Err(CoffArchiveError::Coff(_))));
    }

    #[test]
    fn a_third_linker_member_is_a_coff_exception() {
        let mut ar = MAGIC_BYTES.to_vec();
        // empty first and second linker members (no symbols; no members, no symbols), then a third
        let empty = [0u8; 8];
        for _ in 0..3 {
            ar.extend(member("/", &empty));
        }
        assert!(matches!(CoffArchiveHeader::read(provider(ar), &DummyMonitor), Err(CoffArchiveError::Coff(_))));
    }

    impl CoffArchiveHeader {
        fn to_data_type_name(&self) -> String {
            self.to_data_type().unwrap().get_name().to_string()
        }
    }
}
