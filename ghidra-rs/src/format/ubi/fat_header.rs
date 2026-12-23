//! Port of `ghidra.app.util.bin.format.ubi.FatHeader`: the header of a Universal Binary ("fat") file, which holds
//! one Mach-O per architecture.
//!
//! # Departure from the Java class
//!
//! Java also accepts a fat entry that is a COFF archive (`!<arch>\n`, a static library of Mach-O members) through
//! `CoffArchiveHeader`, which is not ported yet; such an entry is an [`FatHeaderError::Ubi`] here, where Java would
//! list the archive's Mach-O members.

use std::error::Error;
use std::fmt;
use std::io;
use std::rc::Rc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::bin::byte_provider_wrapper::ByteProviderWrapper;
use crate::format::macho::mach_exception::MachException;
use crate::format::macho::mach_header::MachHeader;
use crate::format::ubi::fat_arch::FatArch;
use crate::format::ubi::ubi_exception::UbiException;

/// `FatHeader.FAT_MAGIC`.
pub const FAT_MAGIC: i32 = 0xcafebabe_u32 as i32;
/// `FatHeader.FAT_CIGAM`.
pub const FAT_CIGAM: i32 = 0xbebafeca_u32 as i32;

/// The magic of a COFF archive member list (`CoffArchiveConstants.MAGIC`).
const COFF_ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";

/// What `new FatHeader(provider)` throws.
#[derive(Debug)]
pub enum FatHeaderError {
    /// `IOException`.
    Io(io::Error),
    /// `UbiException`.
    Ubi(UbiException),
    /// `MachException`.
    Mach(MachException),
}

impl fmt::Display for FatHeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FatHeaderError::Io(e) => e.fmt(f),
            FatHeaderError::Ubi(e) => e.fmt(f),
            FatHeaderError::Mach(e) => e.fmt(f),
        }
    }
}

impl Error for FatHeaderError {}

impl From<io::Error> for FatHeaderError {
    fn from(e: io::Error) -> Self {
        FatHeaderError::Io(e)
    }
}

/// A parsed Universal Binary header.
pub struct FatHeader {
    magic: i32,
    nfat_arch: i32,
    architectures: Vec<FatArch>,
    mach_headers: Vec<MachHeader>,
    mach_starts: Vec<u64>,
    mach_sizes: Vec<u64>,
}

impl FatHeader {
    /// `FatHeader(ByteProvider)`: reads the big-endian header and the Mach-O header of every architecture.
    ///
    /// # Errors
    /// [`FatHeaderError::Ubi`] when the magic is not a fat magic, the architecture count is out of range or an
    /// entry is a COFF archive; [`FatHeaderError::Mach`] when an entry is not a Mach-O.
    pub fn new(provider: Rc<dyn ByteProvider>) -> Result<Self, FatHeaderError> {
        let mut reader = BinaryReader::new(Rc::clone(&provider), false /* always big endian */);
        let magic = reader.read_next_int()?;
        if magic != FAT_MAGIC && magic != FAT_CIGAM {
            return Err(FatHeaderError::Ubi(UbiException::new("Invalid UBI file.")));
        }
        let nfat_arch = reader.read_next_int()?;
        if !(0..=0x1000).contains(&nfat_arch) {
            return Err(FatHeaderError::Ubi(UbiException::new("Invalid UBI file.")));
        }
        let mut architectures = Vec::new();
        for _ in 0..nfat_arch {
            architectures.push(FatArch::new(&mut reader)?);
        }

        let mut mach_headers = Vec::new();
        let mut mach_starts = Vec::new();
        let mut mach_sizes = Vec::new();
        for fatarch in &architectures {
            // `Integer.toUnsignedLong`: the offset and size are unsigned 32-bit values
            let offset = u64::from(fatarch.get_offset() as u32);
            let size = u64::from(fatarch.get_size() as u32);
            let wrapper: Rc<dyn ByteProvider> =
                Rc::new(ByteProviderWrapper::with_range(Rc::clone(&provider), offset, size));
            if size >= COFF_ARCHIVE_MAGIC.len() as u64 && wrapper.read_bytes(0, COFF_ARCHIVE_MAGIC.len() as u64)? == COFF_ARCHIVE_MAGIC {
                return Err(FatHeaderError::Ubi(UbiException::new(
                    "A COFF archive inside a Universal Binary is not supported.",
                )));
            }
            mach_headers.push(MachHeader::new(wrapper).map_err(FatHeaderError::Mach)?);
            mach_starts.push(offset);
            mach_sizes.push(size);
        }
        Ok(FatHeader { magic, nfat_arch, architectures, mach_headers, mach_starts, mach_sizes })
    }

    /// `getMagic()`: [`FAT_MAGIC`] or [`FAT_CIGAM`].
    pub fn get_magic(&self) -> i32 {
        self.magic
    }

    /// `getFatArchitectureCount()`.
    pub fn get_fat_architecture_count(&self) -> i32 {
        self.nfat_arch
    }

    /// `getArchitectures()`.
    pub fn get_architectures(&self) -> &[FatArch] {
        &self.architectures
    }

    /// `getMachHeaders()`.
    pub fn get_mach_headers(&self) -> &[MachHeader] {
        &self.mach_headers
    }

    /// `getMachStarts()`: the offset of each Mach-O in the file.
    pub fn get_mach_starts(&self) -> &[u64] {
        &self.mach_starts
    }

    /// `getMachSizes()`: the size of each Mach-O.
    pub fn get_mach_sizes(&self) -> &[u64] {
        &self.mach_sizes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::util::bin::byte_array_provider::ByteArrayProvider;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/macho").join(name)).unwrap()
    }

    fn provider(bytes: Vec<u8>) -> Rc<dyn ByteProvider> {
        Rc::new(ByteArrayProvider::new(bytes))
    }

    #[test]
    fn the_universal_fixture_lists_its_two_mach_os() {
        let bytes = fixture("shapes-universal-O2");
        let h = FatHeader::new(provider(bytes.clone())).unwrap();
        assert_eq!(h.get_magic(), FAT_MAGIC);
        assert_eq!(h.get_fat_architecture_count(), 2);
        assert_eq!(h.get_architectures().len(), 2);
        assert_eq!(h.get_mach_headers().len(), 2);
        assert_eq!(h.get_architectures()[0].get_cpu_type(), 0x0100_0007);
        assert_eq!(h.get_architectures()[1].get_cpu_type(), 0x0100_000c);
        assert_eq!(h.get_mach_starts(), &[0x4000, 0x4000 + 0x4000 * ((fixture("shapes-x86_64-O2").len() as u64 + 0x3fff) / 0x4000)]);
        assert_eq!(h.get_mach_sizes(), &[fixture("shapes-x86_64-O2").len() as u64, fixture("shapes-arm64-O2").len() as u64]);
        // the slice starts with a Mach-O magic
        assert_eq!(&bytes[0x4000..0x4004], &[0xcf, 0xfa, 0xed, 0xfe]);
    }

    #[test]
    fn a_non_fat_file_is_an_invalid_ubi() {
        let err = FatHeader::new(provider(fixture("shapes-x86_64-O2"))).err().unwrap();
        assert!(matches!(err, FatHeaderError::Ubi(_)), "{err}");
        assert_eq!(err.to_string(), "Invalid UBI file.");
    }

    #[test]
    fn an_architecture_count_out_of_range_is_invalid() {
        let mut bytes = 0xcafebabe_u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&0x1001_i32.to_be_bytes());
        assert!(matches!(FatHeader::new(provider(bytes)).err().unwrap(), FatHeaderError::Ubi(_)));
        let mut bytes = 0xcafebabe_u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&(-1_i32).to_be_bytes());
        assert!(matches!(FatHeader::new(provider(bytes)).err().unwrap(), FatHeaderError::Ubi(_)));
    }

    #[test]
    fn an_entry_that_is_not_a_mach_o_is_a_mach_exception() {
        let mut bytes = 0xcafebabe_u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&1_i32.to_be_bytes());
        for v in [7_i32, 3, 28, 64, 2] {
            bytes.extend_from_slice(&v.to_be_bytes());
        }
        bytes.resize(28 + 64, 0xab);
        assert!(matches!(FatHeader::new(provider(bytes)).err().unwrap(), FatHeaderError::Mach(_)));
    }

    #[test]
    fn a_coff_archive_entry_is_refused() {
        let mut bytes = 0xcafebabe_u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&1_i32.to_be_bytes());
        for v in [7_i32, 3, 28, 64, 2] {
            bytes.extend_from_slice(&v.to_be_bytes());
        }
        bytes.extend_from_slice(b"!<arch>\n");
        bytes.resize(28 + 64, b' ');
        assert!(matches!(FatHeader::new(provider(bytes)).err().unwrap(), FatHeaderError::Ubi(_)));
    }
}
