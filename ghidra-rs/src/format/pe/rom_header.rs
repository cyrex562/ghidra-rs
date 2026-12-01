//! Port of `ghidra.app.util.bin.format.pe.ROMHeader`: a ROM image's file header and optional
//! header pair.
//!
//! The Java class is package-private, has no constructor beyond the implicit one, and never
//! assigns either field, so it is only a pair of holders for the (already ported)
//! [`FileHeader`] and [`OptionalHeaderRom`].

use crate::format::pe::file_header::FileHeader;
use crate::format::pe::optional_header_rom::OptionalHeaderRom;

/// Port of `ghidra.app.util.bin.format.pe.ROMHeader`.
#[derive(Default)]
pub struct ROMHeader {
    file_header: Option<FileHeader>,
    optional_header: Option<OptionalHeaderRom>,
}

impl ROMHeader {
    /// A header with neither part set (Java's implicit constructor).
    pub fn new() -> Self {
        ROMHeader::default()
    }

    /// A header holding the given parts.
    pub fn with_parts(file_header: FileHeader, optional_header: OptionalHeaderRom) -> Self {
        ROMHeader { file_header: Some(file_header), optional_header: Some(optional_header) }
    }

    /// Port of `getFileHeader()`.
    pub fn get_file_header(&self) -> Option<&FileHeader> {
        self.file_header.as_ref()
    }

    /// Port of `getOptionalHeader()`.
    pub fn get_optional_header(&self) -> Option<&OptionalHeaderRom> {
        self.optional_header.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::util::bin::binary_reader::BinaryReader;
    use crate::format::pe::portable_executable::SectionLayout;

    #[test]
    fn a_default_header_has_no_parts() {
        let h = ROMHeader::new();
        assert!(h.get_file_header().is_none());
        assert!(h.get_optional_header().is_none());
    }

    #[test]
    fn with_parts_exposes_the_file_header() {
        let bytes = vec![0u8; 20];
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let fh = FileHeader::new(&mut reader, 0, SectionLayout::File).unwrap();
        let oh = OptionalHeaderRom::default();
        let h = ROMHeader::with_parts(fh, oh);
        assert_eq!(h.get_file_header().unwrap().get_number_of_sections(), 0);
        assert!(h.get_optional_header().is_some());
    }
}
