//! Port of `ghidra.app.util.bin.format.pe.PortableExecutable`: parses a PE image's headers.
//!
//! **Not ported:** `writeHeader(RandomAccessFile, DataConverter)` (PE writing) and the static
//! `DEBUG` switch (which in Java rethrows runtime exceptions swallowed while parsing data
//! directories; here a directory that fails to parse is logged and left empty).

use std::io;
use std::rc::Rc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::importer::message_log::MessageLog;
use crate::format::mz::dos_header::DOSHeader;
use crate::format::pe::nt_header::{NTHeader, NtHeaderError};
use crate::format::pe::rich_header::RichHeader;
use crate::util::msg::Msg;
use crate::util::task::DummyMonitor;

/// Port of `PortableExecutable.NAME`.
pub const NAME: &str = "PORTABLE_EXECUTABLE";

/// Port of `PortableExecutable.SectionLayout`: how the sections of a PE are laid out in the
/// underlying byte provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SectionLayout {
    /// The sections are laid out as stored in a file.
    File,
    /// The sections are laid out as loaded into memory.
    Memory,
}

/// Port of `PortableExecutable.computeAlignment(int, int)`: rounds `value` up to a multiple of
/// `alignment` (an `alignment` of zero leaves the value alone).
///
/// Like Java, a value that is not already aligned is `((value + alignment) / alignment) *
/// alignment`, with `int` overflow wrapping.
pub fn compute_alignment(value: i32, alignment: i32) -> i32 {
    if alignment == 0 || value.wrapping_rem(alignment) == 0 {
        return value;
    }
    (value.wrapping_add(alignment) / alignment).wrapping_mul(alignment)
}

/// Port of `ghidra.app.util.bin.format.pe.PortableExecutable`.
pub struct PortableExecutable {
    reader: BinaryReader,
    dos_header: DOSHeader,
    rich_header: Option<RichHeader>,
    nt_header: Option<NTHeader>,
}

impl PortableExecutable {
    /// Port of `PortableExecutable(ByteProvider, SectionLayout)`: same as
    /// [`with_options`](Self::with_options) with the data directories processed and CLI headers
    /// not parsed.
    pub fn new(provider: Rc<dyn ByteProvider>, layout: SectionLayout) -> io::Result<Self> {
        Self::with_options(provider, layout, true, false)
    }

    /// Port of `PortableExecutable(ByteProvider, SectionLayout, boolean, boolean)`.
    ///
    /// Reads the DOS header; if it has an `MZ` signature, the Rich header, then the NT header at
    /// `e_lfanew`. A missing/invalid NT signature is not an error: the result simply has no NT
    /// header (see [`get_nt_header`](Self::get_nt_header)). With `advanced_process` the NT
    /// header's data directories are parsed too.
    pub fn with_options(
        provider: Rc<dyn ByteProvider>,
        layout: SectionLayout,
        advanced_process: bool,
        parse_cli_headers: bool,
    ) -> io::Result<Self> {
        let mut reader = BinaryReader::new(provider, true);

        let mut dos_header = DOSHeader::new(&mut reader)?;
        let mut rich_header = None;
        let mut nt_header = None;
        if dos_header.is_dos_signature() {
            let rich = RichHeader::new(&mut reader);
            if rich.get_size() > 0 {
                dos_header.decrement_stub(&reader, rich.get_offset());
            }
            rich_header = Some(rich);

            match NTHeader::new(&mut reader, dos_header.e_lfanew(), layout, parse_cli_headers) {
                Ok(mut nt) => {
                    if advanced_process {
                        nt.process_data_directories(&mut reader, &MessageLog::new(), &DummyMonitor);
                    }
                    nt_header = Some(nt);
                }
                Err(NtHeaderError::Invalid(_)) => {
                    Msg::debug("PortableExecutable", &"Expected InvalidNTHeaderException, ignoring");
                }
                Err(NtHeaderError::Io(e)) => return Err(e),
            }
        }

        Ok(PortableExecutable { reader, dos_header, rich_header, nt_header })
    }

    /// Convenience for tests and callers holding the image in memory: parses `bytes` with
    /// [`with_options`](Self::with_options).
    pub fn from_bytes(
        bytes: impl Into<std::sync::Arc<[u8]>>,
        layout: SectionLayout,
        advanced_process: bool,
        parse_cli_headers: bool,
    ) -> io::Result<Self> {
        let provider: Rc<dyn ByteProvider> =
            Rc::new(crate::app::util::bin::byte_array_provider::ByteArrayProvider::new(bytes));
        Self::with_options(provider, layout, advanced_process, parse_cli_headers)
    }

    /// Port of `getDOSHeader()`.
    pub fn get_dos_header(&self) -> &DOSHeader {
        &self.dos_header
    }

    /// Port of `getRichHeader()`: `None` unless the file starts with a DOS header.
    pub fn get_rich_header(&self) -> Option<&RichHeader> {
        self.rich_header.as_ref()
    }

    /// Port of `getNTHeader()`: `None` when the file is not a PE.
    pub fn get_nt_header(&self) -> Option<&NTHeader> {
        self.nt_header.as_ref()
    }

    /// Mutable access to the NT header (for `validateDataDirectories`).
    pub fn get_nt_header_mut(&mut self) -> Option<&mut NTHeader> {
        self.nt_header.as_mut()
    }

    /// The reader the headers were parsed with (positioned arbitrarily).
    pub fn get_reader(&self) -> &BinaryReader {
        &self.reader
    }

    /// Port of `getFileLength()`.
    pub fn get_file_length(&self) -> u64 {
        self.reader.length().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_alignment_matches_the_java_formula() {
        assert_eq!(compute_alignment(0, 0x1000), 0);
        assert_eq!(compute_alignment(0x1000, 0x1000), 0x1000);
        assert_eq!(compute_alignment(0x1001, 0x1000), 0x2000);
        assert_eq!(compute_alignment(1, 0x200), 0x200);
        assert_eq!(compute_alignment(0x1234, 0), 0x1234);
        assert_eq!(compute_alignment(0x7ffff000, 0x1000), 0x7ffff000);
    }

    #[test]
    fn not_a_pe_has_no_nt_header() {
        let pe = PortableExecutable::from_bytes(vec![0u8; 256], SectionLayout::File, true, false).unwrap();
        assert!(!pe.get_dos_header().is_dos_signature());
        assert!(pe.get_nt_header().is_none());
        assert!(pe.get_rich_header().is_none());
        assert_eq!(pe.get_file_length(), 256);
    }

    #[test]
    fn mz_without_a_pe_signature_has_no_nt_header() {
        let mut bytes = vec![0u8; 0x100];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[60..64].copy_from_slice(&0x80i32.to_le_bytes());
        let pe = PortableExecutable::from_bytes(bytes, SectionLayout::File, true, false).unwrap();
        assert!(pe.get_dos_header().is_dos_signature());
        assert_eq!(pe.get_dos_header().e_lfanew(), 0x80);
        assert!(pe.get_nt_header().is_none());
        assert!(pe.get_rich_header().is_some());
    }

    #[test]
    fn nt_header_offset_past_the_end_is_not_an_error() {
        let mut bytes = vec![0u8; 0x80];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[60..64].copy_from_slice(&0x7fff_0000i32.to_le_bytes());
        let pe = PortableExecutable::from_bytes(bytes, SectionLayout::File, true, false).unwrap();
        assert!(pe.get_nt_header().is_none());
    }
}
