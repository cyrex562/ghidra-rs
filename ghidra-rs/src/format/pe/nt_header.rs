//! Port of `ghidra.app.util.bin.format.pe.NTHeader`: the `IMAGE_NT_HEADERS32` /
//! `IMAGE_NT_HEADERS64` structure.
//!
//! ```text
//! typedef struct _IMAGE_NT_HEADERS {
//!    DWORD Signature;
//!    IMAGE_FILE_HEADER FileHeader;
//!    IMAGE_OPTIONAL_HEADER32 OptionalHeader;
//! };
//! ```
//!
//! `NTHeader` is a concrete Java class with no subclasses (rule R14), so it is a plain struct.
//! Java's copy of the `BinaryReader` is not retained -- only `writeHeader` (PE writing, not
//! ported) used it -- which keeps the header `Send + Sync`.
//!
//! The directory parsers that predate this port (`ExceptionDataDirectory`, `DebugDataDirectory`,
//! `COMDescriptorDataDirectory`, `PEx64UnwindInfo`, `ControlFlowGuard`, ...) are written against
//! the read-only RVA-translation view
//! [`crate::format::seam_stubs::NTHeader`](crate::format::seam_stubs::NTHeader). That trait is
//! kept as the interface they (and their test doubles) use, and this struct implements it, so a
//! real `&NTHeader` can be passed wherever one is expected.

use std::fmt;
use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::constants::IMAGE_NT_SIGNATURE;
use crate::format::pe::file_header::{self, FileHeader};
use crate::format::pe::invalid_nt_header_exception::InvalidNtHeaderException;
use crate::format::pe::optional_header::OptionalHeader;
use crate::format::pe::pe_type_builder as tb;
use crate::format::pe::portable_executable::SectionLayout;
use crate::format::pe::section_header::SectionHeader;
use crate::format::seam_stubs::{NTHeader as NtHeaderView, OptionalHeader as OptionalHeaderView};
use crate::program::model::data::data_type::DataType;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// Port of `NTHeader.SIZEOF_SIGNATURE`: the size of the NT header signature.
pub const SIZEOF_SIGNATURE: i32 = 4;
/// Port of `NTHeader.MAX_SANE_COUNT`.
pub const MAX_SANE_COUNT: i32 = 0x10000;

/// Why [`NTHeader::new`] failed: `InvalidNTHeaderException` or `IOException` in Java.
#[derive(Debug)]
pub enum NtHeaderError {
    /// The bytes at the given index are not an NT header (bad or unreadable signature).
    Invalid(InvalidNtHeaderException),
    /// An I/O error while reading the header.
    Io(io::Error),
}

impl fmt::Display for NtHeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NtHeaderError::Invalid(e) => write!(f, "{e}"),
            NtHeaderError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for NtHeaderError {}

impl From<io::Error> for NtHeaderError {
    fn from(e: io::Error) -> Self {
        NtHeaderError::Io(e)
    }
}

impl From<InvalidNtHeaderException> for NtHeaderError {
    fn from(e: InvalidNtHeaderException) -> Self {
        NtHeaderError::Invalid(e)
    }
}

/// A snapshot of the three [`OptionalHeader`] values the legacy [`NtHeaderView`] consumers read.
#[derive(Debug, Clone, Copy)]
pub struct OptionalHeaderSnapshot {
    size_of_image: i64,
    image_base: i64,
    is64bit: bool,
}

impl OptionalHeaderView for OptionalHeaderSnapshot {
    fn get_size_of_image(&self) -> i64 {
        self.size_of_image
    }

    fn get_image_base(&self) -> i64 {
        self.image_base
    }

    fn is64bit(&self) -> bool {
        self.is64bit
    }
}

/// Port of `ghidra.app.util.bin.format.pe.NTHeader`.
pub struct NTHeader {
    signature: i32,
    file_header: FileHeader,
    optional_header: OptionalHeader,
    index: i32,
    parse_cli_headers: bool,
    layout: SectionLayout,
}

impl NTHeader {
    /// Port of `NTHeader(BinaryReader, int, SectionLayout, boolean)` and `parse()`.
    ///
    /// Reads the signature, the file header, the optional header, then (tolerating failure) the
    /// COFF symbols and the section headers. The data directories are *not* processed here; see
    /// [`process_data_directories`](Self::process_data_directories).
    ///
    /// # Errors
    /// [`NtHeaderError::Invalid`] when the signature is missing or wrong (including when `index`
    /// is past the end of the data); [`NtHeaderError::Io`] for I/O errors in the rest of the
    /// header.
    pub fn new(
        reader: &mut BinaryReader,
        index: i32,
        layout: SectionLayout,
        parse_cli_headers: bool,
    ) -> Result<Self, NtHeaderError> {
        let mut tmp_index = index;

        // An out-of-range index is "handled below" in Java: the signature stays 0.
        let signature = reader.read_int(index as u32 as u64).unwrap_or(0);
        if signature as u32 != IMAGE_NT_SIGNATURE {
            return Err(InvalidNtHeaderException.into());
        }

        tmp_index += SIZEOF_SIGNATURE;

        let mut file_header = FileHeader::new(reader, tmp_index as u64, layout)?;
        if file_header.get_size_of_optional_header() == 0 {
            Msg::warn("NTHeader", &"Section headers overlap optional header");
        }
        tmp_index += file_header::IMAGE_SIZEOF_FILE_HEADER;

        let optional_header = OptionalHeader::new(reader, tmp_index, &file_header)?;

        // Process symbols. Allow parsing to continue on failure.
        let mut symbols_processed = false;
        match file_header.process_symbols(reader) {
            Ok(()) => symbols_processed = true,
            Err(e) => Msg::error("NTHeader", &format!("Failed to process symbols: {e}")),
        }

        // Process sections. Resolving some section names (i.e., "/21") requires symbols to have
        // been successfully processed. Resolving is optional though.
        file_header.process_sections(reader, &optional_header, symbols_processed)?;

        Ok(NTHeader { signature, file_header, optional_header, index, parse_cli_headers, layout })
    }

    /// Port of `getName()`: the name to use when converting into a structure data type.
    pub fn get_name(&self) -> String {
        format!("IMAGE_NT_HEADERS{}", if self.optional_header.is64bit() { "64" } else { "32" })
    }

    /// Port of `isRVAResoltionSectionAligned()` (sic): whether RVAs resolve against a
    /// memory-layout image.
    pub fn is_rva_resoltion_section_aligned(&self) -> bool {
        self.layout == SectionLayout::Memory
    }

    /// The layout the sections of this image were read with.
    pub fn get_layout(&self) -> SectionLayout {
        self.layout
    }

    /// The file offset of the NT header.
    pub fn get_index(&self) -> i32 {
        self.index
    }

    /// The `PE\0\0` signature as read.
    pub fn get_signature(&self) -> i32 {
        self.signature
    }

    /// Port of `getFileHeader()`.
    pub fn get_file_header(&self) -> &FileHeader {
        &self.file_header
    }

    /// Port of `getOptionalHeader()`.
    pub fn get_optional_header(&self) -> &OptionalHeader {
        &self.optional_header
    }

    /// Mutable access to the optional header (its data directories are corrected in place by
    /// `validateDataDirectories`).
    pub fn get_optional_header_mut(&mut self) -> &mut OptionalHeader {
        &mut self.optional_header
    }

    /// Port of `OptionalHeader.processDataDirectories(MessageLog, TaskMonitor)`, reached through
    /// the owning header (see [`OptionalHeader`]'s module documentation for why it lives here).
    pub fn process_data_directories(
        &mut self,
        reader: &mut BinaryReader,
        log: &MessageLog,
        monitor: &dyn TaskMonitor,
    ) {
        let dirs = self.optional_header.parse_data_directories(self, reader, log, monitor);
        self.optional_header.set_data_directories(dirs);
    }

    /// Port of `rvaToPointer(int)`: the file offset of the given RVA, or `-1` if not valid.
    pub fn rva_to_pointer(&self, rva: i32) -> i32 {
        self.rva_to_pointer_long(rva as u32 as i64) as i32
    }

    /// Port of `rvaToPointer(long)`: the file offset of the given RVA, or `-1` if not valid.
    pub fn rva_to_pointer_long(&self, rva: i64) -> i64 {
        for section in self.file_header.get_section_headers() {
            let section_va = section.get_virtual_address() as u32 as i64;
            let v_size = section.get_virtual_size() as u32 as i64;
            let raw_ptr = section.get_pointer_to_raw_data() as u32 as i64;
            let raw_size = section.get_size_of_raw_data() as u32 as i64;

            match self.layout {
                SectionLayout::Memory => return rva,
                SectionLayout::File => {
                    if rva >= section_va && rva < section_va + v_size {
                        // NOTE: virtual size is used in the above check because it's already
                        // been adjusted for special-case scenarios when the sections were first
                        // processed in FileHeader.
                        let ptr = rva + raw_ptr - section_va;

                        // Make sure the pointer points to actual section file byte, rather than
                        // padding bytes.
                        if ptr >= raw_ptr + raw_size {
                            return -1;
                        }
                        return ptr;
                    }
                }
            }
        }

        // Low alignment mode?
        let oh = &self.optional_header;
        if oh.get_file_alignment() == oh.get_section_alignment()
            && oh.get_section_alignment() < 800
            && oh.get_file_alignment() > 1
        {
            return rva;
        }
        -1
    }

    /// Port of `checkPointer(long)`: whether `ptr` is a plausible file offset (or, for a
    /// memory-layout image, RVA).
    pub fn check_pointer(&self, ptr: i64) -> bool {
        for section in self.file_header.get_section_headers() {
            let virt_ptr = section.get_virtual_address() as u32 as i64;
            let virt_size = section.get_virtual_size() as u32 as i64;
            let raw_size = section.get_size_of_raw_data() as u32 as i64;
            let raw_ptr = section.get_pointer_to_raw_data() as u32 as i64;

            let section_base_ptr = if self.layout == SectionLayout::Memory { virt_ptr } else { raw_ptr };
            let section_size = if self.layout == SectionLayout::Memory { virt_size } else { raw_size };

            // `<=` allows data after the last section, which is OK.
            if ptr >= section_base_ptr && ptr <= section_base_ptr + section_size {
                return true;
            }
        }
        if self.optional_header.get_file_alignment() == self.optional_header.get_section_alignment() {
            return self.check_rva(ptr);
        }
        false
    }

    /// Port of `checkRVA(long)`: whether `rva` lies within the image.
    pub fn check_rva(&self, rva: i64) -> bool {
        // the release: below the image size, not up to it
        0 <= rva && rva < self.optional_header.get_size_of_image()
    }

    /// Port of `getSectionAlignment()` (the release's `OffsetValidator`).
    pub fn get_section_alignment(&self) -> i32 {
        self.optional_header.get_section_alignment()
    }

    /// Port of `getFileAlignment()` (the release's `OffsetValidator`).
    pub fn get_file_alignment(&self) -> i32 {
        self.optional_header.get_file_alignment()
    }

    /// Port of `vaToPointer(int)`: the file offset of the given virtual address, or `-1`.
    pub fn va_to_pointer(&self, va: i32) -> i32 {
        self.va_to_pointer_long(va as u32 as i64) as i32
    }

    /// Port of `vaToPointer(long)`: the file offset of the given virtual address, or `-1`.
    pub fn va_to_pointer_long(&self, va: i64) -> i64 {
        self.rva_to_pointer_long(va.wrapping_sub(self.optional_header.get_image_base()))
    }

    /// Port of the package-private `shouldParseCliHeaders()`.
    pub fn should_parse_cli_headers(&self) -> bool {
        self.parse_cli_headers
    }

    /// Convenience over [`FileHeader::get_section_headers`].
    pub fn get_section_headers(&self) -> &[SectionHeader] {
        self.file_header.get_section_headers()
    }
}

impl StructConverter for NTHeader {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(&self.get_name());
        tb::add(&mut s, tb::ascii_array(4)?, "Signature", None)?;
        tb::add(&mut s, self.file_header.to_data_type()?, "FileHeader", None)?;
        tb::add(&mut s, self.optional_header.to_data_type()?, "OptionalHeader", None)?;
        tb::finish_struct(s)
    }
}

impl NtHeaderView for NTHeader {
    fn get_name(&self) -> String {
        NTHeader::get_name(self)
    }

    fn is_rva_resoltion_section_aligned(&self) -> bool {
        NTHeader::is_rva_resoltion_section_aligned(self)
    }

    fn get_file_header(&self) -> &FileHeader {
        &self.file_header
    }

    fn get_optional_header(&self) -> Box<dyn OptionalHeaderView> {
        Box::new(OptionalHeaderSnapshot {
            size_of_image: self.optional_header.get_size_of_image(),
            image_base: self.optional_header.get_image_base(),
            is64bit: self.optional_header.is64bit(),
        })
    }

    fn to_data_type(&self) -> io::Result<Box<dyn DataType>> {
        StructConverter::to_data_type(self).map_err(|e| match e {
            ToDataTypeError::Io(e) => e,
            other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
        })
    }

    fn rva_to_pointer(&self, rva: i32) -> i32 {
        NTHeader::rva_to_pointer(self, rva)
    }

    fn rva_to_pointer_long(&self, rva: i64) -> i64 {
        NTHeader::rva_to_pointer_long(self, rva)
    }

    fn check_pointer(&self, ptr: i64) -> bool {
        NTHeader::check_pointer(self, ptr)
    }

    fn check_rva(&self, rva: i64) -> bool {
        NTHeader::check_rva(self, rva)
    }

    fn va_to_pointer(&self, va: i32) -> i32 {
        NTHeader::va_to_pointer(self, va)
    }

    fn should_parse_cli_headers(&self) -> bool {
        self.parse_cli_headers
    }

    fn va_to_pointer_long(&self, va: i64) -> i64 {
        NTHeader::va_to_pointer_long(self, va)
    }
}
