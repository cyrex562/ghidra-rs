//! Port of `ghidra.app.util.bin.format.pe.DataDirectory`.
//!
//! `DataDirectory` is an abstract Java class with five instance fields (R11 in
//! `scripts/shape_rules.py`) and a closed set of 17 in-repo subclasses, every one of which is
//! created by `OptionalHeader.processDataDirectories` and nowhere else. That maps to:
//!
//! * [`DataDirectoryBase`] -- the shared state (`virtualAddress`, `size`, `hasParsed`) and the
//!   concrete helper methods (`processDataDirectory`'s checks, `getPointer`, `va`, ...), embedded
//!   by each new concrete directory; and
//! * [`DataDirectory`] -- an `enum` with one variant per concrete directory, which is how
//!   `OptionalHeader.getDataDirectories()` hands the directories out. The accessors every
//!   `DataDirectory` has (`getVirtualAddress`, `getSize`, `hasParsedCorrectly`,
//!   `getDirectoryName`, the setters) dispatch to the variant.
//!
//! The leaf directories ported before this base existed (`DefaultDataDirectory`,
//! `COMDescriptorDataDirectory`, `DebugDataDirectory`, `ExceptionDataDirectory`) each carry their
//! own copy of the three fields; the enum simply forwards to them.
//!
//! **Markup.** `DataDirectory implements PeMarkupable`. [`DataDirectory::markup`] forwards to the
//! directory's own markup: the export, import, delay-import, bound-import, base-relocation,
//! architecture, TLS, load-config (data, SE handler table, control-flow guard tables), exception
//! (`.pdata`), debug and COM-descriptor directories lay their structures down as listing data and
//! create their symbols, references and functions. Not ported: the plate/EOL comments and the
//! directory bookmark each of them also sets (`Program` has no way to set either), the security
//! directory (certificates exist only in a file, never in a loaded program), the resource
//! directory, and the CHPE, ARM64EC and dynamic-relocation markup of the load-config directory.
//! The global-pointer and import-address-table directories do nothing but set their bookmark.
//!
//! **Not ported**: `writeBytes` (PE writing), `rvaToPointer()`/`isContainedInSection()` (only
//! used by PE writing) and the `createFragment`/`setPlateComment`/`setEolComment`/`setBookmark`
//! helpers, which exist solely for the unported markup bodies.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::architecture_data_directory::ArchitectureDataDirectory;
use crate::format::pe::base_relocation_data_directory::BaseRelocationDataDirectory;
use crate::format::pe::bound_import_data_directory::BoundImportDataDirectory;
use crate::format::pe::com_descriptor_data_directory::COMDescriptorDataDirectory;
use crate::format::pe::debug_data_directory::DebugDataDirectory;
use crate::format::pe::default_data_directory::DefaultDataDirectory;
use crate::format::pe::delay_import_data_directory::DelayImportDataDirectory;
use crate::format::pe::exception_data_directory::ExceptionDataDirectory;
use crate::format::pe::export_data_directory::ExportDataDirectory;
use crate::format::pe::global_pointer_data_directory::GlobalPointerDataDirectory;
use crate::format::pe::import_address_table_data_directory::ImportAddressTableDataDirectory;
use crate::format::pe::import_data_directory::ImportDataDirectory;
use crate::format::pe::load_config_data_directory::LoadConfigDataDirectory;
use crate::format::pe::nt_header::NTHeader;
use crate::format::pe::pe_markupable::PeMarkupable;
use crate::format::pe::resource_data_directory::ResourceDataDirectory;
use crate::format::pe::security_data_directory::SecurityDataDirectory;
use crate::format::pe::tls_data_directory::TLSDataDirectory;
use crate::program::model::listing::program::Program;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// Port of `DataDirectory.TITLE`.
pub const TITLE: &str = "IMAGE_DATA_DIRECTORY";
/// Port of `DataDirectory.IMAGE_SIZEOF_IMAGE_DIRECTORY_ENTRY`.
pub const IMAGE_SIZEOF_IMAGE_DIRECTORY_ENTRY: i32 = 8;

/// The shared state and concrete helpers of the abstract Java `DataDirectory`.
#[derive(Debug, Clone, Default)]
pub struct DataDirectoryBase {
    /// `virtualAddress`: the RVA of the directory's data.
    pub virtual_address: i32,
    /// `size`: the size, in bytes, of the directory's data.
    pub size: i32,
    /// `hasParsed`: whether `parse()` succeeded.
    pub has_parsed: bool,
}

impl DataDirectoryBase {
    /// The first half of `DataDirectory.processDataDirectory`: reads the 8-byte
    /// `IMAGE_DATA_DIRECTORY` (`VirtualAddress`, `Size`) at the reader's current position.
    pub fn read(reader: &mut BinaryReader) -> io::Result<Self> {
        let virtual_address = reader.read_next_int()?;
        let size = reader.read_next_int()?;
        Ok(DataDirectoryBase { virtual_address, size, has_parsed: false })
    }

    /// The second half of `DataDirectory.processDataDirectory`: decides whether the subclass's
    /// `parse()` should run at all. Returns `false` (after logging the same warnings Java does)
    /// for an absent directory (`VirtualAddress == 0`), an RVA outside the image, or -- when
    /// `validate_size` (`validateSize()`) -- a negative size.
    pub fn should_parse(&self, nt: &NTHeader, directory_name: &str, validate_size: bool) -> bool {
        if self.virtual_address == 0 {
            return false;
        }
        if !nt.check_rva(self.virtual_address as i64) {
            Msg::warn(
                "DataDirectory",
                &format!(
                    "Skipping DataDirectory '{}'. RVA outside of image (RVA: {:#x}, Size: {:#x}). Could be a file-only data directory.",
                    directory_name, self.virtual_address, self.size
                ),
            );
            return false;
        }
        if self.size < 0 && validate_size {
            Msg::warn(
                "DataDirectory",
                &format!(
                    "Skipping DataDirectory '{}'. Invalid size (Size: {:#x}).",
                    directory_name, self.size
                ),
            );
            return false;
        }
        true
    }

    /// Port of `DataDirectory.getPointer()`: the file offset of the directory's data, or `-1`
    /// when the directory is absent or its RVA does not resolve.
    pub fn get_pointer(&self, nt: &NTHeader) -> i32 {
        if self.virtual_address == 0 {
            return -1;
        }
        let ptr = nt.rva_to_pointer(self.virtual_address);
        if ptr < 0 {
            Msg::error(
                "DataDirectory",
                &format!("Invalid file index for {:x}", self.virtual_address),
            );
        }
        ptr
    }

    /// Port of `DataDirectory.va(long, boolean)`: converts an RVA found inside the directory to
    /// the address used to mark it up -- a file offset for a binary, otherwise an absolute
    /// virtual address (truncated to 32 bits for a 32-bit image).
    pub fn va(&self, nt: &NTHeader, va: i64, is_binary: bool) -> i64 {
        if is_binary {
            let ptr = nt.rva_to_pointer_long(va);
            if ptr < 0 && self.virtual_address > 0 {
                // The directory does not appear inside a loadable section.
                return va;
            }
            return ptr;
        }
        let new_va = va.wrapping_add(nt.get_optional_header().get_image_base());
        if nt.get_optional_header().is64bit() {
            return new_va;
        }
        new_va & 0xffff_ffff
    }

    /// Port of `DataDirectory.toString()`.
    pub fn summary(&self) -> String {
        format!("VirtualAddress: 0x{:x} Size: {} bytes", self.virtual_address, self.size)
    }
}

/// Implements the accessors every concrete directory shares (`getDirectoryName`,
/// `getVirtualAddress`/`setVirtualAddress`, `getSize`/`setSize`, `hasParsedCorrectly`,
/// `getPointer`) for a type that embeds a [`DataDirectoryBase`] in a field named `base`.
macro_rules! directory_accessors {
    ($ty:ty, $name:expr) => {
        impl $ty {
            /// Port of `getDirectoryName()`.
            pub fn get_directory_name(&self) -> String {
                $name.to_string()
            }

            /// Port of `DataDirectory.getVirtualAddress()`.
            pub fn get_virtual_address(&self) -> i32 {
                self.base.virtual_address
            }

            /// Port of `DataDirectory.setVirtualAddress(int)`.
            pub fn set_virtual_address(&mut self, addr: i32) {
                self.base.virtual_address = addr;
            }

            /// Port of `DataDirectory.getSize()`.
            pub fn get_size(&self) -> i32 {
                self.base.size
            }

            /// Port of `DataDirectory.setSize(int)`.
            pub fn set_size(&mut self, size: i32) {
                self.base.size = size;
            }

            /// Port of `DataDirectory.hasParsedCorrectly()`.
            pub fn has_parsed_correctly(&self) -> bool {
                self.base.has_parsed
            }

            /// Port of `DataDirectory.getPointer()`.
            pub fn get_pointer(&self, nt: &$crate::format::pe::nt_header::NTHeader) -> i32 {
                self.base.get_pointer(nt)
            }
        }
    };
}
pub(crate) use directory_accessors;

/// One of the sixteen data directories of a PE optional header.
///
/// See the module documentation for why this is an enum.
pub enum DataDirectory {
    /// `IMAGE_DIRECTORY_ENTRY_EXPORT`.
    Export(ExportDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_IMPORT`.
    Import(ImportDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_RESOURCE`.
    Resource(ResourceDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
    Exception(ExceptionDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_SECURITY`.
    Security(SecurityDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_BASERELOC`.
    BaseRelocation(BaseRelocationDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_DEBUG`.
    Debug(DebugDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_ARCHITECTURE`.
    Architecture(ArchitectureDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_GLOBALPTR`.
    GlobalPointer(GlobalPointerDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_TLS`.
    Tls(TLSDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`.
    LoadConfig(LoadConfigDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT`.
    BoundImport(BoundImportDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_IAT`.
    ImportAddressTable(ImportAddressTableDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`.
    DelayImport(DelayImportDataDirectory),
    /// `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`.
    ComDescriptor(COMDescriptorDataDirectory),
    /// `DefaultDataDirectory`: a directory with no specific parsing.
    Default(DefaultDataDirectory),
}

/// Expands `$body` with `$d` bound to the wrapped directory of whichever variant `$self` is.
macro_rules! with_directory {
    ($self:expr, $d:ident => $body:expr) => {
        match $self {
            DataDirectory::Export($d) => $body,
            DataDirectory::Import($d) => $body,
            DataDirectory::Resource($d) => $body,
            DataDirectory::Exception($d) => $body,
            DataDirectory::Security($d) => $body,
            DataDirectory::BaseRelocation($d) => $body,
            DataDirectory::Debug($d) => $body,
            DataDirectory::Architecture($d) => $body,
            DataDirectory::GlobalPointer($d) => $body,
            DataDirectory::Tls($d) => $body,
            DataDirectory::LoadConfig($d) => $body,
            DataDirectory::BoundImport($d) => $body,
            DataDirectory::ImportAddressTable($d) => $body,
            DataDirectory::DelayImport($d) => $body,
            DataDirectory::ComDescriptor($d) => $body,
            DataDirectory::Default($d) => $body,
        }
    };
}

impl DataDirectory {
    /// Port of `DataDirectory.getDirectoryName()`.
    pub fn get_directory_name(&self) -> String {
        with_directory!(self, d => d.get_directory_name())
    }

    /// Port of `DataDirectory.getVirtualAddress()`.
    pub fn get_virtual_address(&self) -> i32 {
        with_directory!(self, d => d.get_virtual_address())
    }

    /// Port of `DataDirectory.setVirtualAddress(int)`.
    pub fn set_virtual_address(&mut self, addr: i32) {
        with_directory!(self, d => d.set_virtual_address(addr))
    }

    /// Port of `DataDirectory.getSize()`.
    pub fn get_size(&self) -> i32 {
        with_directory!(self, d => d.get_size())
    }

    /// Port of `DataDirectory.setSize(int)`.
    pub fn set_size(&mut self, size: i32) {
        with_directory!(self, d => d.set_size(size))
    }

    /// Port of `DataDirectory.hasParsedCorrectly()`.
    pub fn has_parsed_correctly(&self) -> bool {
        with_directory!(self, d => d.has_parsed_correctly())
    }

    /// The export directory, if this is one.
    pub fn as_export(&self) -> Option<&ExportDataDirectory> {
        match self {
            DataDirectory::Export(d) => Some(d),
            _ => None,
        }
    }

    /// The import directory, if this is one.
    pub fn as_import(&self) -> Option<&ImportDataDirectory> {
        match self {
            DataDirectory::Import(d) => Some(d),
            _ => None,
        }
    }

    /// The resource directory, if this is one.
    pub fn as_resource(&self) -> Option<&ResourceDataDirectory> {
        match self {
            DataDirectory::Resource(d) => Some(d),
            _ => None,
        }
    }

    /// The exception directory, if this is one.
    pub fn as_exception(&self) -> Option<&ExceptionDataDirectory> {
        match self {
            DataDirectory::Exception(d) => Some(d),
            _ => None,
        }
    }

    /// The security directory, if this is one.
    pub fn as_security(&self) -> Option<&SecurityDataDirectory> {
        match self {
            DataDirectory::Security(d) => Some(d),
            _ => None,
        }
    }

    /// The base-relocation directory, if this is one.
    pub fn as_base_relocation(&self) -> Option<&BaseRelocationDataDirectory> {
        match self {
            DataDirectory::BaseRelocation(d) => Some(d),
            _ => None,
        }
    }

    /// The debug directory, if this is one.
    pub fn as_debug(&self) -> Option<&DebugDataDirectory> {
        match self {
            DataDirectory::Debug(d) => Some(d),
            _ => None,
        }
    }

    /// The TLS directory, if this is one.
    pub fn as_tls(&self) -> Option<&TLSDataDirectory> {
        match self {
            DataDirectory::Tls(d) => Some(d),
            _ => None,
        }
    }

    /// The load-config directory, if this is one.
    pub fn as_load_config(&self) -> Option<&LoadConfigDataDirectory> {
        match self {
            DataDirectory::LoadConfig(d) => Some(d),
            _ => None,
        }
    }

    /// The bound-import directory, if this is one.
    pub fn as_bound_import(&self) -> Option<&BoundImportDataDirectory> {
        match self {
            DataDirectory::BoundImport(d) => Some(d),
            _ => None,
        }
    }

    /// The import-address-table directory, if this is one.
    pub fn as_import_address_table(&self) -> Option<&ImportAddressTableDataDirectory> {
        match self {
            DataDirectory::ImportAddressTable(d) => Some(d),
            _ => None,
        }
    }

    /// The delay-import directory, if this is one.
    pub fn as_delay_import(&self) -> Option<&DelayImportDataDirectory> {
        match self {
            DataDirectory::DelayImport(d) => Some(d),
            _ => None,
        }
    }

    /// The COM-descriptor (.NET) directory, if this is one.
    pub fn as_com_descriptor(&self) -> Option<&COMDescriptorDataDirectory> {
        match self {
            DataDirectory::ComDescriptor(d) => Some(d),
            _ => None,
        }
    }

    /// Port of `DataDirectory.markup(...)` (the `PeMarkupable` contract). See the module
    /// documentation for which directories actually mark up.
    pub fn markup(
        &self,
        program: &dyn Program,
        is_binary: bool,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        nt_header: &NTHeader,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match self {
            DataDirectory::Exception(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::Debug(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::ComDescriptor(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::Default(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::Export(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::Import(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::Tls(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::DelayImport(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::Architecture(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::BoundImport(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::BaseRelocation(d) => d.markup(program, is_binary, monitor, log, nt_header),
            DataDirectory::LoadConfig(d) => d.markup(program, is_binary, monitor, log, nt_header),
            _ => Ok(()),
        }
    }
}

impl std::fmt::Display for DataDirectory {
    /// Port of the per-directory `toString()` overrides, where one exists; the rest print the
    /// base class summary (`VirtualAddress: 0x.. Size: .. bytes`).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DataDirectory::Export(d) => write!(f, "{d}"),
            DataDirectory::Import(d) => write!(f, "{d}"),
            DataDirectory::Resource(d) => write!(f, "{d}"),
            _ => write!(
                f,
                "VirtualAddress: 0x{:x} Size: {} bytes",
                self.get_virtual_address(),
                self.get_size()
            ),
        }
    }
}
