//! Port of `ghidra.app.util.bin.format.pe.OptionalHeader`: the `IMAGE_OPTIONAL_HEADER32` /
//! `IMAGE_OPTIONAL_HEADER64` structure.
//!
//! **Ownership.** Java's `OptionalHeader` keeps the owning `NTHeader` and the `BinaryReader`, and
//! `processDataDirectories` hands that `NTHeader` -- of which the optional header is itself a
//! part -- to every directory constructor. In Rust the header is a plain value;
//! [`parse_data_directories`](OptionalHeader::parse_data_directories) borrows the finished
//! [`NTHeader`] and the reader as arguments, and [`NTHeader::process_data_directories`] stores
//! the result back (Java's `OptionalHeader.processDataDirectories(log, monitor)` mutates the
//! header in place).
//!
//! **Not ported:** `writeHeader` (PE writing).

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::architecture_data_directory::ArchitectureDataDirectory;
use crate::format::pe::base_relocation_data_directory::BaseRelocationDataDirectory;
use crate::format::pe::bound_import_data_directory::BoundImportDataDirectory;
use crate::format::pe::com_descriptor_data_directory::COMDescriptorDataDirectory;
use crate::format::pe::constants::{
    IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_ROM_OPTIONAL_HDR_MAGIC,
};
use crate::format::pe::data_directory::{self, DataDirectory};
use crate::format::pe::debug_data_directory::DebugDataDirectory;
use crate::format::pe::delay_import_data_directory::DelayImportDataDirectory;
use crate::format::pe::exception_data_directory::ExceptionDataDirectory;
use crate::format::pe::export_data_directory::ExportDataDirectory;
use crate::format::pe::file_header::{FileHeader, IMAGE_FILE_DLL};
use crate::format::pe::global_pointer_data_directory::GlobalPointerDataDirectory;
use crate::format::pe::image_cor20_header::ImageCor20Flags;
use crate::format::pe::import_address_table_data_directory::ImportAddressTableDataDirectory;
use crate::format::pe::import_data_directory::ImportDataDirectory;
use crate::format::pe::load_config_data_directory::LoadConfigDataDirectory;
use crate::format::pe::load_config_directory::LoadConfigDirectory;
use crate::format::pe::nt_header::NTHeader;
use crate::format::pe::pe_type_builder as tb;
use crate::format::pe::resource_data_directory::ResourceDataDirectory;
use crate::format::pe::security_data_directory::SecurityDataDirectory;
use crate::format::pe::tls_data_directory::TLSDataDirectory;
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::program::Program;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA`.
pub const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: i32 = 0x0020;
/// `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`.
pub const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: i32 = 0x0040;
/// `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`.
pub const IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY: i32 = 0x0080;
/// `IMAGE_DLLCHARACTERISTICS_NX_COMPAT`.
pub const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: i32 = 0x0100;
/// `IMAGE_DLLCHARACTERISTICS_NO_ISOLATION`.
pub const IMAGE_DLLCHARACTERISTICS_NO_ISOLATION: i32 = 0x0200;
/// `IMAGE_DLLCHARACTERISTICS_NO_SEH`.
pub const IMAGE_DLLCHARACTERISTICS_NO_SEH: i32 = 0x0400;
/// `IMAGE_DLLCHARACTERISTICS_NO_BIND`.
pub const IMAGE_DLLCHARACTERISTICS_NO_BIND: i32 = 0x0800;
/// `IMAGE_DLLCHARACTERISTICS_APPCONTAINER`.
pub const IMAGE_DLLCHARACTERISTICS_APPCONTAINER: i32 = 0x1000;
/// `IMAGE_DLLCHARACTERISTICS_WDM_DRIVER`.
pub const IMAGE_DLLCHARACTERISTICS_WDM_DRIVER: i32 = 0x2000;
/// `IMAGE_DLLCHARACTERISTICS_GUARD_CF`.
pub const IMAGE_DLLCHARACTERISTICS_GUARD_CF: i32 = 0x4000;
/// `IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE`.
pub const IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE: i32 = 0x8000;

/// `IMAGE_NUMBEROF_DIRECTORY_ENTRIES`.
pub const IMAGE_NUMBEROF_DIRECTORY_ENTRIES: i32 = 16;
/// `IMAGE_DIRECTORY_ENTRY_EXPORT`: export directory.
pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
/// `IMAGE_DIRECTORY_ENTRY_IMPORT`: import directory.
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
/// `IMAGE_DIRECTORY_ENTRY_RESOURCE`: resource directory.
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
/// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`: exception directory.
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;
/// `IMAGE_DIRECTORY_ENTRY_SECURITY`: security directory.
pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
/// `IMAGE_DIRECTORY_ENTRY_BASERELOC`: base relocation table.
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
/// `IMAGE_DIRECTORY_ENTRY_DEBUG`: debug directory.
pub const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
/// `IMAGE_DIRECTORY_ENTRY_ARCHITECTURE`: architecture-specific data.
pub const IMAGE_DIRECTORY_ENTRY_ARCHITECTURE: usize = 7;
/// `IMAGE_DIRECTORY_ENTRY_GLOBALPTR`: the RVA of the global pointer.
pub const IMAGE_DIRECTORY_ENTRY_GLOBALPTR: usize = 8;
/// `IMAGE_DIRECTORY_ENTRY_TLS`: TLS directory.
pub const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
/// `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`: load configuration directory.
pub const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
/// `IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT`: bound import directory.
pub const IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT: usize = 11;
/// `IMAGE_DIRECTORY_ENTRY_IAT`: import address table.
pub const IMAGE_DIRECTORY_ENTRY_IAT: usize = 12;
/// `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`: delay import table.
pub const IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT: usize = 13;
/// `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`: COM descriptor table.
pub const IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR: usize = 14;
/// `IMAGE_DIRECTORY_ENTRY_COMHEADER`: alias of the COM descriptor entry.
pub const IMAGE_DIRECTORY_ENTRY_COMHEADER: usize = 14;

/// Port of `ghidra.app.util.bin.format.pe.OptionalHeader`.
pub struct OptionalHeader {
    magic: i16,
    major_linker_version: i8,
    minor_linker_version: i8,
    size_of_code: i32,
    size_of_initialized_data: i32,
    size_of_uninitialized_data: i32,
    address_of_entry_point: i32,
    base_of_code: i32,
    base_of_data: i32,
    image_base: i64,
    section_alignment: i32,
    file_alignment: i32,
    major_operating_system_version: i16,
    minor_operating_system_version: i16,
    major_image_version: i16,
    minor_image_version: i16,
    major_subsystem_version: i16,
    minor_subsystem_version: i16,
    win32_version_value: i32,
    size_of_image: i32,
    size_of_headers: i32,
    check_sum: i32,
    subsystem: i16,
    dll_characteristics: i16,
    size_of_stack_reserve: i64,
    size_of_stack_commit: i64,
    size_of_heap_reserve: i64,
    size_of_heap_commit: i64,
    loader_flags: i32,
    number_of_rva_and_sizes: i32,
    data_directory: Vec<Option<DataDirectory>>,
    start_index: i32,
    start_of_data_dirs: i64,
}

impl OptionalHeader {
    /// Port of the package-private `OptionalHeader(NTHeader, BinaryReader, int)` and `parse()`.
    /// `file_header` is the NT header's already-parsed file header (Java reads it through the
    /// owning `NTHeader`).
    pub fn new(reader: &mut BinaryReader, start_index: i32, file_header: &FileHeader) -> io::Result<Self> {
        let mut h = OptionalHeader {
            magic: 0,
            major_linker_version: 0,
            minor_linker_version: 0,
            size_of_code: 0,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            address_of_entry_point: 0,
            base_of_code: 0,
            base_of_data: 0,
            image_base: 0,
            section_alignment: 0,
            file_alignment: 0,
            major_operating_system_version: 0,
            minor_operating_system_version: 0,
            major_image_version: 0,
            minor_image_version: 0,
            major_subsystem_version: 0,
            minor_subsystem_version: 0,
            win32_version_value: 0,
            size_of_image: 0,
            size_of_headers: 0,
            check_sum: 0,
            subsystem: 0,
            dll_characteristics: 0,
            size_of_stack_reserve: 0,
            size_of_stack_commit: 0,
            size_of_heap_reserve: 0,
            size_of_heap_commit: 0,
            loader_flags: 0,
            number_of_rva_and_sizes: 0,
            data_directory: Vec::new(),
            start_index,
            start_of_data_dirs: 0,
        };
        h.parse(reader, file_header)?;
        Ok(h)
    }

    /// A 64-bit header with no data directories and the given alignments, for tests of code that
    /// only needs those (aligned section values).
    #[cfg(test)]
    pub(crate) fn for_alignment_tests(section_alignment: i32, file_alignment: i32) -> Self {
        OptionalHeader {
            magic: IMAGE_NT_OPTIONAL_HDR64_MAGIC as i16,
            major_linker_version: 0,
            minor_linker_version: 0,
            size_of_code: 0,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            address_of_entry_point: 0,
            base_of_code: 0,
            base_of_data: 0,
            image_base: 0,
            section_alignment,
            file_alignment,
            major_operating_system_version: 0,
            minor_operating_system_version: 0,
            major_image_version: 0,
            minor_image_version: 0,
            major_subsystem_version: 0,
            minor_subsystem_version: 0,
            win32_version_value: 0,
            size_of_image: 0,
            size_of_headers: 0,
            check_sum: 0,
            subsystem: 0,
            dll_characteristics: 0,
            size_of_stack_reserve: 0,
            size_of_stack_commit: 0,
            size_of_heap_reserve: 0,
            size_of_heap_commit: 0,
            loader_flags: 0,
            number_of_rva_and_sizes: 0,
            data_directory: Vec::new(),
            start_index: 0,
            start_of_data_dirs: 0,
        }
    }

    /// Port of `OptionalHeader.parse()`.
    fn parse(&mut self, reader: &mut BinaryReader, file_header: &FileHeader) -> io::Result<()> {
        reader.set_pointer_index(self.start_index as u64);

        self.magic = reader.read_next_short()?;
        let magic = self.magic as u16;
        if magic != IMAGE_ROM_OPTIONAL_HDR_MAGIC
            && magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC
            && magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
        {
            Msg::warn("OptionalHeader", &format!("Unsupported magic value: 0x{magic:x}. Assuming 32-bit."));
        }

        self.major_linker_version = reader.read_next_byte()? as i8;
        self.minor_linker_version = reader.read_next_byte()? as i8;
        self.size_of_code = reader.read_next_int()?;
        self.size_of_initialized_data = reader.read_next_int()?;
        self.size_of_uninitialized_data = reader.read_next_int()?;
        self.address_of_entry_point = reader.read_next_int()?;

        // NB: 0 or negative addressOfEntryPoint is legal
        if self.address_of_entry_point < 0 {
            Msg::warn(
                "OptionalHeader",
                &format!("Negative entry point {:x}", self.address_of_entry_point),
            );
        }
        if self.address_of_entry_point == 0 {
            let characteristics = file_header.get_characteristics();
            if (characteristics & IMAGE_FILE_DLL) == 0 {
                Msg::warn("OptionalHeader", &"Zero entry point for non-DLL");
            }
        }

        self.base_of_code = reader.read_next_int()?;
        if self.is64bit() {
            self.base_of_data = -1; // not used
            self.image_base = reader.read_next_long()?;
        } else {
            self.base_of_data = reader.read_next_int()?;
            self.image_base = reader.read_next_int()? as u32 as i64;
        }

        self.section_alignment = reader.read_next_int()?;
        self.file_alignment = reader.read_next_int()?;
        if self.file_alignment < 0x200 {
            Msg::warn("OptionalHeader", &format!("Unusual file alignment: 0x{:x}", self.file_alignment));
        }

        self.major_operating_system_version = reader.read_next_short()?;
        self.minor_operating_system_version = reader.read_next_short()?;
        self.major_image_version = reader.read_next_short()?;
        self.minor_image_version = reader.read_next_short()?;
        self.major_subsystem_version = reader.read_next_short()?;
        self.minor_subsystem_version = reader.read_next_short()?;
        self.win32_version_value = reader.read_next_int()?;
        self.size_of_image = reader.read_next_int()?;
        self.size_of_headers = reader.read_next_int()?;
        if self.size_of_headers >= self.size_of_image {
            Msg::warn("OptionalHeader", &"Size of headers >= size of image: forced load");
        }
        self.check_sum = reader.read_next_int()?;
        self.subsystem = reader.read_next_short()?;
        self.dll_characteristics = reader.read_next_short()?;

        if self.is64bit() {
            self.size_of_stack_reserve = reader.read_next_long()?;
            self.size_of_stack_commit = reader.read_next_long()?;
            self.size_of_heap_reserve = reader.read_next_long()?;
            self.size_of_heap_commit = reader.read_next_long()?;
        } else {
            self.size_of_stack_reserve = reader.read_next_unsigned_int()? as i64;
            self.size_of_stack_commit = reader.read_next_unsigned_int()? as i64;
            self.size_of_heap_reserve = reader.read_next_unsigned_int()? as i64;
            self.size_of_heap_commit = reader.read_next_unsigned_int()? as i64;
        }

        self.loader_flags = reader.read_next_int()?;
        self.number_of_rva_and_sizes = reader.read_next_int()?;
        if self.number_of_rva_and_sizes != IMAGE_NUMBEROF_DIRECTORY_ENTRIES {
            Msg::warn(
                "OptionalHeader",
                &format!("Non-standard # of data directories: {}", self.number_of_rva_and_sizes),
            );
            if self.number_of_rva_and_sizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES
                || self.number_of_rva_and_sizes < 0
            {
                Msg::warn(
                    "OptionalHeader",
                    &format!("Forcing # of data directories to: {IMAGE_NUMBEROF_DIRECTORY_ENTRIES}"),
                );
                self.number_of_rva_and_sizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
            }
        }

        self.start_of_data_dirs = reader.get_pointer_index() as i64;
        Ok(())
    }

    /// Port of `processDataDirectories(MessageLog, TaskMonitor)`'s body: parses every data
    /// directory in order against the finished `nt` header and returns them (one slot per
    /// `NumberOfRvaAndSizes`; a directory that failed to parse, or the unused slot 15, is
    /// `None`). A directory whose constructor fails with an I/O error is logged to `log`.
    ///
    /// Use [`NTHeader::process_data_directories`] to store the result on the header.
    pub fn parse_data_directories(
        &self,
        nt: &NTHeader,
        reader: &mut BinaryReader,
        log: &MessageLog,
        monitor: &dyn TaskMonitor,
    ) -> Vec<Option<DataDirectory>> {
        reader.set_pointer_index(self.start_of_data_dirs as u64);
        let count = self.number_of_rva_and_sizes.max(0) as usize;
        let mut dirs: Vec<Option<DataDirectory>> = (0..count).map(|_| None).collect();
        if count == 0 {
            return dirs;
        }

        /// Runs one directory constructor, logging an I/O failure as Java's
        /// `catch (IOException e)` does.
        fn run<T>(
            log: &MessageLog,
            class_name: &str,
            result: io::Result<T>,
        ) -> Option<T> {
            match result {
                Ok(value) => Some(value),
                Err(e) => {
                    log.append_msg_from(Some(class_name), &e.to_string());
                    None
                }
            }
        }

        // Each step mirrors one `try { dataDirectory[n] = new XDataDirectory(...) }` block.
        macro_rules! step {
            ($index:expr, $message:expr, $class:expr, $variant:path, $ctor:expr) => {{
                monitor.set_message($message);
                dirs[$index] = run(log, $class, $ctor).map($variant);
                if $index + 1 == count {
                    return dirs;
                }
            }};
        }

        step!(
            IMAGE_DIRECTORY_ENTRY_EXPORT,
            "Parsing exports...",
            "ExportDataDirectory",
            DataDirectory::Export,
            ExportDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_IMPORT,
            "Parsing imports...",
            "ImportDataDirectory",
            DataDirectory::Import,
            ImportDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_RESOURCE,
            "Parsing resources...",
            "ResourceDataDirectory",
            DataDirectory::Resource,
            ResourceDataDirectory::new(nt, reader)
        );

        monitor.set_message("Parsing exceptions...");
        let load_config = self.process_load_config(nt, reader, log, monitor);
        dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = run(
            log,
            "ExceptionDataDirectory",
            ExceptionDataDirectory::new(nt, reader, load_config),
        )
        .map(DataDirectory::Exception);
        if IMAGE_DIRECTORY_ENTRY_EXCEPTION + 1 == count {
            return dirs;
        }

        step!(
            IMAGE_DIRECTORY_ENTRY_SECURITY,
            "Parsing security...",
            "SecurityDataDirectory",
            DataDirectory::Security,
            SecurityDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_BASERELOC,
            "Parsing relocations...",
            "BaseRelocationDataDirectory",
            DataDirectory::BaseRelocation,
            BaseRelocationDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_DEBUG,
            "Parsing debug information...",
            "DebugDataDirectory",
            DataDirectory::Debug,
            DebugDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_ARCHITECTURE,
            "Parsing architecture...",
            "ArchitectureDataDirectory",
            DataDirectory::Architecture,
            ArchitectureDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_GLOBALPTR,
            "Parsing global pointer...",
            "GlobalPointerDataDirectory",
            DataDirectory::GlobalPointer,
            GlobalPointerDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_TLS,
            "Parsing TLS data...",
            "GlobalPointerDataDirectory",
            DataDirectory::Tls,
            TLSDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
            "Parsing load config data...",
            "LoadConfigDataDirectory",
            DataDirectory::LoadConfig,
            LoadConfigDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT,
            "Parsing bound imports...",
            "BoundImportDataDirectory",
            DataDirectory::BoundImport,
            BoundImportDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_IAT,
            "Parsing import address table...",
            "ImportAddressTableDataDirectory",
            DataDirectory::ImportAddressTable,
            ImportAddressTableDataDirectory::new(nt, reader)
        );
        step!(
            IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT,
            "Parsing delay imports...",
            "DelayImportDataDirectory",
            DataDirectory::DelayImport,
            DelayImportDataDirectory::new(nt, reader)
        );

        monitor.set_message("Parsing COM descriptors...");
        dirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] = run(
            log,
            "COMDescriptorDataDirectory",
            COMDescriptorDataDirectory::new(nt, reader),
        )
        .map(DataDirectory::ComDescriptor);
        // dataDirectory[15] stays null.
        dirs
    }

    /// Port of `processLoadConfig(NTHeader, MessageLog, TaskMonitor)`: parses the load-config
    /// directory through a clone of `reader` positioned at its directory entry (so the main
    /// reader is undisturbed) and returns the structure when the parse succeeded. `None` when
    /// the header has no load-config entry or it does not parse. I/O failures are logged.
    pub fn process_load_config(
        &self,
        nt: &NTHeader,
        reader: &BinaryReader,
        log: &MessageLog,
        _monitor: &dyn TaskMonitor,
    ) -> Option<LoadConfigDirectory> {
        if IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG as i32 >= self.number_of_rva_and_sizes {
            return None;
        }
        let mut r = reader.clone_at(
            (self.start_of_data_dirs as u64)
                + (IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG as u64) * data_directory::IMAGE_SIZEOF_IMAGE_DIRECTORY_ENTRY as u64,
        );
        let mut data_dir = match LoadConfigDataDirectory::new(nt, &mut r) {
            Ok(d) => d,
            Err(e) => {
                log.append_msg_from(Some("LoadConfigDataDirectory"), &e.to_string());
                return None;
            }
        };
        match data_dir.parse(nt, &mut r) {
            Ok(true) => data_dir.into_load_config_directory(),
            Ok(false) => None,
            Err(e) => {
                log.append_msg_from(Some("LoadConfigDataDirectory"), &e.to_string());
                None
            }
        }
    }

    /// Stores the directories produced by [`parse_data_directories`](Self::parse_data_directories).
    pub(crate) fn set_data_directories(&mut self, dirs: Vec<Option<DataDirectory>>) {
        self.data_directory = dirs;
    }

    /// Port of `is64bit()`: whether the magic is `IMAGE_NT_OPTIONAL_HDR64_MAGIC`.
    pub fn is64bit(&self) -> bool {
        self.magic as u16 == IMAGE_NT_OPTIONAL_HDR64_MAGIC
    }

    /// Port of `getMajorLinkerVersion()`.
    pub fn get_major_linker_version(&self) -> i8 {
        self.major_linker_version
    }

    /// Port of `getMinorLinkerVersion()`.
    pub fn get_minor_linker_version(&self) -> i8 {
        self.minor_linker_version
    }

    /// Port of `getSizeOfCode()`. (Java widens this one *signed*, unlike its neighbours.)
    pub fn get_size_of_code(&self) -> i64 {
        self.size_of_code as i64
    }

    /// Port of `setSizeOfCode(long)`.
    pub fn set_size_of_code(&mut self, size: i64) {
        self.size_of_code = size as i32;
    }

    /// Port of `getSizeOfInitializedData()`.
    pub fn get_size_of_initialized_data(&self) -> i64 {
        self.size_of_initialized_data as u32 as i64
    }

    /// Port of `setSizeOfInitializedData(long)`.
    pub fn set_size_of_initialized_data(&mut self, size: i64) {
        self.size_of_initialized_data = size as i32;
    }

    /// Port of `getSizeOfUninitializedData()`.
    pub fn get_size_of_uninitialized_data(&self) -> i64 {
        self.size_of_uninitialized_data as u32 as i64
    }

    /// Port of `setSizeOfUninitializedData(long)`.
    pub fn set_size_of_uninitialized_data(&mut self, size: i64) {
        self.size_of_uninitialized_data = size as i32;
    }

    /// Port of `getAddressOfEntryPoint()`: the entry point RVA.
    pub fn get_address_of_entry_point(&self) -> i64 {
        self.address_of_entry_point as u32 as i64
    }

    /// Port of `getBaseOfCode()`.
    pub fn get_base_of_code(&self) -> i64 {
        self.base_of_code as u32 as i64
    }

    /// Port of `getBaseOfData()` (`0xffffffff` for a 64-bit image, which has no such field).
    pub fn get_base_of_data(&self) -> i64 {
        self.base_of_data as u32 as i64
    }

    /// Port of `getImageBase()`: the preferred load address.
    pub fn get_image_base(&self) -> i64 {
        self.image_base
    }

    /// Port of `getSectionAlignment()`.
    pub fn get_section_alignment(&self) -> i32 {
        self.section_alignment
    }

    /// Port of `getFileAlignment()`.
    pub fn get_file_alignment(&self) -> i32 {
        self.file_alignment
    }

    /// Port of `getMajorOperatingSystemVersion()`.
    pub fn get_major_operating_system_version(&self) -> i16 {
        self.major_operating_system_version
    }

    /// Port of `getMinorOperatingSystemVersion()`.
    pub fn get_minor_operating_system_version(&self) -> i16 {
        self.minor_operating_system_version
    }

    /// Port of `getMajorImageVersion()`.
    pub fn get_major_image_version(&self) -> i16 {
        self.major_image_version
    }

    /// Port of `getMinorImageVersion()`.
    pub fn get_minor_image_version(&self) -> i16 {
        self.minor_image_version
    }

    /// Port of `getMajorSubsystemVersion()`.
    pub fn get_major_subsystem_version(&self) -> i16 {
        self.major_subsystem_version
    }

    /// Port of `getMinorSubsystemVersion()`.
    pub fn get_minor_subsystem_version(&self) -> i16 {
        self.minor_subsystem_version
    }

    /// Port of `getWin32VersionValue()`.
    pub fn get_win32_version_value(&self) -> i32 {
        self.win32_version_value
    }

    /// Port of `getSizeOfImage()`.
    pub fn get_size_of_image(&self) -> i64 {
        self.size_of_image as u32 as i64
    }

    /// Port of `setSizeOfImage(long)`.
    pub fn set_size_of_image(&mut self, size: i64) {
        self.size_of_image = size as i32;
    }

    /// Port of `getSizeOfHeaders()`.
    pub fn get_size_of_headers(&self) -> i64 {
        self.size_of_headers as u32 as i64
    }

    /// Port of `setSizeOfHeaders(long)`.
    pub fn set_size_of_headers(&mut self, size: i64) {
        self.size_of_headers = size as i32;
    }

    /// Port of `getChecksum()`.
    pub fn get_checksum(&self) -> i32 {
        self.check_sum
    }

    /// Port of `getSubsystem()`.
    pub fn get_subsystem(&self) -> i32 {
        self.subsystem as i32
    }

    /// Port of `getDllCharacteristics()`.
    pub fn get_dll_characteristics(&self) -> i16 {
        self.dll_characteristics
    }

    /// Port of `getSizeOfStackReserve()`.
    pub fn get_size_of_stack_reserve(&self) -> i64 {
        self.size_of_stack_reserve
    }

    /// Port of `getSizeOfStackCommit()`.
    pub fn get_size_of_stack_commit(&self) -> i64 {
        self.size_of_stack_commit
    }

    /// Port of `getSizeOfHeapReserve()`.
    pub fn get_size_of_heap_reserve(&self) -> i64 {
        self.size_of_heap_reserve
    }

    /// Port of `getSizeOfHeapCommit()`.
    pub fn get_size_of_heap_commit(&self) -> i64 {
        self.size_of_heap_commit
    }

    /// Port of `getLoaderFlags()`.
    pub fn get_loader_flags(&self) -> i32 {
        self.loader_flags
    }

    /// Port of `getNumberOfRvaAndSizes()`.
    pub fn get_number_of_rva_and_sizes(&self) -> i64 {
        self.number_of_rva_and_sizes as u32 as i64
    }

    /// Port of `getDataDirectories()`: empty until the directories have been processed.
    pub fn get_data_directories(&self) -> &[Option<DataDirectory>] {
        &self.data_directory
    }

    /// Mutable access to the directories (`validateDataDirectories` corrects them in place).
    pub fn get_data_directories_mut(&mut self) -> &mut [Option<DataDirectory>] {
        &mut self.data_directory
    }

    /// The file offset of the data-directory array (Java's private `startOfDataDirs`).
    pub fn get_start_of_data_dirs(&self) -> i64 {
        self.start_of_data_dirs
    }

    /// Port of `validateDataDirectories(Program)`: after the image is loaded, re-reads each
    /// directory entry from program memory and corrects any parsed directory whose
    /// `VirtualAddress`/`Size` differs.
    pub fn validate_data_directories(&mut self, program: &dyn Program) {
        let (Some(memory), Some(image_base)) = (program.get_memory(), program.get_image_base()) else {
            return;
        };
        let Ok(mut addr) = image_base.add(self.start_of_data_dirs) else {
            return;
        };
        let get_int = |addr: &Address| -> Option<i32> {
            let mut buf = [0u8; 4];
            if memory.get_bytes(addr, &mut buf) != 4 {
                return None;
            }
            Some(i32::from_le_bytes(buf))
        };
        for i in 0..self.number_of_rva_and_sizes.max(0) as usize {
            let Some(virtual_address) = get_int(&addr) else {
                Msg::error("OptionalHeader", &"Problem validating data directories");
                return;
            };
            let Ok(next) = addr.add(4) else { return };
            addr = next;
            let Some(size) = get_int(&addr) else {
                Msg::error("OptionalHeader", &"Problem validating data directories");
                return;
            };
            let Ok(next) = addr.add(4) else { return };
            addr = next;

            if let Some(Some(dir)) = self.data_directory.get_mut(i) {
                if dir.has_parsed_correctly() {
                    if dir.get_virtual_address() != virtual_address {
                        Msg::warn(
                            "OptionalHeader",
                            &format!(
                                "Correcting dataDirectory[{i}] va:{:x}->{virtual_address:x}",
                                dir.get_virtual_address()
                            ),
                        );
                        dir.set_virtual_address(virtual_address);
                    }
                    if dir.get_size() != size {
                        Msg::warn(
                            "OptionalHeader",
                            &format!("Correcting dataDirectory[{i}] sz:{:x}->{size:x}", dir.get_size()),
                        );
                        dir.set_size(size);
                    }
                }
            }
        }
    }

    /// Port of `isCLI()`: whether the COM-descriptor directory is a .NET IL-only image with no
    /// managed native header. The reader's position is restored.
    pub fn is_cli(&self, nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<bool> {
        let orig_pointer_index = reader.get_pointer_index();
        reader.set_pointer_index(
            (self.start_of_data_dirs
                + (data_directory::IMAGE_SIZEOF_IMAGE_DIRECTORY_ENTRY as i64
                    * IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR as i64)) as u64,
        );
        let com = COMDescriptorDataDirectory::new(nt, reader);
        reader.set_pointer_index(orig_pointer_index);
        let com = com?;
        let Some(cor20) = com.get_header() else {
            return Ok(false);
        };
        let il_only = (cor20.get_flags() & ImageCor20Flags::COMIMAGE_FLAGS_ILONLY)
            == ImageCor20Flags::COMIMAGE_FLAGS_ILONLY;
        Ok(il_only && cor20.get_managed_native_header().get_virtual_address() == 0)
    }

    /// Port of the private `getName()`: the structure name used by `toDataType()`.
    fn get_name(&self) -> String {
        format!("IMAGE_OPTIONAL_HEADER{}", if self.is64bit() { "64" } else { "32" })
    }
}

impl StructConverter for OptionalHeader {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut dd = tb::new_struct(data_directory::TITLE);
        tb::add(&mut dd, tb::ibo32(), "VirtualAddress", None)?;
        tb::add(&mut dd, tb::dword(), "Size", None)?;
        let dd = tb::finish_struct(dd)?;
        let dd_length = dd.get_length();

        let mut s = tb::new_struct(&self.get_name());
        tb::add(&mut s, tb::word(), "Magic", None)?;
        tb::add(&mut s, tb::byte(), "MajorLinkerVersion", None)?;
        tb::add(&mut s, tb::byte(), "MinorLinkerVersion", None)?;
        tb::add(&mut s, tb::dword(), "SizeOfCode", None)?;
        tb::add(&mut s, tb::dword(), "SizeOfInitializedData", None)?;
        tb::add(&mut s, tb::dword(), "SizeOfUninitializedData", None)?;
        tb::add(&mut s, tb::ibo32(), "AddressOfEntryPoint", None)?;
        tb::add(&mut s, tb::ibo32(), "BaseOfCode", None)?;
        if self.is64bit() {
            // BaseOfData does not exist in 64 bit
            tb::add(&mut s, tb::pointer64()?, "ImageBase", None)?;
        } else {
            tb::add(&mut s, tb::ibo32(), "BaseOfData", None)?;
            tb::add(&mut s, tb::pointer32()?, "ImageBase", None)?;
        }
        tb::add(&mut s, tb::dword(), "SectionAlignment", None)?;
        tb::add(&mut s, tb::dword(), "FileAlignment", None)?;
        tb::add(&mut s, tb::word(), "MajorOperatingSystemVersion", None)?;
        tb::add(&mut s, tb::word(), "MinorOperatingSystemVersion", None)?;
        tb::add(&mut s, tb::word(), "MajorImageVersion", None)?;
        tb::add(&mut s, tb::word(), "MinorImageVersion", None)?;
        tb::add(&mut s, tb::word(), "MajorSubsystemVersion", None)?;
        tb::add(&mut s, tb::word(), "MinorSubsystemVersion", None)?;
        tb::add(&mut s, tb::dword(), "Win32VersionValue", None)?;
        tb::add(&mut s, tb::dword(), "SizeOfImage", None)?;
        tb::add(&mut s, tb::dword(), "SizeOfHeaders", None)?;
        tb::add(&mut s, tb::dword(), "CheckSum", None)?;
        tb::add(&mut s, tb::word(), "Subsystem", None)?;
        tb::add(&mut s, tb::word(), "DllCharacteristics", None)?;
        if self.is64bit() {
            tb::add(&mut s, tb::qword(), "SizeOfStackReserve", None)?;
            tb::add(&mut s, tb::qword(), "SizeOfStackCommit", None)?;
            tb::add(&mut s, tb::qword(), "SizeOfHeapReserve", None)?;
            tb::add(&mut s, tb::qword(), "SizeOfHeapCommit", None)?;
        } else {
            tb::add(&mut s, tb::dword(), "SizeOfStackReserve", None)?;
            tb::add(&mut s, tb::dword(), "SizeOfStackCommit", None)?;
            tb::add(&mut s, tb::dword(), "SizeOfHeapReserve", None)?;
            tb::add(&mut s, tb::dword(), "SizeOfHeapCommit", None)?;
        }
        tb::add(&mut s, tb::dword(), "LoaderFlags", None)?;
        tb::add(&mut s, tb::dword(), "NumberOfRvaAndSizes", None)?;
        let array = ArrayDataType::with_element_length(dd, self.number_of_rva_and_sizes, dd_length)
            .map_err(tb::invalid)?;
        tb::add(&mut s, Box::new(array), "DataDirectory", None)?;
        tb::finish_struct(s)
    }
}
