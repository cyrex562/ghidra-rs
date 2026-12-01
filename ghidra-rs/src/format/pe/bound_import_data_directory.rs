//! Port of `ghidra.app.util.bin.format.pe.BoundImportDataDirectory`.
//!
//! The bound-import directory's `VirtualAddress` is a *file offset* (Java overrides
//! `rvaToPointer()` accordingly), and names inside it are relative to the directory start.
//!
//! [`markup`](BoundImportDataDirectory::markup) lays the descriptors and the module-name strings
//! down as listing data (not the directory bookmark, which `Program` cannot set); **PE writing is
//! not ported** (`writeBytes`, `updatePointers`).

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::bound_import_descriptor::{BoundImportDescriptor, IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR};
use crate::format::pe::bound_import_forwarder_ref::IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::nt_header::NTHeader;
use crate::util::msg::Msg;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT";

/// Port of `ghidra.app.util.bin.format.pe.BoundImportDataDirectory`.
#[derive(Debug, Clone)]
pub struct BoundImportDataDirectory {
    base: DataDirectoryBase,
    descriptors: Vec<BoundImportDescriptor>,
    /// `nameHash`: module name to its offset inside the directory, in insertion order.
    name_hash: Vec<(String, i16)>,
}

directory_accessors!(BoundImportDataDirectory, NAME);

impl BoundImportDataDirectory {
    /// Port of `BoundImportDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = BoundImportDataDirectory { base, descriptors: Vec::new(), name_hash: Vec::new() };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(reader)?;
        }
        Ok(directory)
    }

    /// Port of `getBoundImportDescriptors()`.
    pub fn get_bound_import_descriptors(&self) -> &[BoundImportDescriptor] {
        &self.descriptors
    }

    /// Port of `BoundImportDataDirectory.parse()`.
    pub fn parse(&mut self, reader: &BinaryReader) -> io::Result<bool> {
        self.name_hash = Vec::new();

        let rva = self.base.virtual_address;
        let mut ptr = self.base.virtual_address;
        if rva <= 0 {
            if rva < 0 {
                Msg::error("BoundImportDataDirectory", &format!("Invalid RVA {rva}"));
            }
            return Ok(false);
        }

        let mut descriptors_list = Vec::new();
        loop {
            if ptr < 0 {
                Msg::error("BoundImportDataDirectory", &format!("Invalid file index {ptr}"));
                break;
            }
            let bid = BoundImportDescriptor::read(reader, ptr as u64, rva as i64)?;
            if bid.get_time_date_stamp() == 0 {
                break;
            }
            if bid.get_number_of_module_forwarder_refs() < 0 {
                break;
            }
            let forwarders = bid.get_number_of_module_forwarder_refs() as i32;
            descriptors_list.push(bid);
            ptr = ptr.wrapping_add(IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR);
            ptr = ptr.wrapping_add(forwarders.wrapping_mul(IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF));
        }

        self.descriptors = descriptors_list;
        self.build_name_hash();
        Ok(true)
    }

    /// Port of the overridden `rvaToPointer()`: the `VirtualAddress` already is a file offset.
    pub fn rva_to_pointer(&self) -> i32 {
        self.base.virtual_address
    }

    /// Port of `addDescriptor(BoundImportDescriptor)`.
    pub fn add_descriptor(&mut self, bid: BoundImportDescriptor) {
        self.base.size += IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR;
        self.base.size +=
            bid.get_number_of_module_forwarder_refs() as i32 * IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF;
        self.base.size += bid.get_module_name().map_or(0, |n| n.len() as i32) + 1;
        self.descriptors.push(bid);
        self.build_name_hash();
    }

    /// The module-name table built by the last `parse`/`add_descriptor`: each distinct module
    /// name and its offset inside the directory, in first-seen order.
    pub fn get_name_offsets(&self) -> &[(String, i16)] {
        &self.name_hash
    }

    fn lookup(&self, name: &str) -> Option<i16> {
        self.name_hash.iter().find(|(n, _)| n == name).map(|(_, off)| *off)
    }

    /// Port of `buildNameHash()`: assigns each distinct module name an offset after the
    /// descriptor/forwarder records, rewriting each descriptor's and forwarder's
    /// `OffsetModuleName` to match.
    fn build_name_hash(&mut self) {
        self.name_hash.clear();

        let mut pos: i32 =
            (self.descriptors.len() as i32 + 1) * IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR;
        for descriptor in &self.descriptors {
            pos += descriptor.get_number_of_module_forwarder_refs() as i32
                * IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF;
        }

        for i in 0..self.descriptors.len() {
            let module_name = self.descriptors[i].get_module_name().map(str::to_string);
            let existing = module_name.as_deref().and_then(|n| self.lookup(n));
            if let Some(offset) = existing {
                self.descriptors[i].set_offset_module_name(offset);
            } else if let Some(name) = module_name.as_deref() {
                if !name.is_empty() {
                    self.name_hash.push((name.to_string(), pos as i16));
                    self.descriptors[i].set_offset_module_name(pos as i16);
                    pos += name.len() as i32 + 1;
                }
            }

            let forwarders = self.descriptors[i].get_number_of_module_forwarder_refs().max(0) as usize;
            for j in 0..forwarders {
                let Some(forwarder_name) = self.descriptors[i]
                    .get_bound_import_forwarder_ref(j)
                    .map(|f| f.get_module_name().map(str::to_string))
                else {
                    continue;
                };
                let existing = forwarder_name.as_deref().and_then(|n| self.lookup(n));
                if let Some(offset) = existing {
                    if let Some(f) = self.descriptors[i].get_bound_import_forwarder_ref_mut(j) {
                        f.set_offset_module_name(offset);
                    }
                } else if let Some(name) = forwarder_name.as_deref() {
                    if !name.is_empty() {
                        self.name_hash.push((name.to_string(), pos as i16));
                        if let Some(f) = self.descriptors[i].get_bound_import_forwarder_ref_mut(j) {
                            f.set_offset_module_name(pos as i16);
                        }
                        pos += name.len() as i32 + 1;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory at file offset 0x10 with two descriptors (one with a forwarder).
    fn directory_bytes() -> Vec<u8> {
        let mut b = vec![0u8; 0x10];
        let base = 0x10;
        // descriptor 0: stamp, name offset 0x20, 1 forwarder
        b.extend_from_slice(&0x1111i32.to_le_bytes());
        b.extend_from_slice(&0x20i16.to_le_bytes());
        b.extend_from_slice(&1i16.to_le_bytes());
        // forwarder: stamp, name offset 0x26, reserved
        b.extend_from_slice(&0x2222i32.to_le_bytes());
        b.extend_from_slice(&0x26i16.to_le_bytes());
        b.extend_from_slice(&0i16.to_le_bytes());
        // descriptor 1: stamp, name offset 0x20 (shared), 0 forwarders
        b.extend_from_slice(&0x3333i32.to_le_bytes());
        b.extend_from_slice(&0x20i16.to_le_bytes());
        b.extend_from_slice(&0i16.to_le_bytes());
        // terminator
        b.extend_from_slice(&[0u8; 8]);
        assert_eq!(b.len() - base, 0x20);
        b.extend_from_slice(b"A.dll\0"); // at base + 0x20
        b.extend_from_slice(b"B.dll\0"); // at base + 0x26
        b
    }

    fn directory(va: i32, size: i32) -> BoundImportDataDirectory {
        BoundImportDataDirectory {
            base: DataDirectoryBase { virtual_address: va, size, has_parsed: false },
            descriptors: Vec::new(),
            name_hash: Vec::new(),
        }
    }

    #[test]
    fn parses_descriptors_forwarders_and_names() {
        let reader = BinaryReader::from_bytes(directory_bytes(), true);
        let mut d = directory(0x10, 0x30);
        assert!(d.parse(&reader).unwrap());
        let ds = d.get_bound_import_descriptors();
        assert_eq!(ds.len(), 2);
        assert_eq!(ds[0].get_module_name(), Some("A.dll"));
        assert_eq!(ds[0].get_time_date_stamp(), 0x1111);
        assert_eq!(ds[0].get_number_of_module_forwarder_refs(), 1);
        let f = ds[0].get_bound_import_forwarder_ref(0).unwrap();
        assert_eq!(f.get_module_name(), Some("B.dll"));
        assert_eq!(f.get_time_date_stamp(), 0x2222);
        assert_eq!(ds[1].get_module_name(), Some("A.dll"));
        assert!(ds[1].get_bound_import_forwarder_ref(0).is_none());
    }

    #[test]
    fn name_table_deduplicates_and_reassigns_offsets() {
        let reader = BinaryReader::from_bytes(directory_bytes(), true);
        let mut d = directory(0x10, 0x30);
        d.parse(&reader).unwrap();
        // (2 descriptors + terminator) * 8 + one forwarder * 8 = 32 = 0x20 .
        assert_eq!(d.get_name_offsets(), &[("A.dll".to_string(), 0x20), ("B.dll".to_string(), 0x26)]);
        assert_eq!(d.get_bound_import_descriptors()[1].get_offset_module_name(), 0x20);
        assert_eq!(
            d.get_bound_import_descriptors()[0].get_bound_import_forwarder_ref(0).unwrap().get_offset_module_name(),
            0x26
        );
    }

    #[test]
    fn non_positive_address_is_not_parsed() {
        let reader = BinaryReader::from_bytes(directory_bytes(), true);
        assert!(!directory(0, 0).parse(&reader).unwrap());
        assert!(!directory(-4, 0).parse(&reader).unwrap());
    }

    #[test]
    fn running_off_the_end_without_a_terminator_is_an_io_error() {
        let mut b = directory_bytes();
        b.truncate(0x10 + 0x18);
        let reader = BinaryReader::from_bytes(b, true);
        assert!(directory(0x10, 0x30).parse(&reader).is_err());
    }

    #[test]
    fn add_descriptor_grows_the_size_and_names() {
        let mut d = directory(0x10, 0);
        d.add_descriptor(BoundImportDescriptor::with_name("KERNEL32.dll", 5));
        assert_eq!(d.get_size(), 8 + 13);
        assert_eq!(d.get_name_offsets().len(), 1);
        assert_eq!(d.get_bound_import_descriptors()[0].get_offset_module_name(), 16);
        assert_eq!(d.rva_to_pointer(), 0x10);
    }
}

impl BoundImportDataDirectory {
    /// Port of `BoundImportDataDirectory.markup(...)`: each descriptor, its module name, and the
    /// terminating empty descriptor.
    pub fn markup(
        &self,
        program: &dyn crate::program::model::listing::program::Program,
        is_binary: bool,
        monitor: &dyn crate::util::task::TaskMonitor,
        log: &crate::app::util::importer::message_log::MessageLog,
        nt: &NTHeader,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::app::util::bin::struct_converter::StructConverter;
        use crate::format::pe::pe_utils;
        use crate::program::model::address::Address;
        use std::sync::Arc;

        monitor.set_message(&format!("{}: bound import(s)...", crate::program::model::listing::program::Program::get_name(program)));
        let Some(mut addr) = pe_utils::get_markup_address(program, is_binary, nt, self.base.virtual_address) else {
            return Ok(());
        };
        if !program.get_memory().is_some_and(|m| m.contains(&addr)) {
            return Ok(());
        }
        let Some(space) = pe_utils::default_space(program) else { return Ok(()) };
        for descriptor in &self.descriptors {
            if monitor.is_cancelled() {
                return Ok(());
            }
            let data_type = descriptor.to_data_type()?;
            let length = i64::from(data_type.get_length());
            pe_utils::create_data(program, &addr, Arc::from(data_type), log);
            addr = addr.add_wrap(length);

            let name_ptr = i64::from(descriptor.get_offset_module_name()) + i64::from(self.base.virtual_address);
            let name_address = Address::new(space.clone(), self.base.va(nt, name_ptr, is_binary));
            pe_utils::create_terminated_string(program, &name_address, log);
        }
        let terminator = BoundImportDescriptor::new();
        pe_utils::create_data(program, &addr, Arc::from(terminator.to_data_type()?), log);
        Ok(())
    }
}
