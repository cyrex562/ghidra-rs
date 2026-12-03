//! Port of `ghidra.app.util.bin.format.dwarf.DWARFIndirectTable`: a grouping of indirect table
//! headers that specify how to look up a certain type of item (per compilation unit), such as the
//! targets of `DW_FORM_addrx` or `DW_FORM_strx` values.
//!
//! # Rust shape
//!
//! Java's headers share the abstract base class `DWARFIndirectTableHeader`; its four subclasses
//! (address list, location list, range list, string offsets) are a closed set that a table of
//! one kind holds, so they are the variants of [`IndirectTableHeader`]. The table owns the
//! section's bytes (an [`Arc`]) instead of a `BinaryReader`, which is not `Send`: a reader over
//! them is made for each lookup, which only shares the bytes.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::dwarf::dwarf_address_list_header::DWARFAddressListHeader;
use crate::format::dwarf::dwarf_location_list_header::DWARFLocationListHeader;
use crate::format::dwarf::dwarf_range_list_header::DWARFRangeListHeader;
use crate::format::dwarf::dwarf_string_offset_table_header::DWARFStringOffsetTableHeader;
use crate::format::seam_stubs::DWARFCompilationUnit;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// One of the table headers a [`DWARFIndirectTable`] holds.
#[derive(Debug, Clone, Copy)]
pub enum IndirectTableHeader {
    /// A `.debug_addr` header.
    Address(DWARFAddressListHeader),
    /// A `.debug_loclists` header.
    Location(DWARFLocationListHeader),
    /// A `.debug_rnglists` header.
    Range(DWARFRangeListHeader),
    /// A `.debug_str_offsets` header.
    StringOffsets(DWARFStringOffsetTableHeader),
}

impl IndirectTableHeader {
    /// `getFirstElementOffset()`.
    pub fn get_first_element_offset(&self) -> u64 {
        match self {
            IndirectTableHeader::Address(h) => h.get_first_element_offset(),
            IndirectTableHeader::Location(h) => h.get_first_element_offset(),
            IndirectTableHeader::Range(h) => h.get_first_element_offset(),
            IndirectTableHeader::StringOffsets(h) => h.get_first_element_offset(),
        }
    }

    /// `getOffset(int, long, BinaryReader)`: `index` is relative to `base_offset`.
    pub fn get_offset(&self, index: i32, base_offset: u64, reader: &BinaryReader) -> io::Result<i64> {
        match self {
            IndirectTableHeader::Address(h) => h.get_offset(index, base_offset, reader),
            IndirectTableHeader::Location(h) => h.get_offset(index, base_offset, reader).map(|v| v as i64),
            IndirectTableHeader::Range(h) => h.get_offset(index, base_offset, reader),
            IndirectTableHeader::StringOffsets(h) => h.get_offset(index, base_offset, reader),
        }
    }
}

/// A set of indirect table headers over one section. See the module docs.
pub struct DWARFIndirectTable {
    section: Option<Arc<[u8]>>,
    little_endian: bool,
    lookup_map: BTreeMap<u64, IndirectTableHeader>,
    base_offset_func: fn(&dyn DWARFCompilationUnit) -> u64,
}

impl DWARFIndirectTable {
    /// `DWARFIndirectTable(BinaryReader, Function<DWARFCompilationUnit, Long>)`: `section` is the
    /// section holding the headers, if the program has it; `base_offset_func` returns the base
    /// offset value for a compilation unit.
    pub fn new(
        section: Option<Arc<[u8]>>,
        little_endian: bool,
        base_offset_func: fn(&dyn DWARFCompilationUnit) -> u64,
    ) -> Self {
        DWARFIndirectTable { section, little_endian, lookup_map: BTreeMap::new(), base_offset_func }
    }

    fn reader(&self) -> Option<BinaryReader> {
        self.section.as_ref().map(|bytes| BinaryReader::from_bytes(Arc::clone(bytes), self.little_endian))
    }

    /// Populates this instance with all the headers `header_reader` can read from the section.
    ///
    /// # Errors
    /// [`CancelledException`] wrapped in the error's source if cancelled; otherwise any error
    /// reading a header.
    pub fn bootstrap(
        &mut self,
        msg: &str,
        header_reader: impl Fn(&mut BinaryReader) -> io::Result<Option<IndirectTableHeader>>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), BootstrapError> {
        let Some(mut reader) = self.reader() else { return Ok(()) };
        reader.set_pointer_index(0);
        monitor.initialize(reader.length()? as i64);
        monitor.set_message(msg);
        while reader.has_next() {
            monitor.check_cancelled().map_err(BootstrapError::Cancelled)?;
            monitor.set_progress(reader.get_pointer_index() as i64);
            monitor.set_message(&format!("{msg} #{}", self.lookup_map.len()));
            if let Some(header) = header_reader(&mut reader)? {
                self.lookup_map.insert(header.get_first_element_offset(), header);
            }
        }
        Ok(())
    }

    /// `getOffset(int, DWARFCompilationUnit)`: the offset of an item, from its index in the
    /// header the compilation unit's base offset selects.
    ///
    /// # Errors
    /// An error if there is no header for the unit's base, or for an index outside the header.
    pub fn get_offset(&self, index: i32, cu: &dyn DWARFCompilationUnit) -> io::Result<i64> {
        // offset to/into an indirect table, from which the index applies. Some table types (addr,
        // string) allow the base to point anywhere in a table, others (loclist, rangelist) specify
        // that the base must be the first element of one of the tables (the release)
        let base = (self.base_offset_func)(cu);
        // the header containing the base offset: the last one starting at or before it
        let header = self.lookup_map.range(..=base).next_back().map(|(_, h)| h).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid base {base} for compUnit {:x}", cu.get_start_offset()),
            )
        })?;
        let reader = self
            .reader()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "indirect table has no section"))?;
        header.get_offset(index, base, &reader)
    }

    /// `clear()`.
    pub fn clear(&mut self) {
        self.lookup_map.clear();
        self.section = None;
    }
}

/// Why [`DWARFIndirectTable::bootstrap`] stopped.
#[derive(Debug)]
pub enum BootstrapError {
    /// The monitor was cancelled.
    Cancelled(CancelledException),
    /// A header could not be read.
    Io(io::Error),
}

impl From<io::Error> for BootstrapError {
    fn from(error: io::Error) -> Self {
        BootstrapError::Io(error)
    }
}

impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootstrapError::Cancelled(_) => f.write_str("cancelled"),
            BootstrapError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BootstrapError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::task::DummyMonitor;

    struct Cu {
        base: u64,
    }

    impl DWARFCompilationUnit for Cu {
        fn get_dwarf_version(&self) -> i16 {
            5
        }
        fn get_addr_table_base(&self) -> u64 {
            self.base
        }
    }

    /// One v5 address table with three 8-byte addresses.
    fn address_section() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&5u16.to_le_bytes());
        body.push(8); // address size
        body.push(0); // segment selector size
        for addr in [0x401000u64, 0x401100, 0x401200] {
            body.extend_from_slice(&addr.to_le_bytes());
        }
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&body);
        bytes
    }

    #[test]
    fn a_compilation_units_base_selects_the_header_its_indexes_are_looked_up_in() {
        let section: Arc<[u8]> = address_section().into();
        let mut table =
            DWARFIndirectTable::new(Some(section), true, |cu| cu.get_addr_table_base());
        table
            .bootstrap(
                "addresses",
                |reader| Ok(DWARFAddressListHeader::read(reader, 4)?.map(IndirectTableHeader::Address)),
                &DummyMonitor,
            )
            .unwrap();
        // the first element sits after the 4 byte length, the version and the two size bytes
        let cu = Cu { base: 8 };
        assert_eq!(table.get_offset(0, &cu).unwrap(), 0x401000);
        assert_eq!(table.get_offset(2, &cu).unwrap(), 0x401200);
        assert!(table.get_offset(3, &cu).is_err());
        let wrong = Cu { base: 0 };
        assert!(table.get_offset(0, &wrong).unwrap_err().to_string().contains("Invalid base 0"));
        table.clear();
        assert!(table.get_offset(0, &cu).is_err());
    }

    #[test]
    fn a_base_inside_an_address_table_offsets_the_index_as_in_the_release() {
        let section: Arc<[u8]> = address_section().into();
        let mut table = DWARFIndirectTable::new(Some(section), true, |cu| cu.get_addr_table_base());
        table
            .bootstrap(
                "addresses",
                |reader| Ok(DWARFAddressListHeader::read(reader, 4)?.map(IndirectTableHeader::Address)),
                &DummyMonitor,
            )
            .unwrap();
        // the second element (8 bytes past the first at 8) is index 0 of that base
        let cu = Cu { base: 16 };
        assert_eq!(table.get_offset(0, &cu).unwrap(), 0x401100);
        assert_eq!(table.get_offset(1, &cu).unwrap(), 0x401200);
        assert!(table.get_offset(2, &cu).is_err(), "past the end of the table");
    }

    #[test]
    fn a_table_with_no_section_has_nothing_to_bootstrap() {
        let mut table = DWARFIndirectTable::new(None, true, |cu| cu.get_addr_table_base());
        table.bootstrap("none", |_| Ok(None), &DummyMonitor).unwrap();
        assert!(table.get_offset(0, &Cu { base: 8 }).is_err());
    }
}
