//! Port of `ghidra.app.util.bin.format.dwarf.DIEContainer`: access to a set of DIE records and
//! their associated string tables, line tables, range and location lists, and indirect lookup
//! tables.
//!
//! # Rust shape
//!
//! * The class is the state behind the [`DIEContainer`](crate::format::seam_stubs::DIEContainer)
//!   trait the already-ported DWARF classes read a container through (they sit on a dependency
//!   cycle with it); the struct implements that trait.
//! * Java reads each DIE lazily and keeps them in weak caches, handing out fresh references.
//!   Here the indexing pass keeps every DIE in a `Vec`, which the container owns for as long as
//!   it lives, so the DIEs, aggregates and compilation units can be borrowed from it. The
//!   container and the compilation units refer to each other (each unit holds the container its
//!   DIEs live in): a container that has indexed its DIEs is therefore never freed. See
//!   [`DIEContainer::close`], which releases what can be released.
//! * Java holds `BinaryReader`s over the sections; those are not `Send`, so the container holds
//!   the sections' bytes and makes a reader over them wherever one is needed.
//! * The container asks its program for the few facts it needs (the default int size, the import
//!   summary); it reaches it through a [`Weak`] handle, as the program owns the container.
//!
//! # Not ported
//!
//! `dumpDIEs`, `getMacroHeader` (`.debug_macro` is not read) and the `DIEIterator`s over raw DIEs
//! (the aggregate iterator, [`DIEContainer::all_aggregates`], is what callers use).

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::dwarf::attribs::dwarf_attribute_id::DWARFAttributeId;
use crate::format::dwarf::attribs::dwarf_form::DWARFForm;
use crate::format::dwarf::debug_info_entry::DebugInfoEntry;
use crate::format::dwarf::die_aggregate::DIEAggregate;
use crate::format::dwarf::dwarf_abbreviation::DWARFAbbreviation;
use crate::format::dwarf::dwarf_address_list_header::DWARFAddressListHeader;
use crate::format::dwarf::dwarf_compilation_unit::DWARFCompilationUnit;
use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_indirect_table::{BootstrapError, DWARFIndirectTable, IndirectTableHeader};
use crate::format::dwarf::dwarf_location_list::DWARFLocationList;
use crate::format::dwarf::dwarf_location_list_header::DWARFLocationListHeader;
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::dwarf_range_list::DWARFRangeList;
use crate::format::dwarf::dwarf_range_list_header::DWARFRangeListHeader;
use crate::format::dwarf::dwarf_string_offset_table_header::DWARFStringOffsetTableHeader;
use crate::format::dwarf::dwarf_tag::DWARFTag;
use crate::format::dwarf::dwarf_unit_header::DWARFUnitHeader;
use crate::format::dwarf::line::dwarf_line::DWARFLine;
use crate::format::dwarf::sectionprovider::dwarf_section_id::DWARFSectionId;
use crate::format::dwarf::sectionprovider::dwarf_section_provider::DWARFSectionProvider;
use crate::format::dwarf::string_table::{StringTable, StringTableCharset};
use crate::format::seam_stubs::{
    DIEContainer as DIEContainerApi, DWARFBlobAttribute, DWARFCompilationUnit as DWARFCompilationUnitApi,
    DWARFNumericAttribute, DWARFProgram as DWARFProgramApi,
};
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// The attributes that point a DIE at the DIE whose definition it completes.
const REF_ATTRS: [DWARFAttributeId; 2] = [DWARFAttributeId::DwAtAbstractOrigin, DWARFAttributeId::DwAtSpecification];

/// Why indexing the DIEs failed.
#[derive(Debug)]
pub enum IndexError {
    /// The monitor was cancelled.
    Cancelled(CancelledException),
    /// The DWARF data is invalid or could not be read.
    Dwarf(io::Error),
}

impl From<io::Error> for IndexError {
    fn from(error: io::Error) -> Self {
        IndexError::Dwarf(error)
    }
}

impl From<BootstrapError> for IndexError {
    fn from(error: BootstrapError) -> Self {
        match error {
            BootstrapError::Cancelled(c) => IndexError::Cancelled(c),
            BootstrapError::Io(e) => IndexError::Dwarf(e),
        }
    }
}

impl std::fmt::Display for IndexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IndexError::Cancelled(_) => f.write_str("cancelled"),
            IndexError::Dwarf(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for IndexError {}

fn dwarf_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, DWARFException::with_message(message))
}

/// The bytes of each DWARF section the program has.
#[derive(Default)]
pub struct DwarfSections {
    sections: HashMap<DWARFSectionId, Arc<[u8]>>,
}

impl DwarfSections {
    /// Fetches every section the container reads from `provider`; a section it does not have is
    /// absent.
    ///
    /// # Errors
    /// An error other than "not found" reading a section.
    pub fn read_from(provider: &dyn DWARFSectionProvider, monitor: &dyn TaskMonitor) -> io::Result<DwarfSections> {
        let mut sections = HashMap::new();
        for id in [
            DWARFSectionId::DebugInfo,
            DWARFSectionId::DebugAbbrev,
            DWARFSectionId::DebugLoc,
            DWARFSectionId::DebugLoclists,
            DWARFSectionId::DebugRanges,
            DWARFSectionId::DebugRnglists,
            DWARFSectionId::DebugLine,
            DWARFSectionId::DebugAddr,
            DWARFSectionId::DebugStrOffsets,
            DWARFSectionId::DebugMacro,
            DWARFSectionId::DebugStr,
            DWARFSectionId::DebugLineStr,
        ] {
            match provider.get_section_as_byte_provider(id.section_name(), monitor) {
                Ok(mut store) => {
                    let length = store.length()? as usize;
                    let bytes = store.read_bytes(0, length)?;
                    sections.insert(id, Arc::from(bytes));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(DwarfSections { sections })
    }

    /// Sections built from bytes already in hand.
    pub fn from_bytes(sections: impl IntoIterator<Item = (DWARFSectionId, Vec<u8>)>) -> DwarfSections {
        DwarfSections { sections: sections.into_iter().map(|(id, bytes)| (id, Arc::from(bytes))).collect() }
    }

    fn get(&self, id: DWARFSectionId) -> Option<Arc<[u8]>> {
        self.sections.get(&id).cloned()
    }
}

/// The DIEs of every compilation unit, indexed so they can be navigated.
struct DieIndex {
    /// The DIEs in `.debug_info` order, terminators excluded.
    dies: Vec<DebugInfoEntry>,
    /// Offset in the `.debug_info` stream of each DIE.
    die_offsets: Vec<u64>,
    /// Index of each DIE's next sibling.
    sibling_indexes: Vec<i32>,
    /// Index of each DIE's parent, or -1 for a root.
    parent_indexes: Vec<i32>,
    /// Whether each DIE is the target of another DIE's `DW_AT_abstract_origin` /
    /// `DW_AT_specification` (so not the head of an aggregate).
    index_has_ref: Vec<bool>,
    total_aggregate_count: usize,
}

struct IndirectTables {
    address: DWARFIndirectTable,
    location: DWARFIndirectTable,
    range: DWARFIndirectTable,
    strings_offset: DWARFIndirectTable,
}

/// Provides access to a set of DIE records (and associated bits and bobs). See the module docs.
pub struct DIEContainer {
    dprog: Weak<DWARFProgram>,
    little_endian: bool,
    default_int_size: i32,
    charset: StringTableCharset,
    sections: OnceLock<DwarfSections>,
    abbreviation_cache: Mutex<HashMap<u64, HashMap<i32, Arc<DWARFAbbreviation>>>>,
    tables: OnceLock<IndirectTables>,
    comp_units: OnceLock<Vec<Arc<DWARFCompilationUnit>>>,
    index: OnceLock<DieIndex>,
    /// DIE offset to the offsets of the aggregates that refer to it through `DW_AT_type`.
    type_referers: OnceLock<HashMap<u64, Vec<u64>>>,
    string_cache: Mutex<HashMap<(DWARFSectionId, u64), String>>,
    line_cache: Mutex<HashMap<u64, DWARFLine>>,
}

impl DIEContainer {
    /// `DIEContainer(DWARFProgram)`: a container with nothing read yet. `default_int_size` is
    /// the program's `getDefaultIntSize()`.
    pub fn new(
        dprog: Weak<DWARFProgram>,
        little_endian: bool,
        default_int_size: i32,
        charset: StringTableCharset,
    ) -> Arc<DIEContainer> {
        Arc::new(DIEContainer {
            dprog,
            little_endian,
            default_int_size,
            charset,
            sections: OnceLock::new(),
            abbreviation_cache: Mutex::new(HashMap::new()),
            tables: OnceLock::new(),
            comp_units: OnceLock::new(),
            index: OnceLock::new(),
            type_referers: OnceLock::new(),
            string_cache: Mutex::new(HashMap::new()),
            line_cache: Mutex::new(HashMap::new()),
        })
    }

    /// `init(TaskMonitor)`: sets the container up with the sections it reads.
    ///
    /// # Errors
    /// If the container was initialized already, or lacks `.debug_info` or `.debug_abbrev`.
    pub fn init(&self, sections: DwarfSections) -> io::Result<()> {
        if sections.get(DWARFSectionId::DebugInfo).is_none() || sections.get(DWARFSectionId::DebugAbbrev).is_none() {
            return Err(dwarf_error("DWARF sections .debug_info and .debug_abbrev are required"));
        }
        self.sections
            .set(sections)
            .map_err(|_| dwarf_error("DIEContainer initialized twice"))
    }

    fn section(&self, id: DWARFSectionId) -> Option<Arc<[u8]>> {
        self.sections.get().and_then(|s| s.get(id))
    }

    fn reader_of(&self, id: DWARFSectionId) -> Option<BinaryReader> {
        self.section(id).map(|bytes| BinaryReader::from_bytes(bytes, self.little_endian))
    }

    /// Reads and indexes the DIE records found in the section (`indexData(TaskMonitor)`).
    ///
    /// # Errors
    /// [`IndexError::Cancelled`] if cancelled; otherwise invalid DWARF data.
    pub fn index_data(self: &Arc<Self>, monitor: &dyn TaskMonitor) -> Result<(), IndexError> {
        let sections = self.sections.get().ok_or_else(|| dwarf_error("DIEContainer not initialized"))?;
        let mut tables = IndirectTables {
            range: DWARFIndirectTable::new(sections.get(DWARFSectionId::DebugRnglists), self.little_endian, |cu| {
                cu.get_range_lists_base()
            }),
            address: DWARFIndirectTable::new(sections.get(DWARFSectionId::DebugAddr), self.little_endian, |cu| {
                cu.get_addr_table_base()
            }),
            strings_offset: DWARFIndirectTable::new(
                sections.get(DWARFSectionId::DebugStrOffsets),
                self.little_endian,
                |cu| cu.get_str_offsets_base(),
            ),
            location: DWARFIndirectTable::new(sections.get(DWARFSectionId::DebugLoclists), self.little_endian, |cu| {
                cu.get_loc_lists_base()
            }),
        };
        // the tables are bootstrapped before the units are read, which look values up in them
        let default_int_size = self.default_int_size;
        tables.range.bootstrap(
            "DWARF: Bootstrapping Range Lists",
            |reader| Ok(DWARFRangeListHeader::read(reader, default_int_size)?.map(IndirectTableHeader::Range)),
            monitor,
        )?;
        tables.location.bootstrap(
            "DWARF: Bootstrapping Location Lists",
            |reader| Ok(DWARFLocationListHeader::read(reader, default_int_size)?.map(IndirectTableHeader::Location)),
            monitor,
        )?;
        tables.address.bootstrap(
            "DWARF: Bootstrapping Address Lists",
            |reader| Ok(DWARFAddressListHeader::read(reader, default_int_size)?.map(IndirectTableHeader::Address)),
            monitor,
        )?;
        tables.strings_offset.bootstrap(
            "DWARF: Bootstrapping String Offset Lists",
            |reader| {
                Ok(DWARFStringOffsetTableHeader::read_v5(reader, default_int_size)?
                    .map(IndirectTableHeader::StringOffsets))
            },
            monitor,
        )?;
        self.tables.set(tables).map_err(|_| dwarf_error("DIEContainer indexed twice"))?;

        let comp_units = self.bootstrap_compilation_units(monitor)?;
        self.index_dies(comp_units, monitor)?;
        self.index_die_type_refs(monitor)?;

        if let Some(dprog) = self.dprog.upgrade() {
            let units: Vec<&dyn DWARFCompilationUnitApi> = self
                .comp_units
                .get()
                .map(|v| v.iter().map(|cu| cu.as_ref() as &dyn DWARFCompilationUnitApi).collect())
                .unwrap_or_default();
            dprog.get_import_summary().add_compunit_info(&units);
        }
        Ok(())
    }

    fn bootstrap_compilation_units(
        self: &Arc<Self>,
        monitor: &dyn TaskMonitor,
    ) -> Result<Vec<Arc<DWARFCompilationUnit>>, IndexError> {
        let mut debug_info = self.reader_of(DWARFSectionId::DebugInfo).ok_or_else(|| dwarf_error("no .debug_info"))?;
        let mut comp_units: Vec<Arc<DWARFCompilationUnit>> = Vec::new();
        let dprog = self.dprog.upgrade();
        monitor.initialize(debug_info.length()? as i64);
        monitor.set_message("DWARF: Bootstrapping Compilation Units");
        while debug_info.has_next() {
            monitor.check_cancelled().map_err(IndexError::Cancelled)?;
            monitor.set_progress(debug_info.get_pointer_index() as i64);
            let container: Arc<dyn DIEContainerApi> = Arc::clone(self) as Arc<dyn DIEContainerApi>;
            let Some(unit) = DWARFUnitHeader::read(container, &mut debug_info, comp_units.len() as i32)? else {
                break;
            };
            debug_info.set_pointer_index(unit.get_end_offset());
            if let Some(dprog) = &dprog {
                dprog.get_import_summary().add_dwarf_version(unit.get_dwarf_version() as i32);
            }
            comp_units.push(Arc::new(unit));
        }
        if let Some(dprog) = &dprog {
            dprog.get_import_summary().set_comp_unit_count(comp_units.len() as i32);
        }
        Ok(comp_units)
    }

    fn index_dies(&self, comp_units: Vec<Arc<DWARFCompilationUnit>>, monitor: &dyn TaskMonitor) -> Result<(), IndexError> {
        let mut debug_info = self.reader_of(DWARFSectionId::DebugInfo).ok_or_else(|| dwarf_error("no .debug_info"))?;
        let mut dies: Vec<DebugInfoEntry> = Vec::new();
        let mut die_offsets: Vec<u64> = Vec::new();
        let mut sibling_indexes: Vec<i32> = Vec::new();
        let mut parent_indexes: Vec<i32> = Vec::new();
        let mut aggr_targets: Vec<u64> = Vec::new();

        monitor.initialize(debug_info.length()? as i64);
        for cu in &comp_units {
            debug_info.set_pointer_index(cu.get_first_die_offset());
            monitor.set_message(&format!(
                "DWARF: Indexing records - Compilation Unit #{}/{}",
                cu.get_unit_number() + 1,
                comp_units.len()
            ));
            self.index_dies_for_cu(
                cu,
                &mut debug_info,
                &mut dies,
                &mut die_offsets,
                &mut parent_indexes,
                &mut sibling_indexes,
                &mut aggr_targets,
                monitor,
            )?;
        }

        // after this point, DIEAggregates are functional
        let mut index_has_ref = vec![false; dies.len()];
        for target in &aggr_targets {
            let die_index = die_offsets
                .binary_search(target)
                .map_err(|_| IndexError::Dwarf(dwarf_error(format!("Invalid DIE reference to 0x{target:x}"))))?;
            index_has_ref[die_index] = true;
        }
        let non_head_count = index_has_ref.iter().filter(|b| **b).count();
        let total_aggregate_count = dies.len() - non_head_count;
        if let Some(dprog) = self.dprog.upgrade() {
            dprog.get_import_summary().set_die_count(die_offsets.len() as i32);
        }

        self.comp_units.set(comp_units).map_err(|_| dwarf_error("DIEContainer indexed twice"))?;
        self.index
            .set(DieIndex { dies, die_offsets, sibling_indexes, parent_indexes, index_has_ref, total_aggregate_count })
            .map_err(|_| dwarf_error("DIEContainer indexed twice"))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn index_dies_for_cu(
        &self,
        cu: &Arc<DWARFCompilationUnit>,
        debug_info: &mut BinaryReader,
        dies: &mut Vec<DebugInfoEntry>,
        die_offsets: &mut Vec<u64>,
        parent_indexes: &mut Vec<i32>,
        sibling_indexes: &mut Vec<i32>,
        aggr_targets: &mut Vec<u64>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), IndexError> {
        let end_offset = cu.get_end_offset();
        let mut per_cu_die_count = 0;
        let mut parent_index: i32 = -1;
        let mut unexpected_terminator: i64 = -1;
        let cu_api: Arc<dyn DWARFCompilationUnitApi> = Arc::clone(cu) as Arc<dyn DWARFCompilationUnitApi>;

        while debug_info.get_pointer_index() < end_offset {
            let start_of_die = debug_info.get_pointer_index();
            monitor.set_progress(start_of_die as i64);
            monitor.check_cancelled().map_err(IndexError::Cancelled)?;

            let die_index = die_offsets.len() as i32;
            let die = match DebugInfoEntry::read(debug_info, Arc::clone(&cu_api), die_index) {
                Ok(die) => die,
                Err(error) => {
                    if error.get_ref().is_some_and(|inner| inner.is::<DWARFException>()) {
                        return Err(IndexError::Dwarf(error));
                    }
                    Msg::error(
                        "DIEContainer",
                        &format!(
                            "Failed to read DIE at offset 0x{start_of_die:x} in compunit {} (at 0x{:x}), skipping remainder of compilation unit: {error}",
                            cu.get_unit_number(),
                            cu.get_start_offset()
                        ),
                    );
                    debug_info.set_pointer_index(end_offset);
                    continue;
                }
            };

            if die.is_terminator() {
                if parent_index == -1 {
                    unexpected_terminator = start_of_die as i64;
                    continue;
                }
                parent_index = parent_indexes[parent_index as usize];
                continue;
            }
            if unexpected_terminator != -1 {
                // if we run into a non-terminator die after hitting a terminator, throw error
                return Err(IndexError::Dwarf(dwarf_error(format!(
                    "Unexpected terminator entry at 0x{unexpected_terminator:x}"
                ))));
            }
            if parent_index == -1 && per_cu_die_count != 0 {
                return Err(IndexError::Dwarf(dwarf_error(format!(
                    "Unexpected root level DIE at 0x{start_of_die:x}"
                ))));
            }

            die_offsets.push(start_of_die);
            parent_indexes.push(parent_index);
            sibling_indexes.push(die_index + 1);
            per_cu_die_count += 1;

            Self::update_sibling_indexes(sibling_indexes, parent_indexes, die_index);

            if die.get_abbreviation().is_some_and(|a| a.has_children()) {
                parent_index = die_index;
            }

            if die.get_offset() == cu.get_first_die_offset() {
                cu.init(&die)?;
            }

            let diea = DIEAggregate::create_single(&die);
            for attr_id in REF_ATTRS {
                if let Some(ref_attr) = diea.find_attribute(attr_id) {
                    if let Some(ref_val) = ref_attr.get_value_typed::<DWARFNumericAttribute>() {
                        let refd_offset =
                            Self::get_local_die_offset(ref_attr.get_attribute_form(), ref_val.get_unsigned_value(), cu.as_ref())?;
                        aggr_targets.push(refd_offset);
                    }
                }
            }
            drop(diea);
            dies.push(die);
        }
        Ok(())
    }

    fn update_sibling_indexes(sibling_indexes: &mut [i32], parent_indexes: &[i32], mut index: i32) {
        let x = sibling_indexes.len() as i32;
        while index != -1 {
            sibling_indexes[index as usize] = x;
            index = parent_indexes[index as usize];
        }
    }

    fn index_die_type_refs(&self, monitor: &dyn TaskMonitor) -> Result<(), IndexError> {
        let mut type_referers: HashMap<u64, Vec<u64>> = HashMap::new();
        monitor.initialize(self.get_total_aggregate_count() as i64);
        monitor.set_message("DWARF: Indexing Type References");
        for diea in self.all_aggregates() {
            monitor.increment_progress(1);
            if let Some(type_ref) = diea.get_type_ref() {
                type_referers.entry(type_ref.get_offset()).or_default().push(diea.get_offset());
            }
        }
        let _ = self.type_referers.set(type_referers);
        Ok(())
    }

    fn get_local_die_offset(form: DWARFForm, raw_offset: i64, cu: &DWARFCompilationUnit) -> io::Result<u64> {
        match form {
            DWARFForm::DwFormRef1
            | DWARFForm::DwFormRef2
            | DWARFForm::DwFormRef4
            | DWARFForm::DwFormRef8
            | DWARFForm::DwFormRefUdata => Ok((raw_offset as u64).wrapping_add(cu.get_start_offset())),
            DWARFForm::DwFormRefAddr => Ok(raw_offset as u64),
            DWARFForm::DwFormGnuRefAlt => Err(dwarf_error(format!("Unsupported DIE reference form: {}", form.name()))),
            _ => {
                Msg::warn("DIEContainer", &format!("Nontypical form {} used for reference", form.name()));
                Ok(raw_offset as u64)
            }
        }
    }

    /// Releases the memory the container can: the string caches and indirect tables' sections.
    /// The indexed DIEs and compilation units stay (see the module docs).
    pub fn close(&self) {
        self.string_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.line_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.abbreviation_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }

    fn die_index(&self) -> Option<&DieIndex> {
        self.index.get()
    }

    /// The compilation units, in section order.
    pub fn get_compilation_units(&self) -> &[Arc<DWARFCompilationUnit>] {
        self.comp_units.get().map_or(&[], |v| v.as_slice())
    }

    /// `getTotalAggregateCount()`: the number of aggregates in the whole container.
    pub fn get_total_aggregate_count(&self) -> usize {
        self.die_index().map_or(0, |i| i.total_aggregate_count)
    }

    /// `getDIEIndex(long)`: the index of the DIE at `die_offset`, -1 if there is none.
    fn get_die_index(&self, die_offset: u64) -> i32 {
        self.die_index()
            .and_then(|i| i.die_offsets.binary_search(&die_offset).ok())
            .map_or(-1, |i| i as i32)
    }

    /// `getDIEByIndex(int)`.
    pub fn get_die_by_index(&self, die_index: i32) -> Option<&DebugInfoEntry> {
        let index = self.die_index()?;
        usize::try_from(die_index).ok().and_then(|i| index.dies.get(i))
    }

    /// `getDIEByOffset(long)`: the DIE at the offset, `None` for an invalid offset.
    pub fn get_die_by_offset(&self, die_offset: u64) -> Option<&DebugInfoEntry> {
        self.get_die_by_index(self.get_die_index(die_offset))
    }

    /// `getAggregate(long)`: the aggregate that contains the DIE at the offset.
    pub fn get_aggregate_at(&self, die_offset: u64) -> Option<DIEAggregate<'_>> {
        self.get_die_by_offset(die_offset).map(|die| DIEAggregate::create_from_head(die))
    }

    /// `allAggregates()`: every aggregate in the container, in `.debug_info` order. (Aggregate
    /// heads only: the DIEs another DIE refers to as its origin or specification are part of that
    /// DIE's aggregate.)
    pub fn all_aggregates(&self) -> impl Iterator<Item = DIEAggregate<'_>> + '_ {
        let index = self.die_index();
        let count = index.map_or(0, |i| i.dies.len());
        (0..count).filter_map(move |i| {
            let index = index?;
            (!index.index_has_ref[i]).then(|| DIEAggregate::create_from_head(&index.dies[i]))
        })
    }

    /// `getTypeReferers(DIEAggregate, DWARFTag)`: the aggregates that refer to `target_diea`
    /// through a `DW_AT_type` attribute, among those with tag `tag`.
    pub fn get_type_referers(&self, target_diea: &DIEAggregate<'_>, tag: DWARFTag) -> Vec<DIEAggregate<'_>> {
        let Some(offsets) = self.type_referers.get().and_then(|m| m.get(&target_diea.get_offset())) else {
            return Vec::new();
        };
        offsets
            .iter()
            .filter_map(|offset| self.get_aggregate_at(*offset))
            .filter(|referer| referer.get_tag() == Some(tag))
            .collect()
    }

    /// `getParentIndex(int)`.
    fn get_parent_index(&self, die_index: i32) -> i32 {
        self.die_index()
            .and_then(|i| i.parent_indexes.get(die_index as usize).copied())
            .unwrap_or(-1)
    }

    /// `getDIEChildIndexes(int)`: the indexes of the children of the DIE.
    fn get_die_child_indexes(&self, die_index: i32) -> Vec<i32> {
        let mut result = Vec::new();
        let Some(index) = self.die_index() else { return result };
        if die_index >= 0 {
            let parent_sibling_index = index.sibling_indexes[die_index as usize];
            let mut child = die_index + 1;
            while child < parent_sibling_index {
                result.push(child);
                child = index.sibling_indexes[child as usize];
            }
        }
        result
    }

    /// The raw offset of the indexed element at `index` in the table `form` selects.
    fn indirect_table(&self, form: DWARFForm) -> Option<&DWARFIndirectTable> {
        let tables = self.tables.get()?;
        match form {
            DWARFForm::DwFormAddrx
            | DWARFForm::DwFormAddrx1
            | DWARFForm::DwFormAddrx2
            | DWARFForm::DwFormAddrx3
            | DWARFForm::DwFormAddrx4 => Some(&tables.address),
            DWARFForm::DwFormRnglistx => Some(&tables.range),
            DWARFForm::DwFormLoclistx => Some(&tables.location),
            DWARFForm::DwFormStrx
            | DWARFForm::DwFormStrx1
            | DWARFForm::DwFormStrx2
            | DWARFForm::DwFormStrx3
            | DWARFForm::DwFormStrx4 => Some(&tables.strings_offset),
            _ => None,
        }
    }

    fn string_at(&self, section: DWARFSectionId, offset: u64) -> io::Result<String> {
        if let Some(s) = self.string_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&(section, offset)) {
            return Ok(s.clone());
        }
        let reader = self
            .reader_of(section)
            .ok_or_else(|| dwarf_error(format!("Missing section {} for string at offset {offset:#x}", section.section_name())))?;
        let s = StringTable::new(reader, self.charset).get_string_at_offset(offset)?;
        self.string_cache.lock().unwrap_or_else(|p| p.into_inner()).insert((section, offset), s.clone());
        Ok(s)
    }

    /// `getStringTable()`: the `.debug_str` string at an offset.
    pub fn get_debug_string(&self, offset: u64) -> io::Result<String> {
        self.string_at(DWARFSectionId::DebugStr, offset)
    }

    /// The `DWARFRangeList` the aggregate's attribute points at, `None` if it has no such
    /// attribute (`getRangeList` returns null there).
    fn read_range_list(&self, diea: &DIEAggregate<'_>, attribute: DWARFAttributeId) -> io::Result<Option<DWARFRangeList>> {
        let Some(rng_list_attr) = diea.find_attribute(attribute) else { return Ok(None) };
        let Some(rng_list_val) = rng_list_attr.get_value_typed::<DWARFNumericAttribute>() else { return Ok(None) };
        let cu = rng_list_attr.get_die().get_compilation_unit();
        let form = rng_list_attr.get_attribute_form();
        match form {
            DWARFForm::DwFormRnglistx => {
                // assumes v5
                let index = rng_list_val.get_unsigned_int_exact()?;
                let table = self.indirect_table(form).ok_or_else(|| dwarf_error("no range list table"))?;
                let rnglist_offset = table.get_offset(index, cu)?;
                let mut reader = self
                    .reader_of(DWARFSectionId::DebugRnglists)
                    .ok_or_else(|| dwarf_error("no .debug_rnglists"))?;
                reader.set_pointer_index(rnglist_offset as u64);
                DWARFRangeList::read_v5(&mut reader, cu).map(Some)
            }
            DWARFForm::DwFormSecOffset | DWARFForm::DwFormData2 | DWARFForm::DwFormData4 | DWARFForm::DwFormData8 => {
                let rnglist_offset = rng_list_val.get_value() as u64;
                let version = cu.get_dwarf_version();
                if version < 5 {
                    let mut reader = self
                        .reader_of(DWARFSectionId::DebugRanges)
                        .ok_or_else(|| dwarf_error("no .debug_ranges"))?;
                    reader.set_pointer_index(rnglist_offset);
                    DWARFRangeList::read_v4(&mut reader, cu).map(Some)
                } else if version == 5 {
                    let mut reader = self
                        .reader_of(DWARFSectionId::DebugRnglists)
                        .ok_or_else(|| dwarf_error("no .debug_rnglists"))?;
                    reader.set_pointer_index(rnglist_offset);
                    DWARFRangeList::read_v5(&mut reader, cu).map(Some)
                } else {
                    Err(dwarf_error(format!("Unsupported attribute form {}", form.name())))
                }
            }
            _ => Err(dwarf_error(format!("Unsupported attribute form {}", form.name()))),
        }
    }

    fn read_location_list(
        &self,
        attr_form: DWARFForm,
        cu: &dyn DWARFCompilationUnitApi,
        val: &DWARFNumericAttribute,
    ) -> io::Result<DWARFLocationList> {
        let unsupported = || dwarf_error(format!("Unsupported loclist form {}", attr_form.name()));
        match attr_form {
            DWARFForm::DwFormSecOffset | DWARFForm::DwFormData2 | DWARFForm::DwFormData4 | DWARFForm::DwFormData8 => {
                let dwarf_ver = cu.get_dwarf_version();
                if dwarf_ver < 5 {
                    let mut reader =
                        self.reader_of(DWARFSectionId::DebugLoc).ok_or_else(|| dwarf_error("no .debug_loc"))?;
                    reader.set_pointer_index(val.get_unsigned_value() as u64);
                    DWARFLocationList::read_v4(&mut reader, cu)
                } else if dwarf_ver == 5 {
                    let mut reader = self
                        .reader_of(DWARFSectionId::DebugLoclists)
                        .ok_or_else(|| dwarf_error("no .debug_loclists"))?;
                    reader.set_pointer_index(val.get_unsigned_value() as u64);
                    DWARFLocationList::read_v5(&mut reader, cu)
                } else {
                    Err(unsupported())
                }
            }
            DWARFForm::DwFormLoclistx => {
                let index = val.get_unsigned_int_exact()?;
                let table = self.indirect_table(attr_form).ok_or_else(|| dwarf_error("no location list table"))?;
                let loc_offset = table.get_offset(index, cu)?;
                let mut reader = self
                    .reader_of(DWARFSectionId::DebugLoclists)
                    .ok_or_else(|| dwarf_error("no .debug_loclists"))?;
                reader.set_pointer_index(loc_offset as u64);
                DWARFLocationList::read_v5(&mut reader, cu)
            }
            _ => Err(unsupported()),
        }
    }
}

impl DIEContainerApi for DIEContainer {
    fn get_debug_line_reader(&self) -> Option<BinaryReader> {
        self.reader_of(DWARFSectionId::DebugLine)
    }

    fn get_line(&self, offset: u64, cu: &dyn DWARFCompilationUnitApi, read_if_missing: bool) -> io::Result<DWARFLine> {
        if let Some(line) = self.line_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&offset) {
            return Ok(line.clone());
        }
        if !read_if_missing {
            return Err(dwarf_error(format!("Line table at 0x{offset:x} has not been read")));
        }
        let reader = self.reader_of(DWARFSectionId::DebugLine).ok_or_else(|| dwarf_error("no .debug_line"))?;
        let line = DWARFLine::read(&mut reader.clone_at(offset), self.default_int_size, cu)?;
        self.line_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(offset, line.clone());
        Ok(line)
    }

    fn get_string(&self, form: DWARFForm, offset: u64, cu: &dyn DWARFCompilationUnitApi) -> io::Result<String> {
        match form {
            DWARFForm::DwFormLineStrp => self.string_at(DWARFSectionId::DebugLineStr, offset),
            DWARFForm::DwFormStrp => self.string_at(DWARFSectionId::DebugStr, offset),
            DWARFForm::DwFormGnuStrpAlt | DWARFForm::DwFormGnuStrIndex => {
                Err(dwarf_error(format!("Unsupported DWARF string attribute form {}", form.name())))
            }
            DWARFForm::DwFormStrx
            | DWARFForm::DwFormStrx1
            | DWARFForm::DwFormStrx2
            | DWARFForm::DwFormStrx3
            | DWARFForm::DwFormStrx4 => {
                let table = self.indirect_table(form).ok_or_else(|| dwarf_error("no string offsets table"))?;
                let str_offset = table.get_offset(offset as i32, cu)?;
                self.string_at(DWARFSectionId::DebugStr, str_offset as u64)
            }
            _ => Err(dwarf_error(format!("Unsupported string form: {}", form.name()))),
        }
    }

    fn get_abbreviations(&self, abbreviation_offset: u64) -> io::Result<HashMap<i32, Arc<DWARFAbbreviation>>> {
        if let Some(cached) = self.abbreviation_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&abbreviation_offset) {
            return Ok(cached.clone());
        }
        let mut reader = self
            .reader_of(DWARFSectionId::DebugAbbrev)
            .ok_or_else(|| dwarf_error("no .debug_abbrev"))?;
        reader.set_pointer_index(abbreviation_offset);
        let result: HashMap<i32, Arc<DWARFAbbreviation>> = DWARFAbbreviation::read_abbreviations(&mut reader, self)?
            .into_iter()
            .map(|(code, abbreviation)| (code, Arc::new(abbreviation)))
            .collect();
        self.abbreviation_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(abbreviation_offset, result.clone());
        Ok(result)
    }

    fn get_reader_for_comp_unit(&self, _cu: &dyn DWARFCompilationUnitApi) -> Option<BinaryReader> {
        self.reader_of(DWARFSectionId::DebugInfo)
    }

    fn get_parent_of(&self, die_index: i32) -> Option<&DebugInfoEntry> {
        let parent_index = self.get_parent_index(die_index);
        if parent_index >= 0 {
            self.get_die_by_index(parent_index)
        } else {
            None
        }
    }

    fn get_parent_depth(&self, mut die_index: i32) -> i32 {
        let mut depth = 0;
        while die_index != -1 {
            die_index = self.get_parent_index(die_index);
            depth += 1;
        }
        depth - 1
    }

    fn get_children_of(&self, die_index: i32) -> Vec<&DebugInfoEntry> {
        self.get_die_child_indexes(die_index)
            .into_iter()
            .filter_map(|i| self.get_die_by_index(i))
            .collect()
    }

    fn get_child_count(&self, die_index: i32) -> i32 {
        self.get_die_child_indexes(die_index).len() as i32
    }

    fn get_position_in_parent(&self, die: &DebugInfoEntry, dw_tag_filter: &dyn Fn(Option<DWARFTag>) -> bool) -> i32 {
        let die_index = die.get_index();
        let parent_index = self.get_parent_index(die_index);
        if parent_index < 0 {
            return -1;
        }
        let mut position_num = 0;
        for child_die_index in self.get_die_child_indexes(parent_index) {
            if child_die_index == die_index {
                return position_num;
            }
            if let Some(child_die) = self.get_die_by_index(child_die_index) {
                if dw_tag_filter(child_die.get_tag()) {
                    position_num += 1;
                }
            }
        }
        // only way to get here is if our in-memory indexes are corrupt / incorrect
        -1
    }

    fn get_offset_of_indexed_element(
        &self,
        form: DWARFForm,
        index: i32,
        cu: &dyn DWARFCompilationUnitApi,
    ) -> io::Result<i64> {
        match self.indirect_table(form) {
            Some(table) => table.get_offset(index, cu),
            None => Ok(-1),
        }
    }

    fn get_address(&self, form: DWARFForm, value: i64, cu: &dyn DWARFCompilationUnitApi) -> io::Result<i64> {
        match form {
            DWARFForm::DwFormAddr | DWARFForm::DwFormUdata => Ok(value),
            DWARFForm::DwFormAddrx
            | DWARFForm::DwFormAddrx1
            | DWARFForm::DwFormAddrx2
            | DWARFForm::DwFormAddrx3
            | DWARFForm::DwFormAddrx4 => {
                let table = self.indirect_table(form).ok_or_else(|| dwarf_error("no address table"))?;
                table.get_offset(value as i32, cu)
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, format!("Unsupported form {}", form.name()))),
        }
    }

    fn get_program(&self) -> Option<Arc<dyn DWARFProgramApi>> {
        self.dprog.upgrade().map(|p| p as Arc<dyn DWARFProgramApi>)
    }

    fn get_die(
        &self,
        form: DWARFForm,
        raw_offset: i64,
        cu: &dyn DWARFCompilationUnitApi,
    ) -> io::Result<Option<&DebugInfoEntry>> {
        let offset = match form {
            DWARFForm::DwFormRef1
            | DWARFForm::DwFormRef2
            | DWARFForm::DwFormRef4
            | DWARFForm::DwFormRef8
            | DWARFForm::DwFormRefUdata => (raw_offset as u64).wrapping_add(cu.get_start_offset()),
            DWARFForm::DwFormRefAddr => raw_offset as u64,
            DWARFForm::DwFormGnuRefAlt => {
                return Err(dwarf_error(format!("Unsupported DIE reference form: {}", form.name())))
            }
            _ => {
                Msg::warn("DIEContainer", &format!("Nontypical form {} used for reference", form.name()));
                raw_offset as u64
            }
        };
        Ok(self.get_die_by_offset(offset))
    }

    fn get_location_list(
        &self,
        diea: &DIEAggregate<'_>,
        attr_id: DWARFAttributeId,
    ) -> io::Result<DWARFLocationList> {
        let Some(attrib) = diea.find_attribute(attr_id) else { return Ok(DWARFLocationList::EMPTY) };
        let value = attrib.get_value();
        if let Some(dnum) = value.as_any().downcast_ref::<DWARFNumericAttribute>() {
            let cu = attrib.get_die().get_compilation_unit();
            self.read_location_list(attrib.get_attribute_form(), cu, dnum).map_err(|e| {
                io::Error::new(e.kind(), format!("Failed to read location list specified by {attrib}: {e}"))
            })
        } else if let Some(dblob) = value.as_any().downcast_ref::<DWARFBlobAttribute>() {
            Ok(DWARFLocationList::with_wildcard_range(dblob.get_bytes().to_vec()))
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidData, format!("Unsupported form {attrib}.")))
        }
    }

    fn get_range_list(&self, diea: &DIEAggregate<'_>, attribute: DWARFAttributeId) -> io::Result<DWARFRangeList> {
        Ok(self.read_range_list(diea, attribute)?.unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::task::DummyMonitor;

    #[test]
    fn a_container_without_the_required_sections_is_rejected() {
        let container = DIEContainer::new(Weak::new(), true, 8, StringTableCharset::Utf8);
        let err = container.init(DwarfSections::default()).unwrap_err();
        assert!(err.to_string().contains(".debug_info"), "{err}");
    }

    #[test]
    fn a_container_cannot_be_indexed_before_it_is_initialized() {
        let container = DIEContainer::new(Weak::new(), true, 8, StringTableCharset::Utf8);
        let err = container.index_data(&DummyMonitor).unwrap_err();
        assert!(err.to_string().contains("not initialized"), "{err}");
        assert!(container.get_compilation_units().is_empty());
        assert_eq!(container.get_total_aggregate_count(), 0);
        assert!(container.get_die_by_offset(0).is_none());
        assert_eq!(container.all_aggregates().count(), 0);
    }
}
