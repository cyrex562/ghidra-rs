//! Port of `ghidra.app.util.bin.format.dwarf.DWARFCompilationUnit`.
//!
//! A DWARF compilation unit is a contiguous block of
//! [DIE](crate::format::dwarf::debug_info_entry::DebugInfoEntry) records found in a
//! `.debug_info` section of a program. The block starts with a header that has a few important
//! values and flags, and is followed by the DIE records; the first DIE must be a
//! `DW_TAG_compile_unit`. DIE records are identified by their byte offset in the section.
//!
//! # Rust shape
//!
//! * Java's `DWARFCompilationUnit extends DWARFUnitHeader`; here the unit embeds the
//!   [`DWARFUnitHeader`] and forwards its accessors, and implements the
//!   [`DWARFCompilationUnit`](crate::format::seam_stubs::DWARFCompilationUnit) trait that the
//!   already-ported DIE, attribute and expression code reads a unit through (that trait is how
//!   those classes, which sit on a dependency cycle with this one, name it).
//! * Java's `init(DebugInfoEntry)` keeps the root DIE's aggregate and answers `getName()`,
//!   `getLanguage()`, `getAddrTableBase()` and the like by querying it later. A unit cannot hold a
//!   borrow of a DIE that its own container owns, so `init` reads those values once and keeps
//!   them. The four table bases are read first, since resolving the root DIE's own string and
//!   address attributes can need them.
//! * A `.debug_line` table that fails to read is logged and replaced by an empty one, where Java
//!   propagates the error and so abandons the rest of the unit's DIEs.
//!
//! # Not ported
//!
//! `getMacros()`, the unit's `DWARFMacroHeader`: nothing here reads `.debug_macro`.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, OnceLock};

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::dwarf::attribs::dwarf_attribute_id::DWARFAttributeId;
use crate::format::dwarf::debug_info_entry::DebugInfoEntry;
use crate::format::dwarf::die_aggregate::DIEAggregate;
use crate::format::dwarf::dwarf_abbreviation::DWARFAbbreviation;
use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_range::DWARFRange;
use crate::format::dwarf::dwarf_unit_header::DWARFUnitHeader;
use crate::format::dwarf::line::dwarf_line::DWARFLine;
use crate::format::seam_stubs::{
    DIEContainer, DWARFCompilationUnit as DWARFCompilationUnitApi, DWARFNumericAttribute, DWARFProgram,
};
use crate::util::msg::Msg;

/// What the root DIE says about the unit.
#[derive(Debug, Default)]
struct UnitBases {
    addr_table_base: u64,
    range_lists_base: u64,
    loc_lists_base: u64,
    str_offsets_base: u64,
}

#[derive(Debug)]
struct UnitInfo {
    name: Option<String>,
    producer: Option<String>,
    compile_directory: Option<String>,
    language: i32,
    pc_range: DWARFRange,
    line: DWARFLine,
}

/// A DWARF compilation unit. See the module docs.
pub struct DWARFCompilationUnit {
    header: DWARFUnitHeader,
    /// Size of pointers that are held in DIEs in this unit (from the header).
    pointer_size: i8,
    /// Offset in the `debug_info` section of the first DIE of this unit.
    first_die_offset: u64,
    /// Map of abbreviation code to [`DWARFAbbreviation`].
    code_to_abbreviation_map: HashMap<i32, Arc<DWARFAbbreviation>>,
    bases: OnceLock<UnitBases>,
    info: OnceLock<UnitInfo>,
}

impl DWARFCompilationUnit {
    /// `DWARFCompilationUnit.readV4(DWARFUnitHeader, BinaryReader)`: reads a DWARF 2-4 unit's
    /// header fields following the already-read partial header.
    ///
    /// Returns `Ok(None)` for an empty unit (the reader is left at its end).
    ///
    /// # Errors
    /// An error if the unit's length is invalid or the abbreviations cannot be read.
    pub fn read_v4(partial: DWARFUnitHeader, reader: &mut BinaryReader) -> io::Result<Option<DWARFCompilationUnit>> {
        let abbreviation_offset = reader.read_next_unsigned_value(partial.get_int_size() as usize)?;
        let pointer_size = reader.read_next_byte()? as i8;
        Self::finish_read(partial, reader, abbreviation_offset, pointer_size)
    }

    /// `DWARFCompilationUnit.readV5(DWARFUnitHeader, BinaryReader)`: as [`Self::read_v4`], for a
    /// DWARF 5 unit (which has its pointer size before the abbreviation offset).
    ///
    /// # Errors
    /// As [`Self::read_v4`].
    pub fn read_v5(partial: DWARFUnitHeader, reader: &mut BinaryReader) -> io::Result<Option<DWARFCompilationUnit>> {
        let pointer_size = reader.read_next_byte()? as i8;
        let abbreviation_offset = reader.read_next_unsigned_value(partial.get_int_size() as usize)?;
        Self::finish_read(partial, reader, abbreviation_offset, pointer_size)
    }

    fn finish_read(
        partial: DWARFUnitHeader,
        reader: &mut BinaryReader,
        abbreviation_offset: u64,
        pointer_size: i8,
    ) -> io::Result<Option<DWARFCompilationUnit>> {
        let first_die_offset = reader.get_pointer_index();
        if first_die_offset > partial.get_end_offset() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Invalid length {} for DWARF Compilation Unit at 0x{:x}",
                    partial.get_end_offset() as i64 - partial.get_start_offset() as i64,
                    partial.get_start_offset()
                ),
            ));
        } else if first_die_offset == partial.get_end_offset() {
            // silently skip this empty compunit
            return Ok(None);
        }
        let abbreviations = partial.get_die_container().get_abbreviations(abbreviation_offset)?;
        Ok(Some(DWARFCompilationUnit::from_parts(partial, pointer_size, first_die_offset, abbreviations)))
    }

    fn from_parts(
        header: DWARFUnitHeader,
        pointer_size: i8,
        first_die_offset: u64,
        abbreviations: HashMap<i32, Arc<DWARFAbbreviation>>,
    ) -> Self {
        DWARFCompilationUnit {
            header,
            pointer_size,
            first_die_offset,
            code_to_abbreviation_map: abbreviations,
            bases: OnceLock::new(),
            info: OnceLock::new(),
        }
    }

    /// The constructor Java makes public "only for junit tests".
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        die_container: Arc<dyn DIEContainer>,
        start_offset: u64,
        end_offset: u64,
        int_size: i32,
        dwarf_version: i16,
        pointer_size: i8,
        unit_number: i32,
        first_die_offset: u64,
        code_to_abbreviation_map: HashMap<i32, Arc<DWARFAbbreviation>>,
    ) -> Self {
        Self::from_parts(
            DWARFUnitHeader::new(die_container, start_offset, end_offset, int_size, dwarf_version, unit_number),
            pointer_size,
            first_die_offset,
            code_to_abbreviation_map,
        )
    }

    /// `init(DebugInfoEntry)`: initializes this unit with the root DIE (first DIE) of the unit.
    /// The unit isn't usable until this has happened.
    ///
    /// # Errors
    /// Only a unit initialized twice is refused.
    pub fn init(&self, root_die: &DebugInfoEntry) -> io::Result<()> {
        let diea = DIEAggregate::create_single(root_die);
        let unsigned = |id: DWARFAttributeId| diea.get_unsigned_long(id, 0) as u64;
        let bases = UnitBases {
            addr_table_base: unsigned(DWARFAttributeId::DwAtAddrBase),
            range_lists_base: unsigned(DWARFAttributeId::DwAtRnglistsBase),
            loc_lists_base: unsigned(DWARFAttributeId::DwAtLoclistsBase),
            str_offsets_base: unsigned(DWARFAttributeId::DwAtStrOffsetsBase),
        };
        if self.bases.set(bases).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                DWARFException::with_message(format!(
                    "DWARF compilation unit at 0x{:x} initialized twice",
                    self.get_start_offset()
                )),
            ));
        }
        let line = self.read_line(&diea);
        let info = UnitInfo {
            name: diea.get_string(DWARFAttributeId::DwAtName),
            producer: diea.get_string(DWARFAttributeId::DwAtProducer),
            compile_directory: diea.get_string(DWARFAttributeId::DwAtCompDir),
            language: diea.get_unsigned_long(DWARFAttributeId::DwAtLanguage, -1) as i32,
            pc_range: diea.get_pc_range(),
            line,
        };
        let _ = self.info.set(info);
        Ok(())
    }

    /// The unit's line table (`getDIEContainer().getLine(diea, DW_AT_stmt_list)`): empty when the
    /// unit has no `DW_AT_stmt_list`, the program no `.debug_line`, or the table cannot be read.
    fn read_line(&self, diea: &DIEAggregate<'_>) -> DWARFLine {
        let Some(attr) = diea.find_value::<DWARFNumericAttribute>(DWARFAttributeId::DwAtStmtList) else {
            return DWARFLine::empty();
        };
        let Some(container) = diea.get_die_container() else { return DWARFLine::empty() };
        if container.get_debug_line_reader().is_none() {
            return DWARFLine::empty();
        }
        match container.get_line(attr.get_unsigned_value() as u64, self, true) {
            Ok(line) => line,
            Err(error) => {
                Msg::warn(
                    "DWARFCompilationUnit",
                    &format!("Failed to read the line table of the compilation unit at 0x{:x}: {error}", self.get_start_offset()),
                );
                DWARFLine::empty()
            }
        }
    }

    fn bases(&self) -> &UnitBases {
        static NONE: UnitBases = UnitBases { addr_table_base: 0, range_lists_base: 0, loc_lists_base: 0, str_offsets_base: 0 };
        self.bases.get().unwrap_or(&NONE)
    }

    /// `getProgram()`.
    pub fn get_program(&self) -> &dyn DWARFProgram {
        self.header.get_program()
    }

    /// `getDIEContainer()`.
    pub fn get_die_container(&self) -> &dyn DIEContainer {
        self.header.get_die_container()
    }

    /// `getDWARFVersion()`.
    pub fn get_dwarf_version(&self) -> i16 {
        self.header.get_dwarf_version()
    }

    /// `getStartOffset()`.
    pub fn get_start_offset(&self) -> u64 {
        self.header.get_start_offset()
    }

    /// `getEndOffset()`.
    pub fn get_end_offset(&self) -> u64 {
        self.header.get_end_offset()
    }

    /// `getIntSize()`: 4 (DWARF_32) or 8 (DWARF_64).
    pub fn get_int_size(&self) -> i32 {
        self.header.get_int_size()
    }

    /// `getUnitNumber()`: the unit's ordinal in the section.
    pub fn get_unit_number(&self) -> i32 {
        self.header.get_unit_number()
    }

    /// `getPointerSize()`: the size in bytes of pointers in this unit.
    pub fn get_pointer_size(&self) -> i8 {
        self.pointer_size
    }

    /// `getCodeToAbbreviationMap()`.
    pub fn get_code_to_abbreviation_map(&self) -> &HashMap<i32, Arc<DWARFAbbreviation>> {
        &self.code_to_abbreviation_map
    }

    /// `getAbbreviation(int)`.
    pub fn get_abbreviation(&self, ac: i32) -> Option<Arc<DWARFAbbreviation>> {
        self.code_to_abbreviation_map.get(&ac).cloned()
    }

    /// `getFirstDIEOffset()`.
    pub fn get_first_die_offset(&self) -> u64 {
        self.first_die_offset
    }

    /// `getLine()`: the unit's line table; `None` before [`Self::init`].
    pub fn get_line(&self) -> Option<&DWARFLine> {
        self.info.get().map(|info| &info.line)
    }

    /// `getName()`: the filename that produced the unit.
    pub fn get_name(&self) -> Option<String> {
        self.info.get().and_then(|info| info.name.clone())
    }

    /// `getProducer()`.
    pub fn get_producer(&self) -> Option<String> {
        self.info.get().and_then(|info| info.producer.clone())
    }

    /// `getCompileDirectory()`.
    pub fn get_compile_directory(&self) -> Option<String> {
        self.info.get().and_then(|info| info.compile_directory.clone())
    }

    /// `getLanguage()`: the `DW_LANG_*` source language, or -1 if not set.
    pub fn get_language(&self) -> i32 {
        self.info.get().map_or(-1, |info| info.language)
    }

    /// `hasDWO()`: not recorded by [`Self::init`], as split DWARF units are not supported.
    pub fn has_dwo(&self) -> bool {
        false
    }

    /// `getAddrTableBase()`.
    pub fn get_addr_table_base(&self) -> u64 {
        self.bases().addr_table_base
    }

    /// `getRangeListsBase()`.
    pub fn get_range_lists_base(&self) -> u64 {
        self.bases().range_lists_base
    }

    /// `getLocListsBase()`.
    pub fn get_loc_lists_base(&self) -> u64 {
        self.bases().loc_lists_base
    }

    /// `getStrOffsetsBase()`.
    pub fn get_str_offsets_base(&self) -> u64 {
        self.bases().str_offsets_base
    }

    /// `getPCRange()`: the range covered by the unit, as its `DW_AT_low_pc` and `DW_AT_high_pc`
    /// define it, empty if missing.
    pub fn get_pc_range(&self) -> DWARFRange {
        self.info.get().map_or(DWARFRange::EMPTY, |info| info.pc_range)
    }
}

impl std::fmt::Display for DWARFCompilationUnit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DWARFCompilationUnit @{:x}, ver {}, pointersize: {}",
            self.get_start_offset(),
            self.get_dwarf_version(),
            self.pointer_size
        )
    }
}

impl DWARFCompilationUnitApi for DWARFCompilationUnit {
    fn get_dwarf_version(&self) -> i16 {
        DWARFCompilationUnit::get_dwarf_version(self)
    }

    fn get_int_size(&self) -> i32 {
        DWARFCompilationUnit::get_int_size(self)
    }

    fn get_compile_directory(&self) -> Option<String> {
        DWARFCompilationUnit::get_compile_directory(self)
    }

    fn get_pointer_size(&self) -> i8 {
        self.pointer_size
    }

    fn get_program(&self) -> Option<&dyn DWARFProgram> {
        Some(self.header.get_program())
    }

    fn get_die_container(&self) -> Option<&dyn DIEContainer> {
        Some(self.header.get_die_container())
    }

    fn get_pc_range(&self) -> DWARFRange {
        DWARFCompilationUnit::get_pc_range(self)
    }

    fn get_abbreviation(&self, ac: i32) -> Option<Arc<DWARFAbbreviation>> {
        DWARFCompilationUnit::get_abbreviation(self, ac)
    }

    fn get_line(&self) -> Option<&DWARFLine> {
        DWARFCompilationUnit::get_line(self)
    }

    fn get_unit_number(&self) -> i32 {
        DWARFCompilationUnit::get_unit_number(self)
    }

    fn get_start_offset(&self) -> u64 {
        DWARFCompilationUnit::get_start_offset(self)
    }

    fn get_name(&self) -> Option<String> {
        DWARFCompilationUnit::get_name(self)
    }

    fn get_producer(&self) -> Option<String> {
        DWARFCompilationUnit::get_producer(self)
    }

    fn get_language(&self) -> i32 {
        DWARFCompilationUnit::get_language(self)
    }

    fn get_addr_table_base(&self) -> u64 {
        DWARFCompilationUnit::get_addr_table_base(self)
    }

    fn get_range_lists_base(&self) -> u64 {
        DWARFCompilationUnit::get_range_lists_base(self)
    }

    fn get_loc_lists_base(&self) -> u64 {
        DWARFCompilationUnit::get_loc_lists_base(self)
    }

    fn get_str_offsets_base(&self) -> u64 {
        DWARFCompilationUnit::get_str_offsets_base(self)
    }
}
