//! Port of `ghidra.app.plugin.core.disassembler.AddressTableAnalyzer` ("Create Address Tables"):
//! finds runs of pointers in undefined data that nothing references (a table of strings, of
//! function pointers) and makes them pointer data, `undefined *` cells.
//!
//! The constructor calls `setDefaultEnablement(false)`, but `getDefaultEnablement` overrides it:
//! the analyzer is on unless the program's memory is so large that a run of valid pointers is
//! likely by chance ([`AddressTable::get_threshold_run_of_valid_pointers`] answers
//! `TOO_MANY_ENTRIES`). Stock Ghidra 12.2 runs it on every ELF and PE import (its analysis
//! options list `Create Address Tables = true`), and its `Address table[n] created` bookmarks are
//! how the `names[]` and `op_table[]` arrays of `shapes.c` get their cells.
//!
//! # Divergences
//!
//! * An analyzer here is not handed the `AutoAnalysisManager` Java looks up
//!   (`AutoAnalysisManager.getAnalysisManager(program)`); what it asks of the manager travels on
//!   the program instead. `mgr.codeDefined(table range)` is [`ProgramDB::code_defined`], which the
//!   manager reports to the instruction analyzers with the changes the stores recorded.
//!   `mgr.disassemble(set, DATA_TYPE_PROPOGATION.before())` and
//!   `mgr.scheduleOneTimeAnalysis(this, set)` are [`DeferredAnalysis`] requests, which the manager
//!   queues at that priority once the analyzer returns, as `OneShotAnalysisCommand` ("<name> -
//!   One Time"). After the first table the search stops and the rest of the set is rescheduled,
//!   as in Java. The one-time run is a copy of the analyzer's settings ([`TableSettings`]), Java's
//!   `this`.
//! * Java's `getCodeUnitContaining(addr) == null` test for "no code there yet" is true only
//!   outside memory (undefined data is a code unit), so the disassembly request is empty for
//!   any pointer into memory, as it is in Java.
//! * Java skips `removeDefined` after the first call of one transaction (`lastID`). The program
//!   has no transaction identity here: the first call of a run filters the set, and the one-time
//!   runs this analyzer schedules (same transaction in Java) do not.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::plugin::core::disassembler::address_table::{
    is_undefined_data_type, AddressTable, BILLION_CASES, MINIMUM_SAFE_ADDRESS, TOO_MANY_ENTRIES,
};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::pseudo_disassembler::{has_low_bit_code_mode_in_addr_values, set_target_context_for_disassembly};
use crate::framework::options::Options;
use crate::program::database::program_db::{DeferredAnalysis, ProgramDB};
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::lang::language::Language as _;
use crate::program::model::listing::bookmark_type;
use crate::program::model::listing::Program;
use crate::program::model::mem::{Memory, MemoryBlock};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The bookmark category `ADDRESS_TABLE_BOOKMARK_TYPENAME`.
const ADDRESS_TABLE_BOOKMARK_TYPENAME: &str = "Address Table";

/// What a one-time run of the analyzer needs of the analyzer that scheduled it (Java's one-time
/// command holds `this`): its settings, as they were when it was scheduled.
#[derive(Clone, Copy)]
struct TableSettings {
    minimum_table_size: i32,
    table_alignment: i32,
    ptr_alignment: i32,
    auto_label_table: bool,
    create_bookmarks_enabled: bool,
    min_pointer_address: i64,
    max_pointer_distance: i64,
    relocation_guide_enabled: bool,
    allow_offcut_references: bool,
    processor_has_low_bit_code: bool,
}

/// The analyzer. Port of `AddressTableAnalyzer`.
pub struct AddressTableAnalyzer {
    base: AbstractAnalyzerBase,
    minimum_table_size: AtomicI32,
    table_alignment: i32,
    ptr_alignment: i32,
    auto_label_table: bool,
    create_bookmarks_enabled: bool,
    min_pointer_address: i64,
    max_pointer_distance: i64,
    relocation_guide_enabled: bool,
    allow_offcut_references: bool,
    /// true if the processor uses Address low bit to refer to code
    processor_has_low_bit_code: AtomicBool,
}

impl AddressTableAnalyzer {
    /// `AddressTableAnalyzer.NAME` (the name the constructor passes).
    pub const NAME: &'static str = "Create Address Tables";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Analyzes undefined data for address tables.";

    const OPTION_NAME_MIN_TABLE_SIZE: &'static str = "Minimum Table Size";
    const OPTION_NAME_TABLE_ALIGNMENT: &'static str = "Table Alignment";
    const OPTION_NAME_PTR_ALIGNMENT: &'static str = "Pointer Alignment";
    const OPTION_NAME_AUTO_LABEL_TABLE: &'static str = "Auto Label Table";
    const OPTION_NAME_MIN_POINTER_ADDR: &'static str = "Minimum Pointer Address";
    const OPTION_NAME_MAX_POINTER_DIFF: &'static str = "Maxmimum Pointer Distance";
    const OPTION_NAME_RELOCATION_GUIDE: &'static str = "Relocation Table Guide";
    const OPTION_NAME_ALLOW_OFFCUT_REFERENCES: &'static str = "Allow Offcut References";
    /// `OPTION_NAME_CREATE_BOOKMARKS`.
    pub const OPTION_NAME_CREATE_BOOKMARKS: &'static str = "Create Analysis Bookmarks";

    /// `AddressTableAnalyzer()`: a byte analyzer just before data type propagation.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::data_type_propagation().before());
        base.set_supports_one_time_analysis(true);
        // The analyzer should be off by default (as stated in its description)
        base.set_default_enablement(false);
        AddressTableAnalyzer {
            base,
            minimum_table_size: AtomicI32::new(-1),
            table_alignment: 4,
            ptr_alignment: 1,
            auto_label_table: false,
            create_bookmarks_enabled: true,
            min_pointer_address: 0x1024,
            max_pointer_distance: 0xff_ffff,
            relocation_guide_enabled: true,
            allow_offcut_references: false,
            processor_has_low_bit_code: AtomicBool::new(false),
        }
    }

    fn minimum_table_size(&self) -> i32 {
        self.minimum_table_size.load(Ordering::Relaxed)
    }

    fn settings(&self) -> TableSettings {
        TableSettings {
            minimum_table_size: self.minimum_table_size(),
            table_alignment: self.table_alignment,
            ptr_alignment: self.ptr_alignment,
            auto_label_table: self.auto_label_table,
            create_bookmarks_enabled: self.create_bookmarks_enabled,
            min_pointer_address: self.min_pointer_address,
            max_pointer_distance: self.max_pointer_distance,
            relocation_guide_enabled: self.relocation_guide_enabled,
            allow_offcut_references: self.allow_offcut_references,
            processor_has_low_bit_code: self.processor_has_low_bit_code.load(Ordering::Relaxed),
        }
    }

    /// An analyzer with the settings of the one that scheduled a one-time analysis.
    fn with_settings(settings: TableSettings) -> Self {
        let mut analyzer = Self::new();
        analyzer.minimum_table_size = AtomicI32::new(settings.minimum_table_size);
        analyzer.table_alignment = settings.table_alignment;
        analyzer.ptr_alignment = settings.ptr_alignment;
        analyzer.auto_label_table = settings.auto_label_table;
        analyzer.create_bookmarks_enabled = settings.create_bookmarks_enabled;
        analyzer.min_pointer_address = settings.min_pointer_address;
        analyzer.max_pointer_distance = settings.max_pointer_distance;
        analyzer.relocation_guide_enabled = settings.relocation_guide_enabled;
        analyzer.allow_offcut_references = settings.allow_offcut_references;
        analyzer.processor_has_low_bit_code = AtomicBool::new(settings.processor_has_low_bit_code);
        analyzer
    }

    fn calculate_minimum_table_size(&self, program: &dyn Program) {
        let Some(db) = program.as_program_db() else { return };
        let size = AddressTable::get_threshold_run_of_valid_pointers(db, BILLION_CASES).max(2);
        self.minimum_table_size.store(size, Ordering::Relaxed);
    }
}

impl AddressTableAnalyzer {
    /// `added`: finds the first table of `set` and makes it, then reschedules the rest of the set
    /// as a one-time analysis (`scheduleOneTimeAnalysis`). `filter_defined` is Java's
    /// `id != lastID`: whether this is the first call of the transaction, which removes what is
    /// already defined from the set.
    fn added_to(
        &self,
        db: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        filter_defined: bool,
    ) -> Result<bool, CancelledException> {
        // remove memory blocks that should not be searched
        let mut addr_set = Self::remove_non_searchable_memory(db, set);

        // remove defined locations that can't be part of an address table
        // only do this the first time entering
        if filter_defined {
            addr_set = Self::remove_defined(db, &addr_set);
        }

        let Some(min_addr) = addr_set.min_address() else { return Ok(true) };

        monitor.initialize(addr_set.num_addresses() as i64);
        monitor.set_message("Analyze Address Tables");

        let minimum_table_size = self.minimum_table_size().max(0) as usize;
        let table_alignment = self.table_alignment.max(1) as u64;

        let mut max_addr = min_addr.clone();

        // Iterate over all addresses in the new address set, at the table alignment
        let mut cursor = Some(min_addr.clone());
        let mut did_table = false;
        while !did_table {
            let Some(from) = cursor.take() else { break };
            monitor.check_cancelled()?;
            let Some(start) = next_aligned(&addr_set, &from, table_alignment) else {
                // every address left was looked at
                max_addr = addr_set.max_address().unwrap_or(max_addr);
                break;
            };
            max_addr = start.clone();

            let address_table = AddressTable::get_entry(
                db,
                &start,
                monitor,
                true,
                minimum_table_size,
                self.ptr_alignment,
                0,
                MINIMUM_SAFE_ADDRESS,
                self.relocation_guide_enabled,
            );
            let Some(address_table) = address_table else {
                cursor = start.next().ok();
                continue;
            };

            // Assumes that the entire table found was processed
            let table_byte_len = i64::from(address_table.get_byte_length());

            did_table = self.process_address_table(db, address_table, monitor)?;

            // update maximum addresses consumed by table
            if let Ok(end) = start.add_no_wrap(table_byte_len - 1) {
                max_addr = end;
            }
            cursor = max_addr.add_no_wrap(1).ok();
        }

        // Set up a one time analysis to get us back into here if
        //   there are still addresses on the set
        let mut done = AddressSet::new();
        if max_addr.space() == min_addr.space() {
            done.add_range(&min_addr, &max_addr);
        }
        let remaining = addr_set.subtract(&done);
        if !remaining.is_empty() {
            let settings = self.settings();
            db.request_analysis(DeferredAnalysis {
                name: format!("{} - One Time", Self::NAME),
                priority: self.base.get_priority().priority(),
                set: remaining,
                run: Arc::new(move |db, set, monitor| {
                    Self::with_settings(settings).added_to(db, set, monitor, false).unwrap_or(false)
                }),
            });
        }
        Ok(true)
    }
}

impl Default for AddressTableAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// The first address of `set` at or after `from` that is a multiple of `align`.
fn next_aligned(set: &AddressSet, from: &Address, align: u64) -> Option<Address> {
    for range in set.address_ranges_from(from, true) {
        let min = range.min_address();
        let start = if min > from { min.clone() } else { from.clone() };
        let offset = start.unsigned_offset();
        let aligned = match offset % align {
            0 => offset,
            r => offset.checked_add(align - r)?,
        };
        let candidate = Address::new(start.space().clone(), aligned as i64);
        if candidate <= *range.max_address() && candidate >= start {
            return Some(candidate);
        }
    }
    None
}

impl AddressTableAnalyzer {
    /// `removeNonSearchableMemory`: only initialized memory of a block that can be read, written
    /// or executed.
    fn remove_non_searchable_memory(db: &ProgramDB, set: &dyn AddressSetView) -> AddressSet {
        let memory = crate::app::plugin::core::analysis::scalar_operand_analyzer::memory_of(db);
        // get rid of any non-initialized blocks
        let mut addr_set = set.intersect(memory.get_loaded_and_initialized_address_set().as_ref());

        // get rid of any blocks that have empty attributes.
        let mut bad_blocks = AddressSet::new();
        for block in memory.get_blocks() {
            if block.is_write() || block.is_read() || block.is_execute() {
                continue;
            }
            bad_blocks.add_range(&block.get_start(), &block.get_end());
        }
        addr_set = addr_set.subtract(&bad_blocks);
        addr_set
    }

    /// `removeDefined`: removes the instructions and the defined data (but pointers and
    /// undefined) that cannot be part of an address table.
    fn remove_defined(db: &ProgramDB, set: &AddressSet) -> AddressSet {
        let listing = db.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());

        // find defined data that should be removed
        let mut sub_set = AddressSet::new();
        for range in set.address_ranges() {
            for data in listing.defined_data_in(range.min_address(), range.max_address()) {
                let data_type = data.data_type();
                if is_undefined_data_type(data_type.as_ref()) || data.is_pointer() {
                    continue;
                }
                // anything else, add to subset to be removed
                sub_set.add_range(data.address(), &data.max_address());
            }
        }
        let addr_set = set.subtract(&sub_set);

        // Find defined instructions that should be removed
        let mut sub_set = AddressSet::new();
        for range in addr_set.address_ranges() {
            for id in listing.instructions_in(range.min_address(), range.max_address()) {
                let record = listing.record(id);
                let min = record.address().clone();
                let max = min.add_wrap(i64::from(record.length()) - 1);
                sub_set.add_range(&min, &max);
            }
        }
        addr_set.subtract(&sub_set)
    }

    /// `getWStrLen`: the number of unicode characters of the string at `ad` (counting its
    /// terminator), or of the printable run if there is none. Only English strings are considered.
    fn get_w_str_len(memory: &dyn Memory, big_endian: bool, ad: &Address, max: i64) -> i64 {
        let mut i = 0i64;
        while i < max {
            let at = ad.add_wrap(2 * i);
            let mut bytes = [0u8; 2];
            if memory.get_bytes(&at, &mut bytes) < 2 {
                return i;
            }
            let value = if big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) } as i16;
            if value == 0 {
                return i + 1;
            }
            // allow tab, carriage return, and linefeed
            if value != 0x09 && value != 0x0a && value != 0x0d && !(0x20..0x7f).contains(&value) {
                return i;
            }
            i += 1;
        }
        i
    }

    /// `findPossibleStrings`: where a unicode string of more than four characters starts in
    /// `addr_set`.
    fn find_possible_strings(
        db: &ProgramDB,
        addr_set: &AddressSet,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        let mut possible = AddressSet::new();
        let memory = crate::app::plugin::core::analysis::scalar_operand_analyzer::memory_of(db);
        let big_endian = db.get_language().is_big_endian();
        let max_bytes = addr_set.num_addresses() as i64;
        let mut cursor = addr_set.min_address();
        while let Some(start) = cursor.take() {
            let Some(start) = next_aligned(addr_set, &start, 1) else { break };
            monitor.check_cancelled()?;
            // skip over anything that smells like a unicode string
            let str_len = Self::get_w_str_len(memory.as_ref(), big_endian, &start, max_bytes / 2);
            if str_len > 4 {
                let num_bytes = str_len * 2;
                possible.add_range(&start, &start.add_wrap(num_bytes));
                cursor = start.add_no_wrap(num_bytes).ok();
                continue;
            }
            cursor = start.next().ok();
        }
        Ok(possible)
    }

    /// `checkTable`: the number of good entries of `table_entry` before an inconsistent one:
    /// one in a possible unicode string, a table that wanders over memory, or a pointer to the
    /// middle of a code unit.
    fn check_table(
        &self,
        db: &ProgramDB,
        table_entry: &AddressTable,
        monitor: &dyn TaskMonitor,
    ) -> Result<usize, CancelledException> {
        // search for unicode strings first.
        //   don't create an address table that overlaps a unicode string.
        let addr_set = table_entry.get_table_body();
        let possible_strings = Self::find_possible_strings(db, &addr_set, monitor)?;

        // trim from the first offcut entry on
        let start = table_entry.get_top_address();
        let table_len = table_entry.get_number_address_entries();
        let addrs = table_entry.get_table_elements();
        let handles = ProgramHandles::of(db);
        let low_bit = self.processor_has_low_bit_code.load(Ordering::Relaxed);
        for i in 0..table_len {
            monitor.check_cancelled()?;
            let table_entry_addr = start.add_wrap(i as i64 * 4);
            let target_addr = &addrs[i];
            if possible_strings.contains(&table_entry_addr) {
                return Ok(i);
            }
            if possible_strings.contains(&table_entry_addr.add_wrap(3)) {
                return Ok(i);
            }
            if table_entry_addr.offset() > 0 && table_entry_addr.offset() < self.min_pointer_address {
                return Ok(i);
            }
            // check that the table entries are not all over the place
            if i > 0 {
                let diff = addrs[i - 1].subtract(&addrs[i]).wrapping_abs();
                if diff > self.max_pointer_distance {
                    return Ok(i);
                }
            }
            // the code unit containing the target: none outside memory
            let (min, is_instruction) = {
                let view = handles.lock();
                if let Some(instr) = view.instruction_containing(target_addr) {
                    (instr.min.clone(), true)
                } else if let Some(data) = view.data_containing(target_addr) {
                    (data.address().clone(), false)
                } else if view.memory_contains(target_addr) {
                    (target_addr.clone(), false)
                } else {
                    continue;
                }
            };
            let at_start_of_cu = min == *target_addr;
            if !self.allow_offcut_references && !at_start_of_cu {
                // if the processor uses low bit to reference instructions
                //  allow offcut to an instruction by 1
                if !low_bit || !is_instruction {
                    return Ok(i);
                }
            }
        }
        Ok(table_len)
    }

    /// `processAddressTable`: makes the table (and the tables of what follows an entry that broke
    /// it up). True if a table was made.
    fn process_address_table(
        &self,
        db: &ProgramDB,
        address_table: AddressTable,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, CancelledException> {
        let mut did_table = false;
        let minimum_table_size = self.minimum_table_size().max(0) as usize;
        let mut address_table = Some(address_table);

        while let Some(table) = address_table {
            let table_len = self.check_table(db, &table, monitor)?;

            // check if there is already an address table bookmark here
            let bookmarked = db
                .get_bookmark_store()
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get_bookmark(table.get_top_address(), bookmark_type::ANALYSIS, ADDRESS_TABLE_BOOKMARK_TYPENAME)
                .is_some();

            // if table too small, or bookmark already here
            // - skip the bad tableLen entries
            // - continue with any additional entries in the table
            if bookmarked || table_len < minimum_table_size {
                // There might be more to the table. Get a new smaller table.
                // This will skip one element in the table, that is assumed to have
                // broken the table up, thus (tableLen+1)
                address_table = table.new_remaining_address_table(table_len + 1);
                continue;
            }

            // make the table
            table.make_table(db, 0, table_len - 1, self.auto_label_table, false);

            let table_byte_len = table.get_byte_length_range(0, table_len as i32 - 1, false);
            if let Ok(end_table_addr) = table.get_top_address().add_no_wrap(i64::from(table_byte_len) - 1) {
                let mut table_range = AddressSet::new();
                table_range.add_range(table.get_top_address(), &end_table_addr);
                db.code_defined(&table_range);
            }

            // put info bookmark in
            if self.create_bookmarks_enabled {
                db.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                    table.get_top_address(),
                    bookmark_type::ANALYSIS,
                    ADDRESS_TABLE_BOOKMARK_TYPENAME,
                    &format!("Address table[{table_len}] created"),
                );
            }

            // if all are valid code, disassemble
            let valid_code_list = table.get_function_entries(db, 0);
            if valid_code_list.len() >= table.get_number_address_entries() {
                let mut valid_code_set = AddressSet::new();
                for addr in &valid_code_list {
                    // set target context correctly. Target address will get
                    // aligned in DisassembleCmd
                    set_target_context_for_disassembly(db, addr.clone());

                    // even though they are valid code, don't do them if
                    // there is already code there.
                    if !ProgramHandles::of(db).lock().memory_contains(addr) {
                        valid_code_set.add_range(addr, addr);
                    }
                    // For Now, Never make functions from address tables,
                    // Could later be an option
                }
                // disassemble valid code
                if !valid_code_set.is_empty() {
                    db.request_analysis(DeferredAnalysis {
                        name: "Disassemble".to_string(),
                        priority: AnalysisPriority::data_type_propagation().before().priority(),
                        set: valid_code_set.clone(),
                        run: Arc::new(|db, set, monitor| {
                            DisassembleCommand::with_start_set(set.clone(), None, true).apply(db, monitor)
                        }),
                    });
                }
            }

            // There might be more to the table. Get a new smaller table.
            // This will skip one element in the table, that is assumed to have
            // broken the table up, thus (tableLen+1)
            address_table = table.new_remaining_address_table(table_len + 1);
            did_table = true;
        }
        Ok(did_table)
    }
}

impl AbstractAnalyzer for AddressTableAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        // only analyze programs with address spaces > 16 bits
        let Some(db) = program.as_program_db() else { return false };
        let addr_size = db.get_language().get_default_space().size();
        // if processor uses the low bit to change instruction modes, then allow offcut refs
        self.processor_has_low_bit_code.store(has_low_bit_code_mode_in_addr_values(program), Ordering::Relaxed);
        addr_size == 32 || addr_size == 64
    }

    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        // a probability calculation to decide to enable based on memory block bytes
        if self.minimum_table_size() == -1 {
            self.calculate_minimum_table_size(program);
        }
        self.minimum_table_size() != TOO_MANY_ENTRIES
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        if self.minimum_table_size() == -1 {
            self.calculate_minimum_table_size(program);
        }
        let Some(db) = program.as_program_db() else { return Ok(false) };
        self.added_to(db, set, monitor, true)
    }

    fn register_options(&self, options: &mut dyn Options, program: &dyn Program) {
        if self.minimum_table_size() == -1 {
            self.calculate_minimum_table_size(program);
        }
        options.register_option(
            Self::OPTION_NAME_MIN_TABLE_SIZE,
            Box::new(self.minimum_table_size()),
            None,
            "The minimum number of consecutive addresses that constitute an address table",
        );
        options.register_option(
            Self::OPTION_NAME_TABLE_ALIGNMENT,
            Box::new(self.table_alignment),
            None,
            "Only check for tables aligned to this number of bytes.",
        );
        options.register_option(
            Self::OPTION_NAME_PTR_ALIGNMENT,
            Box::new(self.ptr_alignment),
            None,
            "Only check for ptr table entries aligned to this number of bytes.",
        );
        options.register_option(
            Self::OPTION_NAME_AUTO_LABEL_TABLE,
            Box::new(self.auto_label_table),
            None,
            "Label the start of the table and each entry as part of the table.",
        );
        options.register_option(
            Self::OPTION_NAME_RELOCATION_GUIDE,
            Box::new(self.relocation_guide_enabled),
            None,
            "Select this check box to use relocation table entries to guide pointer analysis.",
        );
        options.register_option(
            Self::OPTION_NAME_ALLOW_OFFCUT_REFERENCES,
            Box::new(self.allow_offcut_references),
            None,
            "Allow table entries that are offcut references to defined data or instructions.",
        );
        options.register_option(
            Self::OPTION_NAME_MIN_POINTER_ADDR,
            Box::new(self.min_pointer_address),
            None,
            "Minimum Address that any value is considered a pointer",
        );
        options.register_option(
            Self::OPTION_NAME_MAX_POINTER_DIFF,
            Box::new(self.max_pointer_distance),
            None,
            "Maximum distance in bytes between pointers before the table is broken up.",
        );
        options.register_option(
            Self::OPTION_NAME_CREATE_BOOKMARKS,
            Box::new(self.create_bookmarks_enabled),
            None,
            "If checked, an analysis bookmark will be created at each location where an address table is constructed.",
        );
    }

    fn options_changed(&mut self, options: &dyn Options, program: &dyn Program) {
        if self.minimum_table_size() == -1 {
            self.calculate_minimum_table_size(program);
        }
        self.minimum_table_size
            .store(options.get_int(Self::OPTION_NAME_MIN_TABLE_SIZE, self.minimum_table_size()), Ordering::Relaxed);
        self.table_alignment = options.get_int(Self::OPTION_NAME_TABLE_ALIGNMENT, self.table_alignment);
        self.ptr_alignment = options.get_int(Self::OPTION_NAME_PTR_ALIGNMENT, self.ptr_alignment);
        self.auto_label_table = options.get_boolean(Self::OPTION_NAME_AUTO_LABEL_TABLE, self.auto_label_table);
        self.relocation_guide_enabled =
            options.get_boolean(Self::OPTION_NAME_RELOCATION_GUIDE, self.relocation_guide_enabled);
        self.allow_offcut_references =
            options.get_boolean(Self::OPTION_NAME_ALLOW_OFFCUT_REFERENCES, self.allow_offcut_references);
        self.min_pointer_address = options.get_long(Self::OPTION_NAME_MIN_POINTER_ADDR, self.min_pointer_address);
        self.max_pointer_distance = options.get_long(Self::OPTION_NAME_MAX_POINTER_DIFF, self.max_pointer_distance);
        self.create_bookmarks_enabled =
            options.get_boolean(Self::OPTION_NAME_CREATE_BOOKMARKS, self.create_bookmarks_enabled);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, run_added, x86_program, Block};
    use crate::app::services::analyzer::Analyzer;
    use crate::program::model::data::byte_data_type::ByteDataType;
    use crate::program::model::symbol::{RefType, SourceType};

    /// Pointers to `targets` (little endian, 8 bytes each), then a value that is no pointer.
    fn table_bytes(targets: &[u64]) -> Vec<u8> {
        let mut bytes: Vec<u8> = targets.iter().flat_map(|t| t.to_le_bytes()).collect();
        bytes.extend_from_slice(&[0xff; 8]);
        bytes
    }

    /// `.text` at 0x1000 (a `ret` at 0x1000 and 0x1010, `int3` elsewhere) and `.rodata` at 0x2000
    /// holding `table`.
    fn program(test: &str, table: &[u8]) -> Option<ProgramDB> {
        let mut code = vec![0xccu8; 0x40];
        code[0] = 0xc3;
        code[0x10] = 0xc3;
        x86_program(
            test,
            &[
                Block { name: ".text", start: 0x1000, bytes: &code, execute: true },
                Block { name: ".rodata", start: 0x2000, bytes: table, execute: false },
            ],
        )
    }

    fn data_row(db: &ProgramDB, offset: i64) -> Option<(i32, String)> {
        db.defined_data_at(&at(db, offset)).map(|d| (d.length() as i32, d.data_type().get_name()))
    }

    fn bookmark(db: &ProgramDB, offset: i64) -> Option<String> {
        db.get_bookmark_store()
            .read()
            .unwrap()
            .get_bookmark(&at(db, offset), bookmark_type::ANALYSIS, ADDRESS_TABLE_BOOKMARK_TYPENAME)
            .map(|b| b.comment().to_string())
    }

    #[test]
    fn a_run_of_pointers_becomes_cells_of_a_pointer_to_undefined_and_is_bookmarked() {
        let Some(mut db) = program(
            "a_run_of_pointers_becomes_cells_of_a_pointer_to_undefined",
            &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010]),
        ) else {
            return;
        };
        assert!(run_added(&mut AddressTableAnalyzer::new(), &mut db, None));
        for i in 0..4 {
            assert_eq!(data_row(&db, 0x2000 + 8 * i), Some((8, "undefined *".to_string())), "cell {i}");
        }
        // the value that is no pointer is left alone
        assert_eq!(data_row(&db, 0x2020), None);
        assert_eq!(bookmark(&db, 0x2000).as_deref(), Some("Address table[4] created"));
        // the targets are not made code by the analyzer (they were not code, and `getCodeUnitContaining`
        // is never null in memory, so nothing is disassembled)
        assert!(db.defined_data_at(&at(&db, 0x1000)).is_none());
    }

    #[test]
    fn a_run_shorter_than_the_minimum_table_size_is_left_alone() {
        let Some(mut db) = program("a_run_shorter_than_the_minimum_table_size", &table_bytes(&[0x1000])) else {
            return;
        };
        run_added(&mut AddressTableAnalyzer::new(), &mut db, None);
        assert_eq!(data_row(&db, 0x2000), None);
        assert_eq!(bookmark(&db, 0x2000), None);
    }

    #[test]
    fn a_reference_in_the_middle_splits_the_table_in_two() {
        let Some(mut db) = program(
            "a_reference_in_the_middle_splits_the_table_in_two",
            &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010, 0x1000]),
        ) else {
            return;
        };
        // `names[]` and `op_table[]` of shapes.c: code refers to the start of the second array
        let _ = db.get_reference_store().write().unwrap().add_memory_reference(
            at(&db, 0x1020),
            at(&db, 0x2010),
            RefType::Data,
            SourceType::Analysis,
            0,
        );
        run_added(&mut AddressTableAnalyzer::new(), &mut db, None);
        // the first table is made by the call; the search for the rest is the one-time analysis
        assert_eq!(bookmark(&db, 0x2000).as_deref(), Some("Address table[2] created"));
        assert_eq!(bookmark(&db, 0x2010), None);
        run_requests(&db);
        assert_eq!(bookmark(&db, 0x2010).as_deref(), Some("Address table[3] created"));
        for i in 0..5 {
            assert_eq!(data_row(&db, 0x2000 + 8 * i), Some((8, "undefined *".to_string())), "cell {i}");
        }
    }

    #[test]
    fn undefined_data_in_the_way_is_replaced_but_other_data_stops_the_table() {
        let Some(mut db) = program(
            "undefined_data_in_the_way_is_replaced",
            &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010]),
        ) else {
            return;
        };
        // an array of `undefined1` (the loader's, over `.data.rel.ro`) is replaced by the pointers
        db.create_data(
            &at(&db, 0x2000),
            Arc::new(
                crate::program::model::data::array_data_type::ArrayDataType::new(
                    Arc::new(crate::program::model::data::undefined1_data_type::Undefined1DataType::new(None))
                        as Arc<dyn crate::program::model::data::data_type::DataType>,
                    16,
                )
                .unwrap(),
            ),
        )
        .unwrap();
        // a byte (defined, not undefined) at the third cell ends the table before it
        db.create_data(&at(&db, 0x2010), ByteDataType::data_type()).unwrap();
        run_added(&mut AddressTableAnalyzer::new(), &mut db, None);
        assert_eq!(data_row(&db, 0x2000), Some((8, "undefined *".to_string())));
        assert_eq!(data_row(&db, 0x2008), Some((8, "undefined *".to_string())));
        assert_eq!(data_row(&db, 0x2010), Some((1, "byte".to_string())));
        assert_eq!(bookmark(&db, 0x2000).as_deref(), Some("Address table[2] created"));
    }

    #[test]
    fn a_pointer_into_the_middle_of_an_instruction_ends_the_table() {
        let Some(mut db) = program(
            "a_pointer_into_the_middle_of_an_instruction_ends_the_table",
            &table_bytes(&[0x1000, 0x1010, 0x1021, 0x1000]),
        ) else {
            return;
        };
        // 0x1020: mov eax, 0 (5 bytes), so 0x1021 is inside it
        {
            let memory = db.get_memory();
            let mut memory = memory.write().unwrap();
            memory.set_bytes(&at(&db, 0x1020), &[0xb8, 0, 0, 0, 0, 0xc3]).unwrap();
        }
        disassemble(&db, 0x1020);
        run_added(&mut AddressTableAnalyzer::new(), &mut db, None);
        assert_eq!(bookmark(&db, 0x2000).as_deref(), Some("Address table[2] created"));
        assert_eq!(data_row(&db, 0x2000), Some((8, "undefined *".to_string())));
        assert_eq!(data_row(&db, 0x2008), Some((8, "undefined *".to_string())));
        assert_eq!(data_row(&db, 0x2010), None);
    }

    #[test]
    fn a_second_run_does_not_make_the_table_again() {
        let Some(mut db) = program("a_second_run_does_not_make_the_table_again", &table_bytes(&[0x1000, 0x1010, 0x1000]))
        else {
            return;
        };
        let mut analyzer = AddressTableAnalyzer::new();
        run_added(&mut analyzer, &mut db, None);
        assert_eq!(bookmark(&db, 0x2000).as_deref(), Some("Address table[3] created"));
        // the cells are pointers now: the second run finds the same table, the bookmark stops it
        run_added(&mut analyzer, &mut db, None);
        assert_eq!(bookmark(&db, 0x2000).as_deref(), Some("Address table[3] created"));
        assert_eq!(data_row(&db, 0x2010), Some((8, "undefined *".to_string())));
    }

    #[test]
    fn bookmarks_can_be_turned_off() {
        let Some(mut db) = program("bookmarks_can_be_turned_off", &table_bytes(&[0x1000, 0x1010, 0x1000])) else {
            return;
        };
        let mut analyzer = AddressTableAnalyzer::new();
        analyzer.create_bookmarks_enabled = false;
        run_added(&mut analyzer, &mut db, None);
        assert_eq!(data_row(&db, 0x2000), Some((8, "undefined *".to_string())));
        assert_eq!(bookmark(&db, 0x2000), None);
    }

    #[test]
    fn the_analyzer_is_on_by_default_for_a_small_program_and_needs_a_32_or_64_bit_space() {
        let Some(db) = program("the_analyzer_is_on_by_default_for_a_small_program", &table_bytes(&[0x1000, 0x1010])) else {
            return;
        };
        let analyzer = AddressTableAnalyzer::new();
        assert!(AbstractAnalyzer::get_default_enablement(&analyzer, &db));
        assert!(AbstractAnalyzer::can_analyze(&analyzer, &db));
        // `Minimum Table Size` is the threshold of valid pointers in a row, at least two
        assert_eq!(analyzer.minimum_table_size(), 2);
        assert_eq!(Analyzer::get_name(&analyzer), "Create Address Tables");
    }

    #[test]
    fn a_unicode_string_is_not_part_of_a_table() {
        // the "pointers" are the bytes of the UTF-16 string "Hello World": 00 48 00 65 ... no pointer
        // is made out of text
        let mut text: Vec<u8> = Vec::new();
        for c in "Hello World, text".chars() {
            text.extend_from_slice(&(c as u16).to_le_bytes());
        }
        text.extend_from_slice(&[0, 0]);
        let Some(mut db) = program("a_unicode_string_is_not_part_of_a_table", &text) else { return };
        run_added(&mut AddressTableAnalyzer::new(), &mut db, None);
        assert_eq!(data_row(&db, 0x2000), None);
    }

    /// What the analyzer asked the manager for: the deferred analyses, run in order until none is
    /// left (a one-time analysis may ask for more). Returns their names.
    fn run_requests(db: &ProgramDB) -> Vec<String> {
        let mut names = Vec::new();
        loop {
            let requests = db.take_deferred_analyses();
            if requests.is_empty() {
                return names;
            }
            for request in requests {
                names.push(request.name.clone());
                (request.run)(db, &request.set, &crate::util::task::DummyMonitor);
            }
        }
    }

    #[test]
    fn the_rest_of_the_set_is_a_one_time_analysis_after_the_first_table() {
        // two tables with a value that is no pointer between them
        let mut bytes = table_bytes(&[0x1000, 0x1010]);
        bytes.extend(table_bytes(&[0x1000, 0x1010, 0x1000]));
        let Some(mut db) = program("the_rest_of_the_set_is_a_one_time_analysis", &bytes) else { return };
        run_added(&mut AddressTableAnalyzer::new(), &mut db, None);
        // the search stopped after the first table, as `while (!didTable ...)` does
        assert_eq!(bookmark(&db, 0x2000).as_deref(), Some("Address table[2] created"));
        assert_eq!(bookmark(&db, 0x2018), None);
        assert_eq!(data_row(&db, 0x2018), None);

        let requests = db.take_deferred_analyses();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.name, "Create Address Tables - One Time");
        assert_eq!(request.priority, AnalysisPriority::data_type_propagation().before().priority());
        assert!(request.set.contains(&at(&db, 0x2018)));
        assert!(!request.set.contains(&at(&db, 0x2000)), "what was searched is not asked for again");

        // the one-time run finds the second table
        assert!((request.run)(&db, &request.set, &crate::util::task::DummyMonitor));
        assert_eq!(bookmark(&db, 0x2018).as_deref(), Some("Address table[3] created"));
        assert_eq!(data_row(&db, 0x2018), Some((8, "undefined *".to_string())));
        // that run made a table too, so what follows it is searched once more, and finds nothing
        assert_eq!(run_requests(&db), vec!["Create Address Tables - One Time".to_string()]);
        assert_eq!(bookmark(&db, 0x2000).as_deref(), Some("Address table[2] created"));
    }

    #[test]
    fn a_search_that_finds_no_table_schedules_nothing() {
        let Some(mut db) = program("a_search_that_finds_no_table_schedules_nothing", &table_bytes(&[0x1000])) else {
            return;
        };
        run_added(&mut AddressTableAnalyzer::new(), &mut db, None);
        assert!(db.take_deferred_analyses().is_empty());
    }

    #[test]
    fn the_table_is_reported_to_the_manager_as_code_defined() {
        let Some(mut db) = program(
            "the_table_is_reported_to_the_manager_as_code_defined",
            &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010]),
        ) else {
            return;
        };
        let _ = Program::take_analysis_changes(&db);
        run_added(&mut AddressTableAnalyzer::new(), &mut db, None);
        // `mgr.codeDefined(new AddressSet(startTableAddr, endTableAddr))`: the four cells, not the
        // value after them
        let changes = Program::take_analysis_changes(&db);
        assert!(changes.code_added.contains(&at(&db, 0x2000)));
        assert!(changes.code_added.contains(&at(&db, 0x201f)));
        assert!(!changes.code_added.contains(&at(&db, 0x2020)));
        // reported once
        assert!(Program::take_analysis_changes(&db).code_added.is_empty());
    }
}
