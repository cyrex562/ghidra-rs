//! Port of `ghidra.app.plugin.core.disassembler.AddressTable`: a run of pointers in memory (a
//! jump or call table, a vtable) found by [`AddressTable::get_entry`], and the creation of the
//! pointer data for it.
//!
//! # Shape
//!
//! Java declares a concrete class nothing extends, so this is a struct (`shape_rules.py`: R14).
//! It reads the program through its stores, each locked only for the one query (the global lock
//! order is functions, symbols, listing, references, and no two are held at once outside
//! [`ProgramHandles::lock`]).
//!
//! # Not ported
//!
//! * `createSwitchTable` with `labelTable`, `fixupFunctionBody`, `disassemble`, the in-progress
//!   marker and `isFunctionTable`/`getTableTypeString`: they build a switch
//!   statement out of mnemonic references and `AddLabelCmd`s. [`OperandReferenceAnalyzer`] only
//!   asks for them when its `Switch Table References` option (off by default) is on.
//! * Shifted pointers (`ShiftedAddressDataType`, `getPointerShift`): the program's data
//!   organization is not reachable from a [`ProgramDB`], so no pointer is shifted (the shift is 0
//!   on every processor whose programs this port imports).
//!
//! [`OperandReferenceAnalyzer`]: crate::app::plugin::core::analysis::operand_reference_analyzer::OperandReferenceAnalyzer

use std::collections::HashSet;
use std::sync::Arc;

use crate::app::plugin::core::disassembler::entry_point_analyzer::execute_set;
use crate::app::util::pseudo_disassembler::{has_low_bit_code_mode_in_addr_values, PseudoDisassembler};
use crate::program::database::mem::MemoryMapDB;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::{Instr, ProgramHandles};
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::default_data_type::DefaultDataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::lang::language::Language as _;
use crate::program::model::listing::Program;
use crate::program::model::mem::{Memory, MemoryBlock};
use crate::program::model::symbol::{Reference as _, SourceType, SymbolTable};
use crate::util::task::TaskMonitor;

/// `AddressTable.BILLION_CASES`: one billion cases for the probability calculation.
pub const BILLION_CASES: i64 = 1024 * 1024 * 1024;
/// `AddressTable.TOO_MANY_ENTRIES`: too big of a table.
pub const TOO_MANY_ENTRIES: i32 = 1024 * 1024;
/// `AddressTable.MINIMUM_SAFE_ADDRESS`: the default minimum address that should be considered an
/// address.
pub const MINIMUM_SAFE_ADDRESS: i64 = 1024;

const NAME_PREFIX: &str = "AddrTable";
const INDEX_PREFIX: &str = "IndexToAddrTable";

/// A table of addresses in memory. Port of `AddressTable`.
#[derive(Debug, Clone)]
pub struct AddressTable {
    top_address: Address,
    table_elements: Vec<Address>,
    top_index_address: Option<Address>,
    index_len: i32,
    skip_amount: i32,
    negative_table: bool,
    addr_size: i32,
}

impl AddressTable {
    /// An address table of `table_elements` at `top_address`, entries `addr_byte_size` bytes
    /// each, `skip_amount` bytes apart. Port of the constructor with no index.
    pub fn new(top_address: Address, table_elements: Vec<Address>, addr_byte_size: i32, skip_amount: i32) -> Self {
        Self::with_index(top_address, table_elements, None, 0, addr_byte_size, skip_amount)
    }

    /// An address table with a secondary index (`index_len` bytes at `top_index_address`) into
    /// the table entries. Port of the constructor with an index.
    pub fn with_index(
        top_address: Address,
        table_elements: Vec<Address>,
        top_index_address: Option<Address>,
        index_len: i32,
        addr_byte_size: i32,
        skip_amount: i32,
    ) -> Self {
        AddressTable {
            top_address,
            table_elements,
            top_index_address,
            index_len,
            skip_amount,
            negative_table: false,
            addr_size: addr_byte_size,
        }
    }

    /// A new table of the entries from `start_pos` on, or `None` if there is an index, or no such
    /// entries. Port of `newRemainingAddressTable`.
    pub fn new_remaining_address_table(&self, start_pos: usize) -> Option<AddressTable> {
        if self.top_index_address.is_some() {
            return None;
        }
        if start_pos == 0 || start_pos >= self.table_elements.len() {
            return None;
        }
        let byte_length = self.get_byte_length_range(0, start_pos as i32 - 1, false);
        let new_top = self.top_address.add_wrap(i64::from(byte_length));
        Some(AddressTable::new(new_top, self.table_elements[start_pos..].to_vec(), self.addr_size, self.skip_amount))
    }

    /// The first address of the address table.
    pub fn get_top_address(&self) -> &Address {
        &self.top_address
    }

    /// The byte length of this table in memory, its index included.
    pub fn get_byte_length(&self) -> i32 {
        let mut length = self.table_elements.len() as i32 * self.addr_size;
        // if there is an index table after this table
        if self.top_index_address.is_some() {
            length += self.index_len;
        }
        length
    }

    /// The byte length of entries `start..=end`, plus the index when `include_index`.
    pub fn get_byte_length_range(&self, start: i32, end: i32, include_index: bool) -> i32 {
        let mut length = ((end - start) + 1) * self.addr_size;
        if include_index && self.top_index_address.is_some() {
            length += self.index_len;
        }
        length
    }

    /// The number of address table entries.
    pub fn get_number_address_entries(&self) -> usize {
        self.table_elements.len()
    }

    /// The addresses the entries hold.
    pub fn get_table_elements(&self) -> &[Address] {
        &self.table_elements
    }

    /// The top address of the index table following the address table, if any.
    pub fn get_top_index_address(&self) -> Option<&Address> {
        self.top_index_address.as_ref()
    }

    /// The number of entries in the index table, if found.
    pub fn get_index_length(&self) -> i32 {
        self.index_len
    }

    /// A generic name for the table, from its start and `offset_len` entries.
    pub fn get_table_name(&self, offset_len: i32) -> String {
        format!("{NAME_PREFIX}{}", self.top_address.add_wrap(i64::from(offset_len * self.addr_size)))
    }

    /// A generic name for the index to the table.
    pub fn get_index_name(&self, offset_len: i32) -> String {
        format!("{INDEX_PREFIX}{}", self.top_address.add_wrap(i64::from(offset_len * self.addr_size)))
    }

    /// The prefix of the label of an address table element: "AddrTable", the address `offset_len`
    /// entries from the top, then "Element".
    pub fn get_element_prefix(&self, offset_len: i32) -> String {
        format!("{NAME_PREFIX}{}Element", self.top_address.add_wrap(i64::from(offset_len * self.addr_size)))
    }

    /// Sets whether this is a negatively indexed table.
    pub fn set_negative_table(&mut self, is_negative: bool) {
        self.negative_table = is_negative;
    }

    /// Whether this is a negatively indexed table.
    pub fn is_negative_table(&self) -> bool {
        self.negative_table
    }

    /// Changes entry `i` to `address`; out of range is ignored.
    pub fn change_entry(&mut self, i: usize, address: Address) {
        if let Some(entry) = self.table_elements.get_mut(i) {
            *entry = address;
        }
    }

    /// Truncates the table to `table_len` entries.
    pub fn truncate(&mut self, table_len: usize) {
        self.table_elements.truncate(table_len);
    }

    /// The entries from `offset` on that are valid code: those that start an instruction already,
    /// and those that are undefined and disassemble as valid code (an entry outside executable
    /// memory, in the middle of an instruction or in defined data is left out). Port of
    /// `getFunctionEntries`.
    pub fn get_function_entries(&self, program: &ProgramDB, offset: usize) -> Vec<Address> {
        let mut pdis = PseudoDisassembler::new(program);
        let mut disassemble_list = Vec::new();

        // get the set of addresses that are marked executable
        let exec_set = execute_set(program);
        let exec_set = (!exec_set.is_empty()).then_some(exec_set);

        let handles = ProgramHandles::of(program);

        // check all addresses for valid pointers
        for test_addr in self.table_elements.iter().skip(offset) {
            if exec_set.as_ref().is_some_and(|set| !set.contains(test_addr)) {
                continue;
            }
            // if it is already an instruction, assume it is valid.
            let instruction = handles.lock().instruction_containing(test_addr);
            if let Some(instr) = instruction {
                // doesn't start the instruction, not valid
                if instr.min == *test_addr {
                    disassemble_list.push(test_addr.clone());
                }
                continue;
            }
            if handles.lock().data_containing(test_addr).is_some() {
                continue;
            }
            if pdis.is_valid_code(test_addr) {
                disassemble_list.push(test_addr.clone());
            }
        }
        disassemble_list
    }

    /// The addresses the table consumes.
    pub fn get_table_body(&self) -> AddressSet {
        let mut set = AddressSet::new();
        let length = i64::from(self.get_byte_length());
        if length > 0 {
            set.add_range(&self.top_address, &self.top_address.add_wrap(length - 1));
        }
        if let Some(index) = &self.top_index_address {
            if self.index_len > 0 {
                set.add_range(index, &index.add_wrap(i64::from(self.index_len) - 1));
            }
        }
        set
    }

    /// Makes the table (entries `start..=end`, clamped to the table) as pointer data, with the
    /// index when `create_index` and labels when `auto_label`. Port of
    /// `makeTable(Program, int, int, boolean, boolean)`; false if existing data is in the way.
    pub fn make_table(
        &self,
        program: &ProgramDB,
        start: usize,
        end: usize,
        create_index: bool,
        auto_label: bool,
    ) -> bool {
        let last = self.table_elements.len().saturating_sub(1);
        let end = end.min(last).max(start);
        let len = end - start + 1;
        let current_address = self.top_address.add_wrap((start as i64) * i64::from(self.addr_size));

        // `new PointerDataType(DataType.DEFAULT, dtm)` (unsized, so the listing gives it the
        // program's pointer size), or of `addrSize` bytes if that is not the pointer size
        let length = if self.addr_size == program.get_language().get_default_space().pointer_size() {
            -1
        } else {
            self.addr_size
        };
        let Ok(pointer) = PointerDataType::new_with(Some(DefaultDataType::data_type()), length, None) else {
            return false;
        };
        let pointer: Arc<dyn DataType> = Arc::new(pointer);

        // check to make sure there is no existing things overlapping the table or the index
        let mut total_len = len as i64 * i64::from(self.addr_size) + i64::from(self.skip_amount);
        if create_index {
            total_len += i64::from(self.get_index_length());
        }
        let listing = program.get_listing_store();
        let check_end = current_address.add_wrap(total_len - 1);
        let undefined = listing.read().unwrap_or_else(|p| p.into_inner()).is_undefined(&current_address, &check_end);
        if !undefined {
            let handles = ProgramHandles::of(program);
            let view = handles.lock();
            for k in 0..total_len {
                let at = current_address.add_wrap(k);
                match view.data_containing(&at) {
                    // `Listing.getDataContaining` answers an undefined `Data` for loaded bytes that
                    // are neither instruction nor defined data (ok, it could be a pointer), and
                    // `null` for an instruction or an address outside memory
                    None => {
                        if view.instruction_containing(&at).is_some() || !view.memory_contains(&at) {
                            return false;
                        }
                    }
                    Some(data) => {
                        if !(data.is_pointer() || is_undefined_data_type(data.data_type().as_ref())) {
                            return false;
                        }
                    }
                }
            }
        }

        //  make the pointers
        let mut new_address = current_address.clone();
        for _ in 0..len {
            // `DataUtilities.createData(..., CLEAR_ALL_UNDEFINED_CONFLICT_DATA)`: the undefined data
            // in the way goes; a unit that still cannot be made (`CodeUnitInsertionException`) is
            // skipped
            let _ = program.create_data_clearing_undefined(&new_address, pointer.clone());
            new_address = new_address.add_wrap(i64::from(self.addr_size + self.skip_amount));
        }

        if create_index {
            self.create_table_index(program);
        }
        if auto_label {
            self.set_labels(program, &current_address, start as i32);
        }
        true
    }

    /// Creates the index array of this table, if it has an index. Port of `createTableIndex`.
    pub fn create_table_index(&self, program: &ProgramDB) {
        let Some(top_index) = &self.top_index_address else { return };
        let Ok(array) = ArrayDataType::new(ByteDataType::data_type(), self.index_len) else { return };
        let _ = program.create_data(top_index, Arc::new(array));
    }

    /// `setLabels`: names the table (and its index) unless something with a real name is there.
    /// A symbol named like a table or index label is not renamed (a stored symbol cannot be
    /// renamed through the shared handle the symbol table returns).
    fn set_labels(&self, program: &ProgramDB, current_address: &Address, offset: i32) {
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
        let mut label = |at: &Address, name: String| {
            let unnamed = match symbols.get_primary_symbol(at).ok().flatten() {
                None => true,
                Some(sym) => sym.is_dynamic(),
            };
            if unnamed {
                // a duplicate name or invalid input leaves the table unlabeled, as in Java
                let _ = symbols.create_label(at, &name, SourceType::Analysis);
            }
        };
        // Label table
        label(current_address, self.get_table_name(offset));
        // Label table index if there is one
        if let Some(index) = &self.top_index_address {
            label(index, self.get_index_name(offset));
        }
    }

    /// The address table at `top_addr`, or `None` if no valid table exists there; the full form
    /// of `getEntry` with no index search and shifted addresses off (see the module docs).
    /// Port of `getEntry(Program, Address, TaskMonitor, boolean, int, int, int, long, boolean)`.
    #[allow(clippy::too_many_arguments)]
    pub fn get_entry(
        program: &ProgramDB,
        top_addr: &Address,
        monitor: &dyn TaskMonitor,
        check_existing: bool,
        minimum_table_size: usize,
        alignment: i32,
        skip_amount: i32,
        min_address_offset: i64,
        use_relocation_table: bool,
    ) -> Option<AddressTable> {
        Self::get_entry_with_index(
            program,
            top_addr,
            monitor,
            check_existing,
            minimum_table_size,
            alignment,
            skip_amount,
            min_address_offset,
            false,
            use_relocation_table,
        )
    }

    /// As [`AddressTable::get_entry`], also searching for a single-byte index table after the
    /// address table when `check_for_index`. Port of `getEntry(Program, Address, TaskMonitor,
    /// boolean, int, int, int, long, boolean, boolean, boolean)`.
    #[allow(clippy::too_many_arguments)]
    pub fn get_entry_with_index(
        program: &ProgramDB,
        top_addr: &Address,
        monitor: &dyn TaskMonitor,
        check_existing: bool,
        minimum_table_size: usize,
        alignment: i32,
        skip_amount: i32,
        min_address_offset: i64,
        check_for_index: bool,
        use_relocation_table: bool,
    ) -> Option<AddressTable> {
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        let handles = ProgramHandles::of(program);

        // if the address doesn't start on the processors instruction alignment
        //   it shouldn't be the start of a table
        let lang_alignment = program.get_language().get_instruction_alignment();
        let mut alignment = alignment;
        if alignment < 1 && lang_alignment != 1 {
            alignment = lang_alignment;
        }
        if !(1..=8).contains(&alignment) {
            alignment = 1;
        }
        if top_addr.offset() % i64::from(alignment) != 0 {
            return None;
        }

        let range = memory_range_containing(memory.as_ref(), top_addr)?;
        let (range_min, range_max) = range;

        let mut array_elements: Vec<Address> = Vec::new();
        let mut array_entries: HashSet<Address> = HashSet::new();

        let mut count: usize = 0;
        let mut current_addr = top_addr.clone();
        let addr_size = top_addr.space().pointer_size();
        let space = top_addr.space().clone();
        let mut pointer_set = AddressSet::new(); // where address pointers are - minus skip_amount

        while !monitor.is_cancelled() && current_addr >= range_min && current_addr <= range_max {
            // get the value in address form of the bytes at the current address
            let mut buf = [0u8; 8];
            let size = match addr_size {
                3 | 4 => 4usize,
                8 => 8,
                _ => 0,
            };
            if size > 0 {
                if memory.get_bytes(&current_addr, &mut buf[..size]) != size {
                    break;
                }
            }
            let addr_long: i64 = if size == 0 {
                0
            } else if memory.is_big_endian() {
                buf[..size].iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)) as i64
            } else {
                buf[..size].iter().rev().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)) as i64
            };
            let Ok(test_addr) = space.checked_address(addr_long) else { break };

            // if this shouldn't be considered an address because it is too low in memory!
            if addr_long > 0 && addr_long < min_address_offset {
                break;
            }
            // test that the value isn't 0
            //    May be bad if an address table has a 0 in it, but normally
            //    0 is not found in memory anyway, so better to be conservative
            if addr_long == 0 {
                break;
            }
            // if the address isn't valid for this processors alignment
            if test_addr.offset() % i64::from(alignment) != 0 {
                break;
            }
            // See if the tested address is contained in memory
            if !memory.contains(&test_addr) {
                break;
            }
            // If the program is relocatable, and this address is not one of the relocations
            //   can't be a pointer
            if use_relocation_table && !is_valid_relocation_address(program, &current_addr) {
                break;
            }
            // if there is a ref in the middle of the table, then isn't a table, stops here...
            if count > 1
                && (handles.lock().references.reference_count_to(&current_addr) > 0
                    || program
                        .get_symbol_table()
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .is_external_entry_point(&current_addr)
                        .unwrap_or(false))
            {
                break;
            }
            // also check what the address pointer points to, if the thing
            //   existing there doesn't jibe with the pointer, don't do it.
            if check_existing && check_for_collision_at_target(program, &test_addr) {
                break;
            }

            // add the valid address to the list and increment past it
            array_elements.push(test_addr);
            array_entries.insert(current_addr.clone());
            let Ok(last_byte) = current_addr.add(i64::from(addr_size) - 1) else { break };
            pointer_set.add_range(&current_addr, &last_byte);
            let Ok(next) = current_addr.add(i64::from(addr_size + skip_amount)) else { break };
            current_addr = next;
            count += 1;
        }

        // if table too small, don't even check later...
        if count < minimum_table_size {
            return None;
        }

        // Any reference or symbol breaks the address table.
        // Find the next reference after this address and adjust the table size if needed.
        let entry_len = i64::from(addr_size + skip_amount);
        let next_sym_addr = match top_addr.add(1) {
            Ok(from) => {
                let to = top_addr.space().max_address();
                let view = handles.lock();
                let found = view.references.destination_addresses(&from, &to).next().cloned();
                drop(view);
                // an external entry point is a reference destination too (`EXT_FROM_ADDRESS`)
                let entry_point = program
                    .get_symbol_table()
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .next_external_entry_point(&from);
                match (found, entry_point) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                }
            }
            Err(_) => None,
        };
        let end_addr = top_addr.add_wrap(count as i64 * entry_len);
        if let Some(next_sym) = &next_sym_addr {
            if *next_sym < end_addr {
                count = (next_sym.subtract(top_addr) / entry_len) as usize;
            }
        }
        if count < minimum_table_size {
            return None;
        }

        // iterate over defined codeunits in pointerSet
        if check_existing {
            {
                let view = handles.lock();
                let containing = view
                    .instruction_containing(top_addr)
                    .map(|i| (i.min.clone(), true))
                    .or_else(|| view.data_containing(top_addr).map(|d| (d.address().clone(), false)));
                if let Some((min, is_instruction)) = containing {
                    if min != *top_addr {
                        return None;
                    }
                    // if instruction at topAddr, then this not a good table, data is OK
                    if is_instruction {
                        return None;
                    }
                }

                // get next instruction, restrict table to before instruction
                let end_addr = top_addr.add_wrap(count as i64 * entry_len);
                if let Some(instruction_after) = view.instruction_after(top_addr) {
                    if instruction_after.min < end_addr {
                        count = (instruction_after.min.subtract(top_addr) / entry_len) as usize;
                    }
                }
            }
            if count < minimum_table_size {
                return None;
            }

            // look for defined data that isn't already a pointer that doesn't align with
            //  the tables pointer starts
            let end_addr = top_addr.add_wrap(count as i64 * entry_len - 1);
            let defined: Vec<_> = {
                let view = handles.lock();
                view.listing
                    .defined_data_in(top_addr, &end_addr)
                    .map(|d| (d.address().clone(), d.max_address(), d.is_pointer(), is_undefined_data_type(d.data_type().as_ref())))
                    .collect()
            };
            for (data_addr, data_max, is_pointer, undefined) in defined {
                if data_addr > end_addr {
                    break;
                }
                // data found at start of pointer
                if array_entries.contains(&data_addr) && is_pointer {
                    // if pointer, OK
                    continue;
                }
                // undefined data is OK, could be a pointer
                if undefined {
                    continue;
                }
                // data intersects, calculate valid entries and stop looking
                if pointer_set.intersects_range(&data_addr, &data_max) {
                    count = (data_addr.subtract(top_addr) / entry_len) as usize;
                    break;
                }
            }
        }

        if count < minimum_table_size {
            return None;
        }

        let mut current_addr = top_addr.add_wrap(count as i64 * entry_len);
        array_elements.truncate(count);
        let table_elements = array_elements;

        // Don't check if the table is too large
        // (Java: only small tables should be found; searching further is for the address table
        // searcher)
        if check_for_index && count < 128 {
            // figure out the address immediately after the table
            let top_index_addr = current_addr.clone();
            // check for tableElement that is closest to the bottom of the address table
            // to determine the max size of the index array
            let mut max_index_size: i64 = 100_000;
            for table_element in &table_elements {
                let mut temp = table_element.subtract(&top_index_addr);
                // this is the case where at least one of the elements is before the table
                // make temp the size of the rest of the memory segment - if it is larger than the
                // current maxIndexSize it will get overwritten in the next if statement
                if temp < 0 {
                    temp = match memory.get_block(&top_index_addr) {
                        None => 0,
                        Some(block) => block.get_end().subtract(&top_index_addr),
                    };
                }
                if temp < max_index_size {
                    max_index_size = temp;
                }
            }

            // search for index after the table
            let mut num_index_bytes: i64 = 0;
            let mut num_zero_bytes: i64 = 0;
            let mut is_index = max_index_size != 0;
            while is_index && num_index_bytes < max_index_size {
                let Ok(b) = memory.get_byte(&current_addr) else { break };
                if i64::from(b) < count as i64 {
                    num_index_bytes += 1;
                    if b == 0 {
                        num_zero_bytes += 1;
                    }
                } else {
                    is_index = false;
                }
                match current_addr.next() {
                    Ok(next) => current_addr = next,
                    Err(_) => break,
                }
            }
            // no more than 100 zeros, for huge runs of zeros followed by a valid index value
            if num_index_bytes >= count as i64 && num_zero_bytes < num_index_bytes && num_zero_bytes < 100 {
                return Some(AddressTable::with_index(
                    top_addr.clone(),
                    table_elements,
                    Some(top_index_addr),
                    num_index_bytes as i32,
                    addr_size,
                    skip_amount,
                ));
            }
        }
        Some(AddressTable::with_index(top_addr.clone(), table_elements, None, 0, addr_size, skip_amount))
    }

    /// The number of valid pointers in a row that make a table a 1-in-`one_in_number_of_cases`
    /// chance of being random bytes. Port of `getThresholdRunOfValidPointers`.
    pub fn get_threshold_run_of_valid_pointers(program: &ProgramDB, one_in_number_of_cases: i64) -> i32 {
        // find the valid blocks
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        let mut byte_count = 0.0f64;
        for block in memory.get_blocks() {
            // the overlay blocks (a debug section, a symbol table) are not in the address space
            if block.get_start().space().is_overlay_space() {
                continue;
            }
            byte_count += block.get_size() as f64;
        }

        // get the size of the space
        let bit_size = f64::from(program.get_language().get_default_space().pointer_size() * 8);
        let byte_size = 2.0f64.powf(bit_size).ceil();

        if byte_count >= byte_size {
            return TOO_MANY_ENTRIES; // Need many in a row!
        }

        let threshold = 1.0 / (one_in_number_of_cases as f64); // 1 in a billion chance

        // calculate the number of items needed in a row
        let number_in_row_needed = (threshold.ln() / (byte_count / byte_size).ln()).ceil();
        number_in_row_needed as i32
    }
}

/// `Undefined.isUndefined(dt)` (the release): the default data type, one of `undefined1`..
/// `undefined8`, or an array of them (`isUndefinedArray`; the development snapshot's analyzers
/// only asked `instanceof Undefined`).
pub(crate) fn is_undefined_data_type(data_type: &dyn DataType) -> bool {
    if data_type.is_default_data_type() || data_type.is_undefined_type() {
        return true;
    }
    data_type.as_array().is_some_and(|array| {
        let element = array.get_data_type();
        element.is_undefined_type() || element.is_default_data_type()
    })
}

/// The first and last address of the contiguous memory containing `addr`
/// (`Memory.getRangeContaining`), or `None` if `addr` is not in memory.
fn memory_range_containing(memory: &dyn Memory, addr: &Address) -> Option<(Address, Address)> {
    let mut set = AddressSet::new();
    for block in memory.get_blocks() {
        set.add_range(&block.get_start(), &block.get_end());
    }
    set.range_containing(addr).map(|r| (r.min_address().clone(), r.max_address().clone()))
}

/// Whether `target` may hold a pointer by the relocation table: a relocatable program with
/// relocations has pointers only where it relocates. A program with no relocation table is not
/// relocatable.
pub(crate) fn is_valid_relocation_address(program: &ProgramDB, target: &Address) -> bool {
    let Some(table) = Program::get_relocation_table(program) else { return true };
    if table.is_relocatable() && table.get_size() != 0 && !table.has_relocation(target) {
        return false;
    }
    true
}

/// `checkForCollisionAtTarget`: whether the thing at `test_addr` is inconsistent with a pointer
/// to it.
fn check_for_collision_at_target(program: &ProgramDB, test_addr: &Address) -> bool {
    let allow_offcut_code = has_low_bit_code_mode_in_addr_values(program);
    let handles = ProgramHandles::of(program);
    let (instr, fall_from, references): (Instr, Option<Address>, _) = {
        let view = handles.lock();
        // if the pointer is into the middle of code
        let Some(instr) = view.instruction_containing(test_addr) else { return false };
        let fall_from = view.fall_from(&instr);
        (instr, fall_from, view.references_to(test_addr))
    };
    // in the middle of an instruction
    if is_offcut_reference(test_addr, &instr.min, allow_offcut_code) {
        return true;
    }
    // instruction has a fall from
    if fall_from.is_some() {
        return true;
    }
    // check in the middle of a function
    let function = crate::app::cmd::function::create_function_cmd::function_containing(program, test_addr);
    if let Some(function) = function {
        if is_offcut_reference(test_addr, function.entry(), allow_offcut_code) {
            // check all the references to this place, If they are all data
            // ptrs, and non-computed Jumps references
            // then it could be a shared Return routine. Let it go through
            for reference in references {
                let reference_type = reference.reference_type();
                if reference_type.is_data() {
                    return false;
                }
                if reference_type.is_jump() && !reference_type.is_computed() {
                    return false;
                }
            }
            return true;
        }
    }
    false
}

fn is_offcut_reference(test_addr: &Address, target: &Address, processor_uses_low_bit_for_code: bool) -> bool {
    if test_addr == target {
        return false;
    }
    // allow 1 byte offcut
    if processor_uses_low_bit_for_code && target.is_successor(test_addr) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
    use crate::util::task::DummyMonitor;

    #[test]
    fn undefined_covers_the_default_type_undefined_n_and_arrays_of_them() {
        use crate::program::model::data::default_data_type::DefaultDataType;
        use crate::program::model::data::undefined1_data_type::Undefined1DataType;
        assert!(is_undefined_data_type(&Undefined1DataType::new(None)));
        assert!(is_undefined_data_type(&**DefaultDataType::instance()));
        // an array of undefined bytes is undefined (`Undefined.isUndefinedArray`, the release)
        let undefined_array = ArrayDataType::new(Arc::new(Undefined1DataType::new(None)) as Arc<dyn DataType>, 16).unwrap();
        assert!(is_undefined_data_type(&undefined_array));
        let byte_array = ArrayDataType::new(ByteDataType::data_type(), 16).unwrap();
        assert!(!is_undefined_data_type(&byte_array));
        assert!(!is_undefined_data_type(&*ByteDataType::data_type()));
    }

    /// Four pointers into the code at 0x1000, then a non-pointer.
    fn table_bytes(targets: &[u64]) -> Vec<u8> {
        let mut bytes: Vec<u8> = targets.iter().flat_map(|t| t.to_le_bytes()).collect();
        bytes.extend_from_slice(&[0xff; 8]);
        bytes
    }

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

    #[test]
    fn a_run_of_pointers_into_memory_is_a_table() {
        let Some(db) = program("a_run_of_pointers_into_memory_is_a_table", &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010]))
        else {
            return;
        };
        let table = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 3, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("a table");
        assert_eq!(table.get_number_address_entries(), 4);
        assert_eq!(table.get_byte_length(), 32);
        assert_eq!(table.get_table_elements()[1].offset(), 0x1010);
        assert_eq!(table.get_table_name(0), format!("AddrTable{}", at(&db, 0x2000)));
        let body = table.get_table_body();
        assert_eq!(body.num_addresses(), 32);
    }

    #[test]
    fn a_run_shorter_than_the_minimum_is_not_a_table() {
        let Some(db) = program("a_run_shorter_than_the_minimum_is_not_a_table", &table_bytes(&[0x1000, 0x1010]))
        else {
            return;
        };
        assert!(AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 3, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .is_none());
        let two = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 2, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("two entries meet a minimum of two");
        assert_eq!(two.get_number_address_entries(), 2);
    }

    #[test]
    fn values_below_the_minimum_address_end_the_run() {
        let Some(db) = program("values_below_the_minimum_address_end_the_run", &table_bytes(&[0x1000, 0x1010, 0x10, 0x1000]))
        else {
            return;
        };
        let table = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 2, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("the first two entries");
        assert_eq!(table.get_number_address_entries(), 2);
        // misaligned for the requested alignment
        assert!(AddressTable::get_entry(&db, &at(&db, 0x2001), &DummyMonitor, true, 2, 8, 0, MINIMUM_SAFE_ADDRESS, true)
            .is_none());
    }

    #[test]
    fn a_pointer_into_the_middle_of_an_instruction_ends_the_run_when_checking_existing_code() {
        let Some(db) = program(
            "a_pointer_into_the_middle_of_an_instruction",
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
        let table = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 2, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("the entries before the offcut pointer");
        assert_eq!(table.get_number_address_entries(), 2);
        // without the existing-code check the whole run is a table
        let all = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, false, 2, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("the whole run");
        assert_eq!(all.get_number_address_entries(), 4);
    }

    #[test]
    fn make_table_lays_down_pointers_and_a_label() {
        let Some(db) = program("make_table_lays_down_pointers_and_a_label", &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010]))
        else {
            return;
        };
        let table = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 3, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("a table");
        assert!(table.make_table(&db, 0, table.get_number_address_entries() - 1, false, true));
        for i in 0..4 {
            let data = db.defined_data_at(&at(&db, 0x2000 + 8 * i)).expect("a pointer");
            assert!(data.is_pointer());
            // `new PointerDataType(DataType.DEFAULT, dtm)`: a pointer to undefined, of the program's
            // pointer size
            assert_eq!(data.data_type().get_name(), "undefined *");
            assert_eq!(data.length(), 8);
        }
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let primary = symbols.get_primary_symbol(&at(&db, 0x2000)).unwrap().unwrap();
        let name = primary.get_name();
        assert_eq!(name, table.get_table_name(0));
        drop(symbols);
    }

    /// `makeTable` over a table whose first cell is already a pointer (a vtable entry an operand
    /// reference typed): `Listing.getDataContaining` answers an undefined `Data` for the bytes
    /// after it, which are fine, so the rest of the table is made and the existing cell is kept.
    #[test]
    fn make_table_keeps_a_pointer_already_there_and_makes_the_undefined_rest() {
        let Some(db) = program("make_table_keeps_a_pointer_already_there", &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010]))
        else {
            return;
        };
        db.create_data(&at(&db, 0x2000), Arc::new(PointerDataType::new(None))).unwrap();
        let table = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 3, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("a table");
        assert!(table.make_table(&db, 0, table.get_number_address_entries() - 1, false, false));
        assert_eq!(db.defined_data_at(&at(&db, 0x2000)).unwrap().data_type().get_name(), "pointer");
        for i in 1..4 {
            let data = db.defined_data_at(&at(&db, 0x2000 + 8 * i)).expect("a pointer");
            assert_eq!((data.data_type().get_name(), data.length()), ("undefined *".to_string(), 8));
        }
    }

    /// A table is not made over an instruction, even one that starts after a pointer.
    #[test]
    fn make_table_refuses_a_range_with_an_instruction_in_it() {
        let Some(db) = program("make_table_refuses_a_range_with_an_instruction", &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010]))
        else {
            return;
        };
        db.create_data(&at(&db, 0x2000), Arc::new(PointerDataType::new(None))).unwrap();
        let table = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 3, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("a table");
        // a defined cell that is no pointer in the way
        db.create_data(&at(&db, 0x2010), ByteDataType::data_type()).unwrap();
        assert!(!table.make_table(&db, 0, table.get_number_address_entries() - 1, false, false));
        assert!(db.defined_data_at(&at(&db, 0x2008)).is_none());
    }

    /// An external entry point is a reference destination in Java (`EXT_FROM_ADDRESS`), so it ends
    /// a table the way a reference does: here the table stops before the entry point.
    #[test]
    fn an_external_entry_point_ends_a_table() {
        let Some(db) = program("an_external_entry_point_ends_a_table", &table_bytes(&[0x1000, 0x1010, 0x1000, 0x1010]))
        else {
            return;
        };
        let whole = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 2, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("a table");
        assert_eq!(whole.get_number_address_entries(), 4);
        db.get_symbol_table().write().unwrap().add_external_entry_point(&at(&db, 0x2010)).unwrap();
        let cut = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 2, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("the cells before the entry point");
        assert_eq!(cut.get_number_address_entries(), 2);
        // an entry point right after the first cell leaves a run too short for the minimum
        db.get_symbol_table().write().unwrap().add_external_entry_point(&at(&db, 0x2008)).unwrap();
        assert!(AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 2, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .is_none());
    }

    #[test]
    fn the_function_entries_are_the_valid_code_and_the_instructions_the_table_points_at() {
        // 0x1000 and 0x1010 are `ret`s; 0x1020 is not code; 0x2008 is not executable
        let Some(db) = program(
            "the_function_entries_are_the_valid_code",
            &table_bytes(&[0x1000, 0x1010, 0x1020, 0x2008, 0x1000]),
        ) else {
            return;
        };
        let table = AddressTable::get_entry(&db, &at(&db, 0x2000), &DummyMonitor, true, 2, 1, 0, MINIMUM_SAFE_ADDRESS, true)
            .expect("a table");
        assert_eq!(table.get_number_address_entries(), 5);
        // 0x06 is no instruction in 64-bit mode
        db.get_memory().write().unwrap().set_bytes(&at(&db, 0x1020), &[0x06, 0x06, 0x06]).unwrap();
        let offsets =|entries: Vec<Address>| entries.iter().map(|a| a.offset()).collect::<Vec<_>>();
        assert_eq!(offsets(table.get_function_entries(&db, 0)), vec![0x1000, 0x1010, 0x1000]);
        // from an offset on
        assert_eq!(offsets(table.get_function_entries(&db, 1)), vec![0x1010, 0x1000]);
        // an entry that already starts an instruction counts; one inside an instruction does not
        disassemble(&db, 0x1010);
        assert_eq!(offsets(table.get_function_entries(&db, 0)), vec![0x1000, 0x1010, 0x1000]);
    }

    #[test]
    fn the_threshold_run_grows_with_the_program_size() {
        let Some(db) = program("the_threshold_run_grows_with_the_program_size", &table_bytes(&[0x1000, 0x1010, 0x1000]))
        else {
            return;
        };
        // ~100 bytes in a 2^64 space: one in a billion is a single pointer's chance, ceil(0.52)
        assert_eq!(AddressTable::get_threshold_run_of_valid_pointers(&db, BILLION_CASES), 1);
        // fewer cases need fewer pointers, never more
        assert!(AddressTable::get_threshold_run_of_valid_pointers(&db, 4) <= 1);
    }

    #[test]
    fn new_remaining_table_starts_after_the_given_entry() {
        let Some(db) = program("new_remaining_table_starts_after_the_given_entry", &table_bytes(&[0x1000])) else {
            return;
        };
        let top = at(&db, 0x100);
        let elements: Vec<Address> = (0..4).map(|i| at(&db, 0x1000 + i)).collect();
        let table = AddressTable::new(top.clone(), elements, 8, 0);
        let rest = table.new_remaining_address_table(2).expect("two left");
        assert_eq!(rest.get_top_address().offset(), 0x110);
        assert_eq!(rest.get_number_address_entries(), 2);
        assert!(table.new_remaining_address_table(0).is_none());
        assert!(table.new_remaining_address_table(4).is_none());
    }
}
