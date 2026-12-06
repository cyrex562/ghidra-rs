//! Port of `ghidra.app.util.demangler.DemangledAddressTable` (Ghidra 12.2 release): a demangled
//! address table (a vtable, a VTT, `typeinfo` ...), applied as a label and a run of pointers.

use crate::app::plugin::core::disassembler::address_table::is_undefined_data_type;
use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::{
    impl_demangled_via_base, DemangledObject, DemangledObjectBase, NAMESPACE_SEPARATOR,
};
use crate::demangler::demangled_function::is_external_block_address;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::symbol::{SourceType, Symbol, SymbolTable};
use crate::util::task::TaskMonitor;
use crate::util::Msg;

/// A demangled address table.
///
/// Mirrors `DemangledAddressTable`.
pub struct DemangledAddressTable {
    pub(crate) base: DemangledObjectBase,
    calculate_length: bool,
    length: i32,
}

impl DemangledAddressTable {
    /// Mirrors `DemangledAddressTable(String mangled, String originalDemangled, String name,
    /// boolean calculateLength)`: `calculate_length` is true if the length of this address table
    /// should be calculated at analysis time. The length starts at 0, as the release does (its javadoc says -1).
    pub fn new(
        mangled: impl Into<String>,
        original_demangled: Option<String>,
        name: Option<&str>,
        calculate_length: bool,
    ) -> Self {
        let mut base = DemangledObjectBase::new(mangled, original_demangled);
        base.set_name(name);
        DemangledAddressTable { base, calculate_length, length: 0 }
    }

    /// The length of the address table; the release starts it at 0 (its javadoc says -1). Mirrors
    /// `getLength()`.
    pub fn get_length(&self) -> i32 {
        self.length
    }

    /// Mirrors `setSpecialPrefix(String)`, inherited from `DemangledObject` in Java.
    pub fn set_special_prefix(&mut self, prefix: impl Into<String>) {
        self.base.special_prefix = Some(prefix.into());
    }

    /// A best guess at the length of an address table assuming that another label (or the end of
    /// the block) can be used to identify the end: the maximum length of the table, or -1 if the
    /// address does not reside within an initialized memory block.
    ///
    /// Mirrors `guessTableLength(Program, Address)`.
    fn guess_table_length(db: &ProgramDB, address: &Address) -> i32 {
        let Some(block) = Program::get_memory(db).and_then(|memory| memory.get_block(address)) else {
            return -1;
        };
        if !block.is_initialized() {
            return -1;
        }
        let mut end_addr = block.get_end();
        if let Some(next) = Self::find_next_imported_symbol(db, address) {
            if next < end_addr {
                end_addr = next;
            }
        }
        end_addr.subtract(address) as i32
    }

    fn find_next_imported_symbol(db: &ProgramDB, address: &Address) -> Option<Address> {
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        let start = address.add(1).ok()?;
        let mut count = 0;
        let mut iterator = symbols.get_symbol_iterator_from(&start, true);
        while let Some(symbol) = iterator.next_symbol() {
            if symbol.get_source() == SourceType::Imported {
                return Some(symbol.get_address());
            }
            count += 1;
            if count > 50 {
                break; // don't look more than 50 symbols ahead...
            }
        }
        None
    }

    /// Creates pointers from `start`. If a pointer already exists, then skip it and continue.
    ///
    /// Mirrors `createPointers(Program, Address, int, TaskMonitor)`.
    fn create_pointers(db: &ProgramDB, start: &Address, count: i32, monitor: &dyn TaskMonitor) {
        let pointer_length = i64::from(start.space().pointer_size());
        let pseudo = PseudoDisassembler::new(db);
        let memory = Program::get_memory(db);
        for i in 0..i64::from(count) {
            if monitor.is_cancelled() {
                return;
            }
            let Ok(addr) = start.add(pointer_length * i) else { return };
            let Some(ref_addr) = pseudo.get_indirect_addr(&addr) else {
                // terminate table early if unable to produce address - bytes correspond to
                // illegal offset
                return;
            };
            if ref_addr.offset() == 0 {
                // skip over 0 offsets which may be a result of an unsupported relocation or
                // runtime initialized bytes
                continue;
            }
            let existing = db.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).defined_data_at(&addr).cloned();
            if existing.is_some_and(|d| d.is_pointer()) {
                // skip locations where pointer already exists
                continue;
            }
            if !memory.as_ref().is_some_and(|memory| memory.contains(&ref_addr)) {
                // terminate table early if pointer reference address does not exist within
                // memory (demangled address tables should only refer to entities contained
                // within program memory).
                return;
            }
            if let Err(e) = db.create_data_clearing_undefined(&addr, PointerDataType::data_type()) {
                Msg::debug("DemangledAddressTable", &format!("Unable to demangled address table pointer at {addr}: {}", e.message()));
                return;
            }
        }
    }

    fn is_undefined_in_range(db: &ProgramDB, start: &Address, end: &Address) -> bool {
        let listing = db.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        if let Some(id) = listing.instruction_after(&start.previous().unwrap_or_else(|_| start.clone())) {
            // the first instruction at or after the start
            let instruction_address = listing.record(id).address().clone();
            if instruction_address >= *start && instruction_address <= *end {
                return false;
            }
        }
        for data in listing.defined_data_in(start, end) {
            if !is_undefined_data_type(data.data_type().as_ref()) && data.data_type().as_pointer().is_none() {
                // ok if a pointer is already applied (`instanceof Pointer`: a typedef of a pointer,
                // `pointer __((offset(0x10)))`, is not one, though `Data.isPointer` says it is)
                return false;
            }
        }
        true
    }
}

impl DemangledObject for DemangledAddressTable {
    fn base(&self) -> &DemangledObjectBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut DemangledObjectBase {
        &mut self.base
    }

    fn get_signature_formatted(&self, _format: bool) -> String {
        let mut buffer = String::new();
        if let Some(prefix) = &self.base.special_prefix {
            buffer.push_str(prefix);
            buffer.push(' ');
        }
        let namespace_str = self.base.get_namespace().map(|ns| ns.get_namespace_string()).unwrap_or_default();
        buffer.push_str(&namespace_str);
        if !namespace_str.ends_with(NAMESPACE_SEPARATOR) {
            buffer.push_str(NAMESPACE_SEPARATOR);
        }
        buffer.push_str(&self.get_demangled_name());
        buffer
    }

    fn apply_to(
        &self,
        program: &mut dyn Program,
        address: &Address,
        _options: &DemanglerOptions,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, DemangledException> {
        let program: &dyn Program = program;
        if self.base.is_already_demangled(program, address) {
            return Ok(true);
        }

        if !self.apply_base_to(program, address)? {
            return Ok(false);
        }

        let symbol = self
            .base
            .apply_demangled_name(None, address, self.base.is_primary, false, program)
            .map_err(DemangledException::from_cause)?;
        let Some(symbol) = symbol else { return Ok(false) };

        if address.is_external_address() {
            Msg::warn(
                "DemangledAddressTable",
                &format!("Unable to fully apply external demangled Address Table: {}", symbol.get_name()),
            );
            return Ok(true);
        }

        let Some(db) = program.as_program_db() else { return Ok(true) };
        if is_external_block_address(db, address) {
            Msg::warn(
                "DemangledAddressTable",
                &format!(
                    "Unable to fully apply external demangled Address Table at {address}: {}",
                    symbol.get_name()
                ),
            );
            db.set_comment(address, CommentType::Eol, Some("WARNING: Unable to apply demangled Address Table"));
            return Ok(true); // don't complain
        }

        let mut length = self.length;
        if self.calculate_length {
            // determine length of address table
            let defined = db.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).defined_data_at(address).cloned();
            match defined {
                // use length of Undefined array at start of table to indicate length
                Some(d) if is_undefined_array(&d) => length = d.length() as i32,
                _ => {
                    length = Self::guess_table_length(db, address);
                    if length <= 0 {
                        return Ok(false);
                    }
                }
            }
        }

        let end = address.add(i64::from(length) - 1).unwrap_or_else(|_| address.clone());
        if Self::is_undefined_in_range(db, address, &end) {
            let count = length / Program::get_default_pointer_size(db);
            Self::create_pointers(db, address, count, monitor);
        }
        Ok(true)
    }
}

/// `Undefined.isUndefinedArray(DataType)` of defined data: an array of an undefined type.
fn is_undefined_array(data: &crate::program::database::code::listing_store::DefinedData) -> bool {
    data.data_type().as_array().is_some_and(|array| is_undefined_data_type(array.get_data_type().as_ref()))
}

impl_demangled_via_base!(DemangledAddressTable);

impl std::fmt::Display for DemangledAddressTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get_signature_formatted(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangled_type::DemangledType;

    #[test]
    fn an_address_table_prints_prefix_namespace_and_name() {
        let mut table = DemangledAddressTable::new("_ZTV4Rect", Some("vtable for Rect".to_string()), Some("vtable"), true);
        table.set_special_prefix("vtable for");
        table.set_namespace(Some(Box::new(DemangledType::new("m", "o", "Rect"))));
        assert_eq!(table.get_signature_formatted(false), "vtable for Rect::vtable");
        assert_eq!(table.get_length(), 0);
    }

    #[test]
    fn pointers_replace_the_undefined_array_a_sized_symbol_left_and_zero_slots_stay_undefined() {
        // `CreateDataCmd(addr, false, false, pointer)` clears undefined data in the way: the ELF
        // loader's `undefined1[n]` at a sized symbol gives way to the table's pointers, and a
        // slot holding 0 (an offset-to-top, a null typeinfo) is left undefined
        use crate::program::database::program_db::tests::test_program;
        use crate::program::model::data::array_data_type::ArrayDataType;
        use crate::program::model::data::undefined::get_undefined_data_type;
        use crate::util::task::DummyMonitor;
        let (program, start) = test_program();
        let pointer = i64::from(start.space().pointer_size()) as usize;
        let mut bytes = vec![0u8; pointer * 3];
        // slot 0 holds 0; slots 1 and 2 hold the table's own address (little endian)
        for slot in 1..3 {
            for (i, b) in start.offset().to_le_bytes().iter().take(pointer).enumerate() {
                bytes[slot * pointer + i] = *b;
            }
        }
        program
            .get_memory()
            .write()
            .unwrap()
            .create_initialized_block("table", &start, Some(&mut &bytes[..]), bytes.len() as i64, None, false)
            .unwrap();
        let array = ArrayDataType::new(get_undefined_data_type(1), bytes.len() as i32).unwrap();
        program.create_data(&start, std::sync::Arc::new(array)).unwrap();

        DemangledAddressTable::create_pointers(&program, &start, 3, &DummyMonitor);

        let listing = program.get_listing_store();
        let listing = listing.read().unwrap();
        let at = |slot: usize| listing.defined_data_at(&start.add((slot * pointer) as i64).unwrap()).cloned();
        assert!(at(0).is_none(), "the zero slot is not a pointer");
        assert!(at(1).is_some_and(|d| d.is_pointer()));
        assert!(at(2).is_some_and(|d| d.is_pointer()));
        assert!(!listing.defined_data_containing(&start).is_some_and(|d| d.length() as usize == bytes.len()), "the array is gone");
    }

    #[test]
    fn a_pointer_typedef_is_not_a_pointer_for_the_undefined_check_but_a_pointer_is() {
        // `isUndefinedInRange` tests `instanceof Pointer`: a typedef of a pointer
        // (`pointer __((offset(0x10)))`) does not count, though `Data.isPointer` says it is one
        use crate::program::database::program_db::tests::test_program;
        use crate::program::model::data::pointer_data_type::PointerDataType;
        use crate::program::model::data::pointer_typedef::PointerTypedef;
        let (program, start) = test_program();
        let pointer = i64::from(start.space().pointer_size());
        let bytes = vec![0u8; (pointer * 2) as usize];
        program
            .get_memory()
            .write()
            .unwrap()
            .create_initialized_block("cells", &start, Some(&mut &bytes[..]), bytes.len() as i64, None, false)
            .unwrap();
        let second = start.add(pointer).unwrap();
        program.create_data(&start, PointerDataType::data_type()).unwrap();
        let typedef = PointerTypedef::new_with_component_offset(None, None, pointer as i32, 0x10).unwrap();
        program.create_data(&second, std::sync::Arc::new(typedef)).unwrap();
        assert!(DemangledAddressTable::is_undefined_in_range(&program, &start, &start), "a pointer is fine");
        assert!(!DemangledAddressTable::is_undefined_in_range(&program, &second, &second), "a pointer typedef is not");
    }

    #[test]
    fn the_length_starts_at_zero_as_the_release_does() {
        let table = DemangledAddressTable::new("m", None, Some("typeinfo"), false);
        assert_eq!(table.get_length(), 0);
        assert_eq!(table.get_name(), "typeinfo");
    }
}
