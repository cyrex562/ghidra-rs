//! Port of `ghidra.app.util.demangler.DemangledVariable` (Ghidra 12.2 release): a demangled global
//! variable, with the code that applies it to a program.
//!
//! # Deviation
//!
//! The release's `applyTo` creates data of the variable's `DataType` when the variable has a
//! type. Here a demangled type resolves to a [`SignatureDataType`] name (see
//! [`DemangledDataType::get_data_type`]), which names no data type object to lay down in the
//! listing, so a *typed* variable is applied as its name and plate comment, leaving the bytes as
//! they are; an untyped one (every variable the GNU parser makes) follows the release exactly
//! (a pointer when the bytes are a pointer to a labelled location, else undefined data).

use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_data_type::DemangledDataType;
use crate::demangler::demangled_object::{
    impl_demangled_via_base, DemangledObject, DemangledObjectBase, EMPTY_STRING, NAMESPACE_SEPARATOR, SPACE,
};
use crate::demangler::demangled_function::max_memory_address;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::undefined::get_undefined_data_type;
use crate::program::model::listing::Program;
use crate::program::model::symbol::{SourceType, Symbol, SymbolTable};
use crate::util::task::TaskMonitor;

/// A demangled global variable.
///
/// Mirrors `DemangledVariable`.
pub struct DemangledVariable {
    pub(crate) base: DemangledObjectBase,
    datatype: Option<DemangledDataType>,
}

impl DemangledVariable {
    /// Mirrors `DemangledVariable(String mangled, String originalDemangled, String name)`; a
    /// `None` name is Java's `null`, set later.
    pub fn new(mangled: impl Into<String>, original_demangled: impl Into<String>, name: Option<&str>) -> Self {
        let mut base = DemangledObjectBase::new(mangled, Some(original_demangled.into()));
        base.set_name(name);
        DemangledVariable { base, datatype: None }
    }

    /// Mirrors `setDatatype(DemangledDataType)`.
    pub fn set_datatype(&mut self, datatype: Option<DemangledDataType>) {
        self.datatype = datatype;
    }

    /// The data type of this variable. Mirrors `getDataType()`.
    pub fn get_data_type(&self) -> Option<&DemangledDataType> {
        self.datatype.as_ref()
    }

    /// `getNextSymbolLocation`: the address of the symbol after `address`, else the program's
    /// last address.
    fn get_next_symbol_location(db: &ProgramDB, address: &Address) -> Address {
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        if let Ok(next) = address.add(1) {
            let mut iterator = symbols.get_symbol_iterator_from(&next, true);
            if let Some(symbol) = iterator.next_symbol() {
                return symbol.get_address();
            }
        }
        max_memory_address(db).unwrap_or_else(|| address.clone())
    }

    fn create_pointer_if_possible(db: &ProgramDB, address: &Address, maximum_data_type_size: i64) -> bool {
        if maximum_data_type_size < i64::from(address.space().pointer_size()) {
            return false;
        }
        let pseudo = PseudoDisassembler::new(db);
        let Some(indirect_address) = pseudo.get_indirect_addr(address) else { return false };
        if !Program::get_memory(db).is_some_and(|memory| memory.contains(&indirect_address)) {
            return false;
        }
        let primary = {
            let symbols = db.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            symbols.get_primary_symbol(&indirect_address).ok().flatten()
        };
        if primary.is_some_and(|symbol| symbol.get_source() != SourceType::Default) {
            return Self::create_pointer(db, address);
        }
        let defined = db
            .get_listing_store()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .defined_data_at(&indirect_address)
            .is_some();
        if defined {
            return Self::create_pointer(db, address);
        }
        false
    }

    fn create_pointer(db: &ProgramDB, address: &Address) -> bool {
        db.create_data_clearing_undefined(address, PointerDataType::data_type()).is_ok()
    }
}

impl DemangledObject for DemangledVariable {
    fn base(&self) -> &DemangledObjectBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut DemangledObjectBase {
        &mut self.base
    }

    fn get_signature_formatted(&self, _format: bool) -> String {
        let base = &self.base;
        let mut buffer = String::new();
        if let Some(prefix) = &base.special_prefix {
            buffer.push_str(prefix);
            buffer.push_str(SPACE);
        }
        match base.visibility.as_deref() {
            None | Some("global") => buffer.push_str(EMPTY_STRING),
            Some(visibility) => {
                buffer.push_str(visibility);
                buffer.push_str(SPACE);
            }
        }
        if base.is_static {
            buffer.push_str("static ");
        }
        if base.is_virtual {
            buffer.push_str("virtual ");
        }

        let n = self.get_demangled_name();
        let has_name = !n.trim().is_empty();

        let mut datatype_buffer = String::new();
        let mut spacer = EMPTY_STRING;

        let function_pointer = self.datatype.as_ref().filter(|t| t.is_function_pointer());
        if function_pointer.is_none() {
            if let Some(datatype) = &self.datatype {
                datatype_buffer.push_str(&datatype.get_signature());
                spacer = SPACE;
            }
        }

        // e.g., 'const' - this appears after the data type in MS land
        if let Some(storage_class) = &base.storage_class {
            datatype_buffer.push_str(spacer);
            datatype_buffer.push_str(storage_class);
            spacer = SPACE;
        }
        let qualifiers = [
            (base.is_const, "const".to_string()),
            (base.is_volatile, "volatile".to_string()),
            (base.based_name.is_some(), base.based_name.clone().unwrap_or_default()),
            (
                base.member_scope.as_deref().is_some_and(|m| !m.is_empty()),
                format!("{}::", base.member_scope.clone().unwrap_or_default()),
            ),
            (base.is_unaligned, "__unaligned".to_string()),
            (base.is_pointer64, "__ptr64".to_string()),
            (base.is_restrict, "__restrict".to_string()),
        ];
        for (set, text) in qualifiers {
            if set {
                datatype_buffer.push_str(spacer);
                datatype_buffer.push_str(&text);
                spacer = SPACE;
            }
        }

        if let Some(namespace) = &base.namespace {
            datatype_buffer.push_str(spacer);
            spacer = EMPTY_STRING;
            datatype_buffer.push_str(&namespace.get_namespace_string());
            if has_name {
                datatype_buffer.push_str(NAMESPACE_SEPARATOR);
            }
        }

        if has_name {
            datatype_buffer.push_str(spacer);
            datatype_buffer.push_str(&self.get_name());
        }

        if let Some(pointer) = function_pointer.and_then(|t| t.function_pointer()) {
            let signature = crate::demangler::seam_stubs::AbstractDemangledFunctionDefinitionDataType::to_signature(
                pointer,
                Some(&datatype_buffer),
            );
            buffer.push_str(&signature);
            return buffer;
        }
        buffer.push_str(&datatype_buffer);
        buffer
    }

    fn apply_to(
        &self,
        program: &mut dyn Program,
        address: &Address,
        _options: &DemanglerOptions,
        _monitor: &dyn TaskMonitor,
    ) -> Result<bool, DemangledException> {
        let program: &dyn Program = program;
        let Some(db) = program.as_program_db() else {
            return Err(DemangledException::from_message("Unable to apply a demangled variable to this program"));
        };

        // isAlreadyDemangled: the data at the address must be defined, and not undefined
        let defined = db.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).defined_data_at(address).cloned();
        if defined.as_ref().is_some_and(|d| !crate::app::plugin::core::disassembler::address_table::is_undefined_data_type(d.data_type().as_ref()))
            && self.base.is_already_demangled(program, address)
        {
            return Ok(true);
        }

        if !self.apply_base_to(program, address)? {
            return Ok(false);
        }

        let demangled_symbol = self
            .base
            .apply_demangled_name(None, address, true, true, program)
            .map_err(DemangledException::from_cause)?;

        if address.is_external_address() {
            if demangled_symbol.is_none() {
                return Err(DemangledException::from_message(format!("Undefined external address: {address}")));
            }
            return Ok(true);
        }

        if self.datatype.is_some() {
            // see the module docs: a type names no data type object to create data of
            return Ok(true);
        }

        let d = db.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).defined_data_at(address).cloned();
        if let Some(d) = &d {
            if !crate::app::plugin::core::disassembler::address_table::is_undefined_data_type(d.data_type().as_ref()) {
                return Ok(true); // preserve existing data quietly
            }
        }

        // if the block is marked Executable, don't worry about creating data here unless we
        // really know what type of data it is
        let memory = Program::get_memory(db);
        let block = memory.as_ref().and_then(|memory| memory.get_block(address));
        let Some(block) = block else { return Ok(true) };
        if block.is_execute() {
            return Ok(true);
        }

        // get the symbol after this one. If smaller than pointer, can't be a pointer
        let next_symbol_location = Self::get_next_symbol_location(db, address);
        // could be a pointer
        let maximum_data_type_size = next_symbol_location.subtract(address);
        if Self::create_pointer_if_possible(db, address, maximum_data_type_size) {
            return Ok(true);
        }

        // Create an undefined data type here to stop any code from being created. Might have to
        // change the data reference creation to ignore undefined data types when trying to figure
        // out what the data is.
        if d.is_some() {
            // something is already there
            return Ok(true);
        }
        let size = if maximum_data_type_size <= 8 { maximum_data_type_size as i32 } else { 1 };
        if size > 0 {
            // `Undefined.getUndefinedDataType(size)`; a failure is only traced in Java
            let _ = db.create_data(address, get_undefined_data_type(size));
        }
        Ok(true) // return true, as we did not fail to demangle
    }
}

impl_demangled_via_base!(
    DemangledVariable,
    |this: &DemangledVariable| {
        let my_name = this.base.get_name().unwrap_or_default().to_string();
        if !my_name.is_empty() {
            return my_name;
        }
        // some variables don't have names, but use the name of their datatype
        if let Some(datatype) = &this.datatype {
            return datatype.get_name();
        }
        let signature = this.get_signature_formatted(true);
        crate::program::model::symbol::SymbolUtilities::replace_invalid_chars(
            &crate::program::model::symbol::DefaultSymbolUtilities,
            Some(&signature),
            true,
        )
        .unwrap_or_default()
    },
    |this: &DemangledVariable| Demangled::get_name(this)
);

impl std::fmt::Display for DemangledVariable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get_signature_formatted(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangled_type::DemangledType;

    #[test]
    fn a_variable_prints_prefix_namespace_and_name() {
        let mut v = DemangledVariable::new("_ZGVN3geo4RectE", "guard variable for geo::Rect", Some("guard-variable"));
        v.set_namespace(Some(Box::new(DemangledType::new("m", "o", "geo"))));
        v.base.special_prefix = Some("guard variable for".to_string());
        assert_eq!(v.get_signature_formatted(false), "guard variable for geo::guard-variable");
    }

    #[test]
    fn a_typed_variable_prints_its_type_first() {
        let mut v = DemangledVariable::new("_Zx", "x", Some("counter"));
        v.set_datatype(Some(DemangledDataType::new("m", "o", "int")));
        v.base.is_static = true;
        assert_eq!(v.get_signature_formatted(false), "static int counter");
    }

    #[test]
    fn a_nameless_variable_is_named_for_its_type() {
        let mut v = DemangledVariable::new("_Zx", "x", None);
        assert_eq!(v.get_name(), "");
        v.set_datatype(Some(DemangledDataType::new("m", "o", "long")));
        assert_eq!(v.get_name(), "long");
    }
}
