//! Port of `ghidra.app.util.bin.format.dwarf.DWARFVariable`: a function's parameter or local
//! variable, or a global variable, as DWARF describes it.
//!
//! # Rust shape
//!
//! Java's `DWARFVariable` holds the `DWARFProgram` and its `DWARFFunction`; here the readers
//! take the program and the function as arguments. The type is a [`DWARFType`] (see
//! [`DWARFDataTypeManager`](super::dwarf_data_type_manager::DWARFDataTypeManager)).
//!
//! # Not ported
//!
//! `asLocalVariable`/`asParameter`/
//! `asReturnParameter`/`asParameterDef` (Java's `Variable`/`VariableStorage` objects). The
//! function store holds a function's signature as formal parameter types and names, and its
//! frame as stack variables, so [`DWARFFunction`](super::dwarf_function::DWARFFunction) builds
//! those from a variable's name, type and stack storage directly. A variable with register or
//! memory storage has no home in that store.

use std::sync::Arc;

use crate::format::dwarf::attribs::dwarf_attribute_id::DWARFAttributeId;
use crate::format::dwarf::die_aggregate::DIEAggregate;
use crate::format::dwarf::dwarf_data_type_manager::DWARFType;
use crate::format::dwarf::dwarf_function::DWARFFunction;
use crate::format::dwarf::dwarf_location::DWARFLocation;
use crate::format::dwarf::dwarf_name::DWARFName;
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::dwarf_source_info::DWARFSourceInfo;
use crate::format::dwarf::dwarf_util;
use crate::format::dwarf::expression::dwarf_expression::DWARFExpression;
use crate::format::dwarf::expression::dwarf_expression_evaluator::DWARFExpressionEvaluator;
use crate::format::dwarf::expression::dwarf_expression_exception::DWARFExpressionExceptionKind;
use crate::program::model::address::Address;
use crate::program::model::pcode::Varnode;
use crate::util::msg::Msg;

/// A function's parameter or local variable. See the module docs.
#[derive(Debug, Clone)]
pub struct DWARFVariable {
    /// The variable's name.
    pub name: Arc<DWARFName>,
    /// The variable's type.
    pub data_type: DWARFType,
    /// The offset inside the function where the variable's storage becomes valid.
    pub lexical_offset: i64,
    /// Whether changes to the parameter value escape back to the calling location.
    pub is_output_parameter: bool,
    /// Whether the variable is declared `external`.
    pub is_external: bool,
    /// Whether this is the `this` parameter.
    pub is_this: bool,
    /// Where the variable was declared in the source.
    pub source_info: Option<DWARFSourceInfo>,
    storage: Vec<Varnode>,
    /// Any stack storage is forced to be last in the storage list.
    stack_storage: Option<Varnode>,
    /// A comment about the variable (its location expression, or why it was not understood).
    pub comment: Option<String>,
}

impl DWARFVariable {
    /// `fromDataType(DWARFFunction, DataType)`: an unnamed, storage-less variable of a type.
    pub fn from_data_type(name: Arc<DWARFName>, data_type: DWARFType) -> DWARFVariable {
        DWARFVariable {
            name,
            data_type,
            lexical_offset: 0,
            is_output_parameter: false,
            is_external: false,
            is_this: false,
            source_info: None,
            storage: Vec::new(),
            stack_storage: None,
            comment: None,
        }
    }

    /// The `DWARFVariable(DWARFFunction, DIEAggregate)` constructor: a variable named and typed
    /// as the aggregate says.
    fn from_diea(prog: &DWARFProgram, diea: &DIEAggregate<'_>) -> DWARFVariable {
        let mut variable = DWARFVariable::from_data_type(
            prog.get_name(diea),
            prog.get_dwarf_dtm().get_data_type_for_variable(prog, diea.get_type_ref().as_ref()),
        );
        variable.is_external = diea.get_bool(DWARFAttributeId::DwAtExternal, false);
        variable.source_info = DWARFSourceInfo::create(diea);
        variable
    }

    /// `readGlobalVariable(DIEAggregate)`: reads a global (file or namespace scope) variable; `None`
    /// when its location is missing or is not an address.
    pub fn read_global_variable(prog: &DWARFProgram, diea: &DIEAggregate<'_>) -> Option<DWARFVariable> {
        let mut dvar = DWARFVariable::from_diea(prog, diea);
        // no symbol type matches a static global variable (Java passes a null `SymbolType`)
        dvar.name = dvar.name.replace_type(None);
        dvar.read_global_storage(prog, diea).then_some(dvar)
    }

    /// `readGlobalStorage(DIEAggregate)`: the variable's storage is the address its first location
    /// expression evaluates to. A location of address 0 is a relocation that was not applied
    /// (recorded in the import summary, unless the variable has a `DW_AT_const_value`).
    fn read_global_storage(&mut self, prog: &DWARFProgram, diea: &DIEAggregate<'_>) -> bool {
        let Ok(loc_list) = diea.get_location_list(DWARFAttributeId::DwAtLocation) else {
            prog.get_import_summary().increment_expr_read_error();
            return false;
        };
        let Some(location) = loc_list.get_first_location() else { return false };
        let cu = diea.get_head_fragment().get_compilation_unit_arc();
        let expr = match DWARFExpression::read(location.get_expr(), cu.as_ref()) {
            Ok(expr) => expr,
            Err(e) => {
                prog.get_import_summary().add_problematic_dwarf_expression(e.get_expression());
                return false;
            }
        };
        let mut evaluator = DWARFExpressionEvaluator::new(Arc::clone(&cu));
        let evaluated = evaluator.evaluate(expr.clone());
        let res = match evaluated.and_then(|()| evaluator.pop_varnode()) {
            Ok(res) => res,
            Err(e) => {
                prog.get_import_summary().add_problematic_dwarf_expression(e.get_expression().or(Some(&expr)));
                return false;
            }
        };
        if !res.is_address() {
            Msg::warn(
                "DWARFVariable",
                &format!(
                    "DWARF: bad location for global variable {}: {}",
                    self.get_decl_info_string(),
                    expr.to_string_with_cu(cu.as_ref())
                ),
            );
            return false;
        }
        if res.get_address().offset() == 0 {
            if diea.has_attribute(DWARFAttributeId::DwAtConstValue) {
                // skip without complaining global vars with a const value and bad location expression
                return false;
            }
            // If the expression evaluated to a static address of '0'. This case is probably caused
            // by relocation fixups not being applied to the .debug_info section.
            prog.get_import_summary().add_relocation_error_var_def(format!(
                "{}:{}",
                self.name.get_namespace_path().as_formatted_string(),
                self.data_type.display_name()
            ));
            return false;
        }
        self.set_storage(res);
        true
    }

    /// `readParameter(DIEAggregate, DWARFFunction, int)`: reads a parameter, never failing; it
    /// may lack storage information.
    pub fn read_parameter(
        prog: &DWARFProgram,
        diea: &DIEAggregate<'_>,
        dfunc: &DWARFFunction<'_>,
        param_ordinal: usize,
    ) -> DWARFVariable {
        let mut dvar = DWARFVariable::from_diea(prog, diea);
        dvar.is_output_parameter = diea.get_bool(DWARFAttributeId::DwAtVariableParameter, false);
        dvar.is_this = param_ordinal == 0 && dwarf_util::is_this_param(diea);
        dvar.read_param_storage(prog, diea, dfunc);
        dvar
    }

    /// `readLocalVariable(DIEAggregate, DWARFFunction, long)`: reads a local variable; check
    /// [`Self::is_missing_storage`] to find out whether there was an error getting its storage.
    pub fn read_local_variable(
        prog: &DWARFProgram,
        diea: &DIEAggregate<'_>,
        dfunc: &DWARFFunction<'_>,
        offset_from_func_start: i64,
    ) -> DWARFVariable {
        let mut dvar = DWARFVariable::from_diea(prog, diea);
        dvar.lexical_offset = offset_from_func_start;
        dvar.read_local_variable_storage(prog, diea, dfunc);
        dvar
    }

    /// `setStorage(Varnode)`: a variable of zero size takes its type's length.
    pub fn set_storage(&mut self, varnode: Varnode) {
        self.clear_storage();
        let varnode = if varnode.get_size() == 0 {
            Varnode::new(varnode.get_address().clone(), self.data_type.length)
        } else {
            varnode
        };
        if dwarf_util::is_stack_varnode(Some(&varnode)) {
            self.stack_storage = Some(varnode);
        } else {
            self.storage.push(varnode);
        }
    }

    /// `setStackStorage(long)`: the variable lives at a stack offset, for the type's length.
    pub fn set_stack_storage(&mut self, prog: &DWARFProgram, offset: i64) {
        self.clear_storage();
        self.stack_storage = Some(Varnode::new(prog.get_stack_space().address(offset), self.data_type.length));
    }

    /// `isStackStorage()`: whether the variable is stored on the stack alone.
    pub fn is_stack_storage(&self) -> bool {
        self.storage.is_empty() && self.stack_storage.is_some()
    }

    /// `getStackOffset()`: the stack offset of a stack variable.
    ///
    /// # Panics
    /// If the variable is not a stack variable, as Java throws `IllegalArgumentException`.
    pub fn get_stack_offset(&self) -> i64 {
        assert!(self.is_stack_storage(), "not a stack variable");
        self.stack_storage.as_ref().map_or(0, |v| v.get_offset())
    }

    /// The length in bytes of the variable's stack storage, `None` if it has none.
    pub fn get_stack_length(&self) -> Option<i32> {
        self.stack_storage.as_ref().map(|v| v.get_size())
    }

    /// `isRamStorage()`.
    pub fn is_ram_storage(&self) -> bool {
        self.storage.len() == 1 && self.storage[0].is_address()
    }

    /// `getRamAddress()`: the address a static variable is stored at.
    pub fn get_ram_address(&self) -> Option<Address> {
        self.is_ram_storage().then(|| self.storage[0].get_address().clone())
    }

    /// `isMissingStorage()`.
    pub fn is_missing_storage(&self) -> bool {
        self.storage.is_empty() && self.stack_storage.is_none()
    }

    /// `isZeroByte()`.
    pub fn is_zero_byte(&self) -> bool {
        self.data_type.is_zero_byte()
    }

    /// `isVoidType()`.
    pub fn is_void_type(&self) -> bool {
        self.data_type.is_void()
    }

    /// `isEmptyArray()`.
    pub fn is_empty_array(&self) -> bool {
        self.data_type.is_empty_array()
    }

    /// `isLocationValidOnEntry()`.
    pub fn is_location_valid_on_entry(&self) -> bool {
        self.lexical_offset == 0
    }

    /// `clearStorage()`.
    pub fn clear_storage(&mut self) {
        self.storage.clear();
        self.stack_storage = None;
    }

    /// `getVarnodes()`: the storage, with any stack storage at the front for little endian and
    /// at the back for big endian.
    pub fn get_varnodes(&self, big_endian: bool) -> Vec<Varnode> {
        let mut result = self.storage.clone();
        if let Some(stack) = &self.stack_storage {
            let index = if big_endian { result.len() } else { 0 };
            result.insert(index, stack.clone());
        }
        result
    }

    /// `getStorageSize()`.
    pub fn get_storage_size(&self) -> i32 {
        self.storage.iter().chain(self.stack_storage.iter()).map(|v| v.get_size()).sum()
    }

    /// `getDeclInfoString()`.
    pub fn get_decl_info_string(&self) -> String {
        format!("{}:{}", self.name.get_name(), self.data_type.display_name())
    }

    fn read_param_storage(&mut self, prog: &DWARFProgram, diea: &DIEAggregate<'_>, dfunc: &DWARFFunction<'_>) -> bool {
        if self.data_type.length <= 0 && !self.data_type.is_void() {
            // `DataTypeComponent.usesZeroLengthComponent`: a zero length component
            prog.get_import_summary().increment_param_zero_len_data_type();
            return false;
        }
        match diea.get_location(DWARFAttributeId::DwAtLocation, dfunc.get_entry_pc()) {
            Ok(Some(param_loc)) => self.read_storage(prog, diea, dfunc, &param_loc, false),
            Ok(None) => false,
            Err(_) => {
                prog.get_import_summary().increment_expr_read_error();
                false
            }
        }
    }

    fn read_local_variable_storage(&mut self, prog: &DWARFProgram, diea: &DIEAggregate<'_>, dfunc: &DWARFFunction<'_>) -> bool {
        match diea.get_location(DWARFAttributeId::DwAtLocation, dfunc.get_entry_pc()) {
            Ok(Some(location)) => {
                if self.lexical_offset == 0 {
                    // Don't override the lexical block's start offset (if set) with the address
                    // from the dwarf range.
                    self.lexical_offset = location.get_offset(dfunc.get_entry_pc());
                }
                self.read_storage(prog, diea, dfunc, &location, true)
            }
            Ok(None) => false,
            Err(_) => {
                prog.get_import_summary().increment_expr_read_error();
                false
            }
        }
    }

    fn read_storage(
        &mut self,
        prog: &DWARFProgram,
        diea: &DIEAggregate<'_>,
        dfunc: &DWARFFunction<'_>,
        location: &DWARFLocation,
        allow_deref_fixup: bool,
    ) -> bool {
        self.lexical_offset = location.get_offset(dfunc.address.offset() as u64);
        let import_summary = prog.get_import_summary();
        let cu = diea.get_head_fragment().get_compilation_unit_arc();
        let mut expr_evaluator = DWARFExpressionEvaluator::new(Arc::clone(&cu));
        if let Some(frame_base) = &dfunc.func_entry_frame_base_loc {
            if let Some(resolved) = frame_base.get_resolved_value() {
                if frame_base.contains(dfunc.get_entry_pc().wrapping_add(self.lexical_offset as u64)) {
                    expr_evaluator.set_frame_base_val(resolved.clone());
                }
            }
        }

        let expr = match DWARFExpression::read(location.get_expr(), cu.as_ref()) {
            Ok(expr) => expr,
            Err(e) => {
                import_summary.add_problematic_dwarf_expression(e.get_expression());
                return false;
            }
        };
        if expr.is_empty() {
            return false;
        }
        if prog.get_import_options().use_static_stack_frame_register_value {
            if let Some(mappings) = prog.get_register_mappings() {
                let reader = expr_evaluator.with_static_stack_register_values(None, Some(mappings.stack_frame_register_offset()));
                expr_evaluator.set_val_reader(reader);
            }
        }
        if prog.get_import_options().show_variable_storage_info {
            self.comment = Some(expr.to_string_with_cu(cu.as_ref()));
        }
        let evaluated = expr_evaluator.evaluate(expr.clone());
        match evaluated.and_then(|()| expr_evaluator.pop_varnode()) {
            Ok(storage_loc) => {
                self.set_storage(storage_loc);
                true
            }
            Err(e) => {
                if allow_deref_fixup {
                    if let DWARFExpressionExceptionKind::TerminalDeref(_, varnode) = e.kind() {
                        let pointer_size = prog.get_dwarf_dtm().sizes().pointer;
                        let pointer = prog.get_dwarf_dtm().get_ptr_to(&self.data_type, pointer_size);
                        self.data_type = pointer;
                        self.set_storage(varnode.clone());
                        return true;
                    }
                }
                if matches!(e.kind(), DWARFExpressionExceptionKind::Value(_)) {
                    self.comment = Some(expr.to_string_with_cu(cu.as_ref()));
                }
                import_summary.add_problematic_dwarf_expression(e.get_expression().or(Some(&expr)));
                false
            }
        }
    }
}

impl std::fmt::Display for DWARFVariable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DWARFVariable [dni={}, type={}, storage={:?}{:?}, isOutputParameter={}]",
            self.name,
            self.data_type.display_name(),
            self.storage,
            self.stack_storage,
            self.is_output_parameter
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType};

    fn variable(length: i32) -> DWARFVariable {
        let root = DWARFName::create_root(crate::program::model::data::category_path::ROOT.clone());
        let name = root.create_child(Some("v"), "v", None);
        DWARFVariable::from_data_type(name, DWARFType::built_in("int", length))
    }

    fn stack_varnode(offset: i64, size: i32) -> Varnode {
        let space = AddressSpace::new("stack", 64, 1, AddressSpaceType::Stack, 0);
        Varnode::new(space.address(offset), size)
    }

    #[test]
    fn a_new_variable_has_no_storage() {
        let v = variable(4);
        assert!(v.is_missing_storage());
        assert!(!v.is_stack_storage());
        assert!(!v.is_ram_storage());
        assert!(v.is_location_valid_on_entry());
        assert_eq!(v.get_decl_info_string(), "v:int");
    }

    #[test]
    fn stack_storage_takes_the_types_length_when_the_varnode_has_none() {
        let mut v = variable(4);
        v.set_storage(stack_varnode(-12, 0));
        assert!(v.is_stack_storage());
        assert_eq!(v.get_stack_offset(), -12);
        assert_eq!(v.get_stack_length(), Some(4));
        assert_eq!(v.get_storage_size(), 4);
        assert!(!v.is_missing_storage());
        v.clear_storage();
        assert!(v.is_missing_storage());
        assert_eq!(v.get_stack_length(), None);
    }

    #[test]
    fn varnodes_put_the_stack_part_first_for_little_endian_and_last_for_big_endian() {
        let mut v = variable(8);
        v.stack_storage = Some(stack_varnode(-8, 4));
        let space = AddressSpace::new("ram", 64, 1, AddressSpaceType::Ram, 1);
        v.storage.push(Varnode::new(space.address(0x1000), 4));
        assert!(!v.is_stack_storage());
        assert!(v.get_varnodes(false)[0].get_address().space().space_type() == AddressSpaceType::Stack);
        assert!(v.get_varnodes(true)[1].get_address().space().space_type() == AddressSpaceType::Stack);
        assert_eq!(v.get_varnodes(false).len(), 2);
    }

    #[test]
    fn zero_byte_and_void_types_are_recognized() {
        let mut v = variable(0);
        assert!(v.is_zero_byte());
        v.data_type = DWARFType::void();
        assert!(v.is_void_type());
        v.data_type = DWARFType::built_in("int", 4);
        assert!(!v.is_zero_byte());
        assert!(!v.is_empty_array());
    }

    #[test]
    #[should_panic(expected = "not a stack variable")]
    fn the_stack_offset_of_a_variable_that_is_not_on_the_stack_is_refused() {
        variable(4).get_stack_offset();
    }
}
