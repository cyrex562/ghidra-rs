//! Port of `ghidra.app.cmd.data.TypeDescriptorModel`: the RTTI0 `TypeDescriptor`, the structure
//! `type_info` objects are described by (a vftable pointer, spare data and the mangled class name).

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::rtti::rtti_util;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_data_type::DemangledDataType;
use crate::demangler::demangled_object::DemangledObjectBase;
use crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler;
use crate::demangler::microsoft::microsoft_demangler_options::MicrosoftDemanglerOptions;
use crate::demangler::microsoft::microsoft_mangled_context::MicrosoftMangledContext;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::category_path::ROOT;
use crate::program::model::data::char_data_type::CharDataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::string_data_instance::MAX_STRING_LENGTH;
use crate::program::model::data::void_data_type::VoidDataType;
use crate::program::model::listing::Program;
use crate::program::model::symbol::{Namespace, SourceType, SymbolTable};
use crate::program::seam_stubs::share_data_type;
use crate::util::msg::Msg;
use crate::util::task::DummyMonitor;

/// `TypeDescriptorModel.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "TypeDescriptor";
const STRUCTURE_NAME: &str = DATA_TYPE_NAME;
const VF_TABLE_OR_HASH_ORDINAL: i32 = 0;
const SPARE_ORDINAL: i32 = 1;
/// Defined as the flexible array component `char[0]`; it's actually a null terminated string.
const NAME_ORDINAL: i32 = 2;

/// The model of one `TypeDescriptor` (RTTI0).
pub struct TypeDescriptorModel {
    base: ModelBase,
    data_type: OnceCell<Option<Arc<dyn DataType>>>,
    has_vf_pointer: bool,
    original_type_name: Option<String>,
    demangled_data_type: Option<DemangledDataType>,
    original_demangled_data_type: Option<DemangledDataType>,
    has_processed_name: bool,
    namespace: Option<Arc<dyn Namespace>>,
}

impl TypeDescriptorModel {
    /// Port of the constructor.
    pub fn new(program: &ProgramDB, address: Address, validation_options: DataValidationOptions) -> Self {
        TypeDescriptorModel {
            base: ModelBase::new(program, 1, address, validation_options),
            data_type: OnceCell::new(),
            has_vf_pointer: has_vf_pointer(program),
            original_type_name: None,
            demangled_data_type: None,
            original_demangled_data_type: None,
            has_processed_name: false,
            namespace: None,
        }
    }

    /// The model's address as text, for messages.
    pub fn address_string(&self) -> String {
        self.base.address().to_string()
    }

    /// `getDataType(Program)`: the `TypeDescriptor` structure for `program` -- a pointer (or, when
    /// the program has no `type_info` vftable, a `hash` dword), the spare pointer and a flexible
    /// `char[0]` name.
    pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
        let is_relative = ModelBase::is_relative_for(program);
        let mut structure = if is_relative {
            ms_data_type_utils::get_aligned_pack8_structure(ROOT.clone(), STRUCTURE_NAME)
        } else {
            ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME)
        };
        let void: Arc<dyn DataType> = Arc::new(VoidDataType::new(None));
        let pointer: Arc<dyn DataType> = Arc::new(
            PointerDataType::get_pointer_sized(Some(void), Program::get_default_pointer_size(program))
                .expect("a pointer to void is valid"),
        );
        if has_vf_pointer(program) {
            structure.add_with_length_and_name(share_data_type(&pointer), pointer.get_length(), Some("pVFTable".to_string()), None)
        } else {
            let dword = DWordDataType::data_type();
            structure.add_with_length_and_name(share_data_type(&dword), 4, Some("hash".to_string()), None)
        }
        .expect("the first component of an empty structure is valid");
        structure
            .add_with_length_and_name(share_data_type(&pointer), pointer.get_length(), Some("spare".to_string()), None)
            .expect("a pointer component is valid");
        let name_array: Arc<dyn DataType> = Arc::new(
            ArrayDataType::with_element_length(CharDataType::data_type(), 0, -1).expect("a flexible char array is valid"),
        );
        structure
            .add_with_length_and_name(share_data_type(&name_array), 0, Some("name".to_string()), None)
            .expect("the flexible array component is valid");
        ms_data_type_utils::get_matching_data_type(program, Arc::new(structure))
    }

    /// `getVFTableAddressOffset()`.
    pub fn get_vf_table_address_offset(&self) -> i32 {
        VF_TABLE_OR_HASH_ORDINAL
    }

    /// `getSpareDataOffset()`.
    pub fn get_spare_data_offset(&self) -> i32 {
        if self.base.is_64_bit() {
            8
        } else {
            4
        }
    }

    /// `getNameOffset()`.
    pub fn get_name_offset(&self) -> i32 {
        name_offset(self.get_program())
    }

    /// `getVFTableAddress()`: the address the type descriptor's vftable pointer holds (`None` for
    /// a null pointer).
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or the program's type descriptors
    /// have no vftable pointer (Java's `UndefinedValueException`).
    pub fn get_vf_table_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        if !self.has_vf_pointer {
            return Err(InvalidDataTypeException::with_message("No vf table pointer is defined for this TypeDescriptor model."));
        }
        self.pointer_component(VF_TABLE_OR_HASH_ORDINAL)
    }

    /// `getHashValue()`: the hash component of a type descriptor with no vftable pointer.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_hash_value(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        if !self.has_vf_pointer {
            return Err(InvalidDataTypeException::with_message("No hash value is defined for this TypeDescriptor model."));
        }
        let data_type = self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No TypeDescriptor data type."))?;
        ehdata_type_utilities::get_integer_value(self.get_program(), data_type.as_ref(), VF_TABLE_OR_HASH_ORDINAL, self.get_address())
            .map_err(InvalidDataTypeException::with_message)
    }

    /// `getSpareDataAddress()` (`None` for a null pointer).
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_spare_data_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        self.pointer_component(SPARE_ORDINAL)
    }

    fn pointer_component(&self, ordinal: i32) -> Result<Option<Address>, InvalidDataTypeException> {
        let data_type = self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No TypeDescriptor data type."))?;
        let address = ehdata_type_utilities::get_address(self.get_program(), data_type.as_ref(), ordinal, self.get_address())
            .map_err(InvalidDataTypeException::with_message)?;
        Ok(address.filter(|a| a.offset() != 0))
    }

    /// `getTypeName()`: the mangled type name (`.?AVfoo@@`).
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or has no name.
    pub fn get_type_name(&mut self) -> Result<String, InvalidDataTypeException> {
        if let Some(name) = &self.original_type_name {
            return Ok(name.clone());
        }
        if let Err(e) = self.check_validity() {
            self.has_processed_name = true; // Invalid model.
            return Err(e);
        }
        match self.do_get_type_name() {
            Some(name) => Ok(name),
            None => Err(InvalidDataTypeException::with_message(format!(
                "Can't determine type name for {} data type at {}.",
                DATA_TYPE_NAME,
                self.get_address()
            ))),
        }
    }

    fn do_get_type_name(&mut self) -> Option<String> {
        if self.has_processed_name {
            return self.original_type_name.clone();
        }
        let name_address = self.get_component_address_of_type_name_unchecked()?;
        let name = read_terminated_string(self.get_program(), &name_address)?;
        self.demangled_data_type = get_demangled_data_type(&name, self.get_program(), &name_address, false);
        self.original_demangled_data_type = get_demangled_data_type(&name, self.get_program(), &name_address, true);
        self.original_type_name = Some(name);
        self.has_processed_name = true;
        self.original_type_name.clone()
    }

    fn has_complex_type(&mut self) -> bool {
        if !self.has_processed_name && self.get_type_name().is_err() {
            return false;
        }
        self.demangled_data_type.is_some()
    }

    /// `getDemangledTypeDescriptor()`: the demangled name, if it demangles.
    pub fn get_demangled_type_descriptor(&mut self) -> Option<String> {
        if self.has_complex_type() {
            self.demangled_data_type.as_ref().map(|d| d.get_original_demangled())
        } else {
            None
        }
    }

    /// `getOriginalTypename()`: the mangled name, once it has been read.
    pub fn get_original_typename(&self) -> Option<&str> {
        self.original_type_name.as_deref()
    }

    /// `getDescriptorName()`: the demangled class name without its namespace.
    pub fn get_descriptor_name(&mut self) -> Option<String> {
        if self.has_complex_type() {
            self.demangled_data_type.as_ref().map(|d| d.get_name())
        } else {
            None
        }
    }

    /// `getDescriptorTypeNamespace()`: the demangled namespace of the class.
    pub fn get_descriptor_type_namespace(&mut self) -> Option<String> {
        if self.has_complex_type() {
            self.demangled_data_type.as_ref().map(|d| d.get_namespace_string())
        } else {
            None
        }
    }

    /// `getOriginalDescriptorTypeNamespace()`: the namespace of the class, demangled with the
    /// default underlying output options.
    pub fn get_original_descriptor_type_namespace(&mut self) -> Option<String> {
        if self.has_complex_type() {
            self.original_demangled_data_type.as_ref().map(|d| d.get_namespace_string())
        } else {
            None
        }
    }

    fn get_component_address_of_type_name_unchecked(&self) -> Option<Address> {
        let data_type = self.get_data_type()?;
        ehdata_type_utilities::get_component_address(data_type.as_ref(), NAME_ORDINAL, self.get_address()).ok()
    }

    /// `getComponentAddressOfTypeName()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_component_address_of_type_name(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(self.get_component_address_of_type_name_unchecked())
    }

    /// `getBaseAddress(Program, Address)`: the `TypeDescriptor` address given the address of its name.
    pub fn get_base_address(program: &ProgramDB, type_name_address: &Address) -> Option<Address> {
        type_name_address.subtract_no_wrap(i64::from(name_offset(program))).ok()
    }

    /// `validate(Address)`: validates, then checks the vftable pointer is `expected_vf_table_address`
    /// (when one is given).
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is invalid or the vftable differs.
    pub fn validate_expecting(&mut self, expected_vf_table_address: Option<&Address>) -> Result<(), InvalidDataTypeException> {
        self.validate()?;
        let vf_table_address = self.get_vf_table_address()?;
        if let Some(expected) = expected_vf_table_address {
            if vf_table_address.as_ref() != Some(expected) {
                return Err(InvalidDataTypeException::with_message(format!(
                    "{} data type at {} wouldn't have expected vfTable address of {}.",
                    DATA_TYPE_NAME,
                    self.get_address(),
                    expected
                )));
            }
        }
        Ok(())
    }

    /// `getDescriptorAsNamespace()`: the namespace of the class this descriptor describes, created
    /// under the global namespace from the demangled name (or, failing that, the mangled one).
    pub fn get_descriptor_as_namespace(&mut self) -> Option<Arc<dyn Namespace>> {
        if let Some(namespace) = &self.namespace {
            if !is_namespace_deleted(namespace.as_ref()) {
                return Some(Arc::clone(namespace));
            }
        }
        if self.has_complex_type() && self.demangled_data_type.is_none() {
            return None;
        }
        let program = self.get_program();
        let global = Program::get_global_namespace(program)?;
        let demangled: Option<&dyn Demangled> = self.demangled_data_type.as_ref().map(|d| d as &dyn Demangled);
        let mut namespace = DemangledObjectBase::create_namespace(program, demangled, Some(Arc::clone(&global)), false)?;
        if namespace.is_global() {
            let name = self.original_type_name.clone().unwrap_or_default();
            let created = {
                let table = program.get_symbol_table();
                let mut table = table.write().unwrap_or_else(|p| p.into_inner());
                table.get_or_create_name_space(global, &name, SourceType::Imported)
            };
            match created {
                Ok(created) => namespace = created,
                Err(crate::program::model::symbol::GetOrCreateNamespaceError::Duplicate(_)) => {}
                Err(crate::program::model::symbol::GetOrCreateNamespaceError::InvalidInput(e)) => {
                    Msg::error("TypeDescriptorModel", &format!("Failed to create namespace: {e}"));
                    self.namespace = None;
                    return None;
                }
            }
        }
        self.namespace = Some(Arc::clone(&namespace));
        Some(namespace)
    }

    fn check_vf_table_pointer_component(&mut self) -> Result<(), InvalidDataTypeException> {
        let initialized = self.get_program_memory()?.get_loaded_and_initialized_address_set();
        let vf_table_address = self.get_vf_table_address()?;
        if vf_table_address.as_ref().is_none_or(|a| !initialized.contains(a)) {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't point to a vfTable address in a loaded and initialized memory block.",
                self.get_name(),
                self.get_address()
            )));
        }
        Ok(())
    }

    fn check_spare_data_component(&mut self) -> Result<(), InvalidDataTypeException> {
        let initialized = self.get_program_memory()?.get_loaded_and_initialized_address_set();
        let spare = self.get_spare_data_address()?;
        if let Some(spare) = spare {
            if spare.offset() != 0 && !initialized.contains(&spare) {
                return Err(InvalidDataTypeException::with_message(format!(
                    "{} data type at {} doesn't point to a spare data address in a loaded and initialized memory block.",
                    self.get_name(),
                    self.get_address()
                )));
            }
        }
        Ok(())
    }

    fn check_type_name_component(&mut self) -> Result<(), InvalidDataTypeException> {
        let pointer_size = self.base.default_pointer_size();
        let type_name = self.do_get_type_name().ok_or_else(|| {
            InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid type name.",
                self.get_name(),
                self.get_address()
            ))
        })?;
        let name_length = type_name.chars().count() as i32;
        if name_length == 0 {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid type name.",
                self.get_name(),
                self.get_address()
            )));
        }
        let length_without_align_padding = self.get_name_offset() + name_length;
        let modulus = length_without_align_padding % pointer_size;
        let pad_size = if modulus == 0 { 0 } else { pointer_size - modulus };
        let padded_length = length_without_align_padding + pad_size;
        let memory = self.get_program_memory()?;
        if let Err(e) = ms_data_type_utils::get_bytes(memory.as_ref(), self.get_address(), padded_length as usize) {
            return Err(InvalidDataTypeException::with_message(format!(
                "{}\n{} data type at {} doesn't have valid alignment after the vftable name.",
                e.message(),
                self.get_name(),
                self.get_address()
            )));
        }
        if contains_whitespace(&type_name) {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid type name.",
                self.get_name(),
                self.get_address()
            )));
        }
        Ok(())
    }

    fn get_program_memory(&self) -> Result<Arc<dyn crate::program::model::mem::Memory>, InvalidDataTypeException> {
        self.base.memory().ok_or_else(|| InvalidDataTypeException::with_message("The program has no memory."))
    }
}

impl CreateDataTypeModel for TypeDescriptorModel {
    fn base(&self) -> &ModelBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelBase {
        &mut self.base
    }

    fn get_name(&self) -> &'static str {
        DATA_TYPE_NAME
    }

    fn check_data_type(&self) -> Result<(), InvalidDataTypeException> {
        if self.get_data_type_length() <= 0 {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} @ {} can't determine a null terminated type name.",
                self.get_name(),
                self.get_address()
            )));
        }
        Ok(())
    }

    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException> {
        let pointer_size = if self.base.is_64_bit() { 8 } else { 4 };
        let memory = self.get_program_memory()?;
        ms_data_type_utils::get_bytes(memory.as_ref(), self.get_address(), pointer_size * 2)?;
        self.check_vf_table_pointer_component()?;
        self.check_spare_data_component()?;
        self.check_type_name_component()
    }

    fn get_data_type(&self) -> Option<Arc<dyn DataType>> {
        self.data_type.get_or_init(|| Some(Self::get_data_type_for(self.get_program()))).clone()
    }

    fn get_data_type_length(&self) -> i32 {
        let Some(data_type) = self.get_data_type() else { return 0 };
        let pre_name_length = data_type.get_length();
        let Ok(name_address) = self.get_address().add(i64::from(pre_name_length)) else { return 0 };
        let name_length = terminated_string_length(self.get_program(), &name_address);
        if name_length <= 0 {
            return 0; // Can't get name, so return 0 for invalid.
        }
        let mut total_length = pre_name_length + name_length;
        let alignment = self.get_alignment();
        let modulus = total_length % alignment;
        if modulus != 0 {
            total_length += alignment - modulus;
        }
        total_length
    }

    fn get_alignment(&self) -> i32 {
        match self.get_data_type() {
            Some(data_type) => data_type.get_alignment(),
            None => {
                if self.base.is_relative() {
                    8
                } else {
                    4
                }
            }
        }
    }
}

/// `TypeDescriptorModel.hasVFPointer(Program)`: whether the program has a `type_info` vftable.
fn has_vf_pointer(program: &ProgramDB) -> bool {
    // a monitor that is never cancelled, so no cancellation can occur
    matches!(rtti_util::find_type_info_vftable_address(program, &DummyMonitor), Ok(Some(_)))
}

/// `TypeDescriptorModel.getNameOffset(Program)`.
fn name_offset(program: &ProgramDB) -> i32 {
    if ms_data_type_utils::is_64_bit(program) {
        16
    } else {
        8
    }
}

/// The length, terminator included, of the null terminated string at `address` (zero when no
/// terminator is within `MAX_STRING_LENGTH` bytes or the bytes cannot be read).
fn terminated_string_length(program: &ProgramDB, address: &Address) -> i32 {
    read_string_bytes(program, address).map_or(0, |bytes| bytes.len() as i32 + 1)
}

/// The bytes of the null terminated string at `address`, terminator excluded.
fn read_string_bytes(program: &ProgramDB, address: &Address) -> Option<Vec<u8>> {
    let memory = Program::get_memory(program)?;
    let mut bytes = Vec::new();
    let mut at = address.clone();
    let mut chunk = [0u8; 256];
    while bytes.len() < MAX_STRING_LENGTH as usize {
        let read = memory.get_bytes(&at, &mut chunk);
        if read == 0 {
            return None;
        }
        if let Some(end) = chunk[..read].iter().position(|b| *b == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            return Some(bytes);
        }
        bytes.extend_from_slice(&chunk[..read]);
        at = at.add(read as i64).ok()?;
    }
    None
}

/// The null terminated string at `address`.
fn read_terminated_string(program: &ProgramDB, address: &Address) -> Option<String> {
    read_string_bytes(program, address).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// `containsWhitespace`.
fn contains_whitespace(s: &str) -> bool {
    let mut chars: Vec<char> = s.chars().collect();
    if chars.last() == Some(&'\0') {
        chars.pop();
    }
    chars.iter().any(|c| c.is_whitespace())
}

/// `isNamespaceDeleted`.
fn is_namespace_deleted(namespace: &dyn Namespace) -> bool {
    if namespace.is_global() {
        return false; // global namespace
    }
    namespace.get_symbol().is_deleted()
}

/// `getDemangledDataType`: the mangled type name as a class or struct, or `None`.
fn get_demangled_data_type(mangled: &str, program: &ProgramDB, address: &Address, use_original_options: bool) -> Option<DemangledDataType> {
    let demangler = MicrosoftDemangler::new();
    let options = if use_original_options {
        MicrosoftDemanglerOptions::default_underlying_output()
    } else {
        MicrosoftDemanglerOptions::new()
    };
    let program_arc: Arc<dyn Program> = Arc::new(program.shared_handle());
    let context = MicrosoftMangledContext::new(Some(program_arc), options, mangled, Some(address.clone()));
    match demangler.demangle_type(&context) {
        Ok(Some(demangled)) if is_permitted_type(&demangled) => Some(demangled),
        _ => None,
    }
}

/// `isPermittedType`.
fn is_permitted_type(demangled: &DemangledDataType) -> bool {
    if demangled.is_class() || demangled.is_struct() {
        return true;
    }
    Msg::info("TypeDescriptorModel", &format!("Unprocessed TypeDescriptor: {}", demangled.get_signature()));
    false
}
