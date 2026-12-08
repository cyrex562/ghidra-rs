use std::any::{Any, TypeId};
use std::sync::Arc;

use thiserror::Error;

use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type_display_options::DataTypeDisplayOptions;
use crate::program::model::data::data_type_with_charset::DataTypeEncodeError;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::data::enum_::Enum;
use crate::program::model::data::source_archive::SourceArchive;
use crate::program::model::data::typedef_settings_definition::TypeDefSettingsDefinition;
use crate::program::seam_stubs::{DataTypePath};
use crate::program::model::mem::MemBuffer;
use crate::docking::settings::settings::Settings;
use crate::docking::settings::settings_definition::SettingsDefinition;
use crate::util::exception::{DuplicateNameException, InvalidNameException};
use crate::util::UniversalID;

/// Datatype name conflict suffix.
///
/// See `DataTypeUtilities` for various methods related to conflict name handling. Direct use of
/// this string in application/user-level code is discouraged.
pub const CONFLICT_SUFFIX: &str = ".conflict";

/// Prefix used to encode a typedef's settings-derived attributes into its generated name.
pub const TYPEDEF_ATTRIBUTE_PREFIX: &str = "__((";

/// Suffix used to encode a typedef's settings-derived attributes into its generated name.
pub const TYPEDEF_ATTRIBUTE_SUFFIX: &str = "))";

/// Sentinel value returned by [`DataType::get_last_change_time_in_source_archive`] when this
/// datatype has never been synchronized with a source archive.
pub const NO_SOURCE_SYNC_TIME: i64 = 0;

/// Sentinel value returned by [`DataType::get_last_change_time`] when this datatype has no
/// recorded last-change time.
pub const NO_LAST_CHANGE_TIME: i64 = 0;

/// Error produced when renaming a [`DataType`] fails, standing in for the two checked exceptions
/// declared on the Java methods `DataType.setName(String)` and
/// `DataType.setNameAndCategory(CategoryPath, String)`.
#[derive(Error, Debug, PartialEq)]
pub enum SetDataTypeNameError {
    #[error(transparent)]
    Duplicate(#[from] DuplicateNameException),
    #[error(transparent)]
    InvalidName(#[from] InvalidNameException),
}

/// Error produced by [`DataType::set_description`] when a datatype does not allow its
/// description to be changed, standing in for `java.lang.UnsupportedOperationException`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedOperationError(pub String);

impl std::fmt::Display for UnsupportedOperationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsupportedOperationError {}

/// Conversion into the canonical owned data type handle, `Arc<dyn DataType>` (decided
/// 2026-09-27). Accepts the handle itself, a `Box<dyn DataType>` (the older owned form, migrated
/// as call sites are touched), or a boxed/`Arc`ed concrete data type, so constructors such as
/// [`ArrayDataType::new`](super::array_data_type::ArrayDataType::new) take any of them.
pub trait IntoDataTypeArc {
    /// Converts `self` into an `Arc<dyn DataType>` without copying the data type.
    fn into_data_type_arc(self) -> Arc<dyn DataType>;
}

impl IntoDataTypeArc for Arc<dyn DataType> {
    fn into_data_type_arc(self) -> Arc<dyn DataType> {
        self
    }
}

impl IntoDataTypeArc for Box<dyn DataType> {
    fn into_data_type_arc(self) -> Arc<dyn DataType> {
        Arc::from(self)
    }
}

impl<T: DataType + 'static> IntoDataTypeArc for Arc<T> {
    fn into_data_type_arc(self) -> Arc<dyn DataType> {
        self
    }
}

impl<T: DataType + 'static> IntoDataTypeArc for Box<T> {
    fn into_data_type_arc(self) -> Arc<dyn DataType> {
        Arc::from(self as Box<dyn DataType>)
    }
}

/// The interface that all datatypes must implement.
///
/// Port of `ghidra.program.model.data.DataType`.
///
/// This trait was promoted from a minimal placeholder (see `seam_stubs.rs`) that already carried
/// `get_length`/`is_zero_length`/`is_not_yet_defined`/`get_settings_definitions`/
/// `get_default_settings`, which map directly onto this interface's abstract methods of the same
/// shape. It also carried `is_structure`/`is_typedef`/`typedef_base_data_type`/`is_array`/
/// `into_array_stringable`/`is_pointer`, which have no direct counterpart on this interface (they
/// stand in for `instanceof Structure`/`instanceof TypeDef` + `TypeDef.getBaseDataType()`/
/// `instanceof Array`/`instanceof ArrayStringable`/`instanceof Pointer` checks, since Rust trait
/// objects cannot be downcast to another trait object without extra machinery); they are retained
/// here as a superset so existing callers keep compiling.
///
/// Every method (including ones abstract in the Java interface) is given a default so that
/// existing mock/test implementations which relied on the placeholder's blanket defaults are
/// unaffected by this promotion. Concrete implementations (`DataTypeImpl`, `DataTypeDB`, and the
/// various built-in/composite datatypes) will override these with real behavior once they are
/// ported.
///
/// The Java static singleton fields `DEFAULT` and `VOID` are omitted since they require
/// `DefaultDataType`/`VoidDataType`, which are not yet ported.
pub trait DataType: Send + Sync {
    /// Indicates if the length of this data-type is determined based upon the
    /// `DataOrganization` obtained from the associated `DataTypeManager`.
    fn has_language_dependant_length(&self) -> bool {
        false
    }

    /// Get the list of settings definitions available for use with this datatype.
    fn get_settings_definitions(&self) -> Vec<Box<dyn SettingsDefinition>> {
        Vec::new()
    }

    /// Get the list of all settings definitions for this datatype that may be used for an
    /// associated `TypeDef`.
    fn get_type_def_settings_definitions(&self) -> Vec<Box<dyn TypeDefSettingsDefinition>> {
        Vec::new()
    }

    /// Gets the settings for this data type.
    fn get_default_settings(&self) -> Box<dyn Settings> {
        Box::new(EmptyDataTypeSettings)
    }

    /// Returns an instance of this DataType using the specified `DataTypeManager` to allow its
    /// use of the corresponding `DataOrganization` while retaining its unique identity and
    /// archive association if applicable.
    fn clone_data_type(&self, dtm: &dyn DataTypeManager) -> Box<dyn DataType> {
        let _ = dtm;
        Box::new(EmptyDataType)
    }

    /// Returns a new instance (shallow copy) of this DataType with a new identity and no source
    /// archive association.
    fn copy_data_type(&self, dtm: &dyn DataTypeManager) -> Box<dyn DataType> {
        let _ = dtm;
        Box::new(EmptyDataType)
    }

    /// Gets the categoryPath associated with this datatype.
    fn get_category_path(&self) -> CategoryPath {
        ROOT.clone()
    }

    /// Returns the dataTypePath for this datatype.
    fn get_data_type_path(&self) -> DataTypePath {
        DataTypePath::new(self.get_category_path(), self.get_name())
    }

    /// Set the categoryPath associated with this datatype.
    fn set_category_path(&mut self, path: CategoryPath) -> Result<(), DuplicateNameException> {
        let _ = path;
        Ok(())
    }

    /// Get the DataTypeManager containing this datatype, or `None` if this datatype is not
    /// currently associated with one.
    fn get_data_type_manager(&self) -> Option<Box<dyn DataTypeManager>> {
        None
    }

    /// Gets the name for referring to this datatype (i.e.: Word).
    fn get_display_name(&self) -> String {
        self.get_name()
    }

    /// Get the name of this datatype.
    fn get_name(&self) -> String {
        String::new()
    }

    /// Get the full category path name that includes this datatype's name.
    fn get_path_name(&self) -> String {
        let path = self.get_category_path().get_path();
        if path.ends_with(crate::program::model::data::category_path::DELIMITER_CHAR) {
            format!("{path}{}", self.get_name())
        } else {
            format!(
                "{path}{}{}",
                crate::program::model::data::category_path::DELIMITER_STRING,
                self.get_name()
            )
        }
    }

    /// Sets the name of the datatype.
    fn set_name(&mut self, name: &str) -> Result<(), SetDataTypeNameError> {
        let _ = name;
        Ok(())
    }

    /// Sets the name and category of a datatype at the same time.
    fn set_name_and_category(
        &mut self,
        path: CategoryPath,
        name: &str,
    ) -> Result<(), SetDataTypeNameError> {
        let _ = (path, name);
        Ok(())
    }

    /// Get the mnemonic for this DataType.
    fn get_mnemonic(&self, settings: &dyn Settings) -> String {
        let _ = settings;
        self.get_name()
    }

    /// Get the length of this DataType as a number of 8-bit bytes.
    fn get_length(&self) -> i32 {
        0
    }

    /// Get the aligned-length of this datatype as a number of 8-bit bytes.
    fn get_aligned_length(&self) -> i32 {
        self.get_length()
    }

    /// Whether this dataType is (or wraps) a zero-length component (e.g. a zero-element array).
    fn is_zero_length(&self) -> bool {
        false
    }

    /// Whether this dataType has not yet had its internal composition specified.
    fn is_not_yet_defined(&self) -> bool {
        false
    }

    /// Get a String briefly describing this DataType.
    fn get_description(&self) -> String {
        String::new()
    }

    /// Sets a String briefly describing this DataType.
    fn set_description(&mut self, description: &str) -> Result<(), UnsupportedOperationError> {
        let _ = description;
        Ok(())
    }

    /// Returns the interpreted data value as an instance of the advertised value class, or
    /// `None` if the data is invalid.
    fn get_value(&self, buf: &dyn MemBuffer, settings: &dyn Settings, length: i32) -> Option<Box<dyn Any>> {
        let _ = (buf, settings, length);
        None
    }

    /// Check if this type supports encoding (patching).
    fn is_encodable(&self) -> bool {
        false
    }

    /// Encode bytes from a value appropriate for this DataType.
    fn encode_value(
        &self,
        value: &dyn Any,
        buf: &dyn MemBuffer,
        settings: &dyn Settings,
        length: i32,
    ) -> Result<Vec<u8>, DataTypeEncodeError> {
        let _ = (value, buf, settings, length);
        Err(DataTypeEncodeError("encoding not supported".to_string()))
    }

    /// Get the Rust `TypeId` of the value to be returned by this datatype (see
    /// [`DataType::get_value`]), standing in for Java's `Class<?>`. `None` if it can vary or is
    /// unspecified.
    fn get_value_class(&self, settings: &dyn Settings) -> Option<TypeId> {
        let _ = settings;
        None
    }

    /// Returns the appropriate string to use as the default label prefix in the absence of any
    /// data, or `None` if none specified.
    fn get_default_label_prefix(&self) -> Option<String> {
        None
    }

    /// Returns the prefix to use for this datatype when an abbreviated prefix is desired, or
    /// `None`.
    fn get_default_abbreviated_label_prefix(&self) -> Option<String> {
        None
    }

    /// Returns the appropriate string to use as the default label prefix, given the actual data
    /// bytes. Mirrors the Java overload `getDefaultLabelPrefix(MemBuffer, Settings, int,
    /// DataTypeDisplayOptions)`.
    fn get_default_label_prefix_for_data(
        &self,
        buf: &dyn MemBuffer,
        settings: &dyn Settings,
        len: i32,
        options: &dyn DataTypeDisplayOptions,
    ) -> Option<String> {
        let _ = (buf, settings, len, options);
        self.get_default_label_prefix()
    }

    /// Returns the appropriate string to use as the default label prefix, taking into account
    /// that there exists a reference to the data that references `offcut_offset` bytes into this
    /// type.
    fn get_default_offcut_label_prefix(
        &self,
        buf: &dyn MemBuffer,
        settings: &dyn Settings,
        len: i32,
        options: &dyn DataTypeDisplayOptions,
        offcut_offset: i32,
    ) -> Option<String> {
        let _ = offcut_offset;
        self.get_default_label_prefix_for_data(buf, settings, len, options)
    }

    /// Get bytes from memory in a printable format for this type.
    fn get_representation(&self, buf: &dyn MemBuffer, settings: &dyn Settings, length: i32) -> String {
        let _ = (buf, settings, length);
        String::new()
    }

    /// Encode bytes according to the display format for this type.
    fn encode_representation(
        &self,
        repr: &str,
        buf: &dyn MemBuffer,
        settings: &dyn Settings,
        length: i32,
    ) -> Result<Vec<u8>, DataTypeEncodeError> {
        let _ = (repr, buf, settings, length);
        Err(DataTypeEncodeError("encoding not supported".to_string()))
    }

    /// Returns true if this datatype has been deleted and is no longer valid.
    fn is_deleted(&self) -> bool {
        false
    }

    /// Check if the given datatype is equivalent to this datatype. The precise meaning of
    /// "equivalent" is datatype dependent.
    fn is_equivalent(&self, dt: &dyn DataType) -> bool {
        let _ = dt;
        false
    }

    /// Notification that the given datatype's size has changed.
    fn data_type_size_changed(&mut self, dt: &dyn DataType) {
        let _ = dt;
    }

    /// Notification that the given datatype's alignment has changed.
    fn data_type_alignment_changed(&mut self, dt: &dyn DataType) {
        let _ = dt;
    }

    /// Informs this datatype that the given datatype has been deleted.
    fn data_type_deleted(&mut self, dt: &dyn DataType) {
        let _ = dt;
    }

    /// Informs this datatype that the given `old_dt` has been replaced with `new_dt`.
    fn data_type_replaced(&mut self, old_dt: &dyn DataType, new_dt: &dyn DataType) {
        let _ = (old_dt, new_dt);
    }

    /// Inform this data type that it has the given parent.
    fn add_parent(&mut self, dt: &dyn DataType) {
        let _ = dt;
    }

    /// Remove a parent datatype.
    fn remove_parent(&mut self, dt: &dyn DataType) {
        let _ = dt;
    }

    /// Informs this datatype that its name has changed from the indicated old name.
    fn data_type_name_changed(&mut self, dt: &dyn DataType, old_name: &str) {
        let _ = (dt, old_name);
    }

    /// Get the parents of this datatype.
    fn get_parents(&self) -> Vec<Box<dyn DataType>> {
        Vec::new()
    }

    /// Gets the alignment to be used when aligning this datatype within another datatype.
    fn get_alignment(&self) -> i32 {
        1
    }

    /// Check if this datatype depends on the existence of the given datatype (i.e., if the
    /// specified datatype is removed this datatype must also be removed).
    fn depends_on(&self, dt: &dyn DataType) -> bool {
        let _ = dt;
        false
    }

    /// Get the source archive where this type originated, or `None` if it did not originate from
    /// a source archive.
    fn get_source_archive(&self) -> Option<Box<dyn SourceArchive>> {
        None
    }

    /// Set the source archive where this type originated.
    fn set_source_archive(&mut self, archive: Box<dyn SourceArchive>) {
        let _ = archive;
    }

    /// Get the timestamp corresponding to the last time this type was changed within its
    /// datatype manager.
    fn get_last_change_time(&self) -> i64 {
        NO_LAST_CHANGE_TIME
    }

    /// Get the timestamp corresponding to the last time this type was sync'd within its source
    /// archive.
    fn get_last_change_time_in_source_archive(&self) -> i64 {
        NO_SOURCE_SYNC_TIME
    }

    /// Get the universal ID for this datatype.
    fn get_universal_id(&self) -> UniversalID {
        UniversalID::new(0)
    }

    /// For datatypes that support change, this method replaces the internals of this datatype
    /// with the internals of the given datatype.
    fn replace_with(&mut self, data_type: &dyn DataType) {
        let _ = data_type;
    }

    /// Sets the lastChangeTime for this datatype.
    fn set_last_change_time(&mut self, last_change_time: i64) {
        let _ = last_change_time;
    }

    /// Sets the lastChangeTimeInSourceArchive for this datatype.
    fn set_last_change_time_in_source_archive(&mut self, last_change_time_in_source_archive: i64) {
        let _ = last_change_time_in_source_archive;
    }

    /// Returns the DataOrganization associated with this data-type.
    ///
    /// Defaults to `DataOrganizationImpl.getDefaultOrganization()`, which is what Java's
    /// `AbstractDataType.getDataOrganization()` returns for a type with no data type manager; a
    /// type bound to a manager overrides this to return the manager's organization.
    fn get_data_organization(&self) -> Arc<DataOrganizationImpl> {
        Arc::new(DataOrganizationImpl::get_default_organization(None))
    }

    /// Stands in for `instanceof Structure`.
    fn is_structure(&self) -> bool {
        false
    }

    /// Stands in for `instanceof Union`.
    fn is_union(&self) -> bool {
        false
    }

    /// Stands in for `instanceof TypeDef`.
    fn is_typedef(&self) -> bool {
        false
    }

    /// Stands in for `((TypeDef) dataType).getBaseDataType()`; only meaningful when
    /// `is_typedef()` is `true`.
    fn typedef_base_data_type(&self) -> Option<Box<dyn DataType>> {
        None
    }

    /// Stands in for `instanceof Array`.
    fn is_array(&self) -> bool {
        false
    }

    /// Stands in for `dt instanceof ArrayStringable ? (ArrayStringable) dt : null`, used by
    /// [`get_array_stringable`](crate::program::model::data::array_stringable::get_array_stringable).
    fn into_array_stringable(
        self: Box<Self>,
    ) -> Option<Box<dyn crate::program::model::data::array_stringable::ArrayStringable>> {
        None
    }

    /// Stands in for `instanceof Pointer`, used by
    /// [`TypeDef::is_pointer`](crate::program::model::data::typedef::TypeDef::is_pointer).
    fn is_pointer(&self) -> bool {
        false
    }

    /// Stands in for `instanceof AbstractFloatDataType`, used by
    /// [`ParamListStandard`](crate::program::model::lang::param_list_standard::ParamListStandard)'s
    /// port of `ParamEntry.getBasicTypeClass`.
    fn is_floating_point(&self) -> bool {
        false
    }

    /// Stands in for `instanceof AbstractIntegerDataType`, used by
    /// [`HighConstant::get_scalar`](crate::program::model::pcode::high_constant::HighConstant::get_scalar)'s
    /// port of `HighConstant.getScalar()`. Implementors representing an abstract integer type are
    /// expected to override this (and [`is_signed_integer_type`](Self::is_signed_integer_type)) to
    /// return `true`/their signedness.
    fn is_integer_type(&self) -> bool {
        false
    }

    /// Stands in for `((AbstractIntegerDataType) dt).isSigned()`, used by the same port as
    /// [`is_integer_type`](Self::is_integer_type); only meaningful when that returns `true`.
    fn is_signed_integer_type(&self) -> bool {
        false
    }

    /// Stands in for Java's `getClass()`: the Rust `TypeId` of the concrete type behind this
    /// datatype, or `None` if the implementor does not expose one.
    ///
    /// Used by the built-in datatypes' ports of `BuiltIn.isEquivalent(DataType)` /
    /// `AbstractIntegerDataType.isEquivalent(DataType)` (`getClass() == dt.getClass()`). Concrete
    /// built-ins return `Some(TypeId::of::<Self>())`.
    fn runtime_class(&self) -> Option<TypeId> {
        None
    }

    /// Stands in for Java reference identity (`dt1 == dt2`, `System.identityHashCode(dt)`): the
    /// address of the data type object itself.
    ///
    /// Shared handles (see [`share_data_type`](crate::program::seam_stubs::share_data_type))
    /// forward this to the value they wrap, so two handles to one data type report the same key
    /// even though the handles themselves are distinct allocations. Used where Java compares data
    /// types by identity, e.g. `DWARFDataTypeConflictHandler`'s visited-pair set.
    fn identity_key(&self) -> usize {
        self as *const Self as *const () as usize
    }

    /// Stands in for `instanceof ghidra.program.model.data.DefaultDataType`, used by
    /// [`is_undefined`](crate::program::model::data::undefined::is_undefined). Implementors of
    /// [`DefaultDataType`](crate::program::model::data::default_data_type::DefaultDataType) are
    /// expected to override this to return `true`.
    fn is_default_data_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof Undefined`, used by
    /// [`is_undefined`](crate::program::model::data::undefined::is_undefined). Implementors of
    /// [`Undefined`](crate::program::model::data::undefined::Undefined) are expected to override
    /// this to return `true`.
    fn is_undefined_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof VoidDataType`, used by
    /// [`is_void_data_type`](crate::program::model::data::void_data_type::is_void_data_type).
    /// [`VoidDataType`](crate::program::model::data::void_data_type::VoidDataType) returns `true`.
    fn is_void_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof BitFieldDataType`, used by
    /// [`VariableUtilities::check_data_type`](crate::program::model::listing::variable_utilities::VariableUtilities::check_data_type)
    /// before the real `BitFieldDataType` class is ported. Implementors representing a bitfield
    /// are expected to override this to return `true`.
    fn is_bit_field_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof Dynamic`, used by
    /// [`VariableUtilities::check_data_type`](crate::program::model::listing::variable_utilities::VariableUtilities::check_data_type)
    /// before the real `Dynamic` interface is ported. Implementors representing a dynamically
    /// sized data type are expected to override this to return `true`.
    fn is_dynamic_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof FactoryDataType`, used by
    /// [`VariableUtilities::check_data_type`](crate::program::model::listing::variable_utilities::VariableUtilities::check_data_type)
    /// before the real `FactoryDataType` interface is ported. Implementors representing a
    /// factory-produced data type are expected to override this to return `true`.
    fn is_factory_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof FunctionDefinition`, used by
    /// [`VariableUtilities::check_data_type`](crate::program::model::listing::variable_utilities::VariableUtilities::check_data_type)
    /// before a downcast from `&dyn DataType` to `&dyn FunctionDefinition` is available.
    /// Implementors representing a function-signature data type are expected to override this to
    /// return `true`.
    fn is_function_definition_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof BooleanDataType`, used by
    /// [`PcodeDataTypeManager::get_metatype`](crate::program::model::pcode::pcode_data_type_manager::get_metatype)'s
    /// port of `PcodeDataTypeManager.getMetatype(DataType)`. Checked ahead of
    /// [`is_integer_type`](Self::is_integer_type) since `BooleanDataType` is itself (in Java) an
    /// `AbstractUnsignedIntegerDataType` subclass. Implementors representing the boolean type are
    /// expected to override this to return `true`.
    fn is_boolean_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof WideCharDataType || instanceof WideChar16DataType || instanceof
    /// WideChar32DataType`, used by the same `get_metatype` port. Implementors representing any
    /// of those wide-character types are expected to override this to return `true`.
    fn is_wide_char_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof ArrayStringable`, used by
    /// [`MetaDataType::get_meta`](crate::program::model::data::meta_data_type::get_meta) (port of
    /// `ghidra.program.model.data.MetaDataType.getMeta(DataType)`) ahead of a full downcast being
    /// available via [`into_array_stringable`](Self::into_array_stringable) (which requires an
    /// owned `Box<Self>` that a plain `&dyn DataType` parameter cannot supply). Implementors of
    /// [`ArrayStringable`](crate::program::model::data::array_stringable::ArrayStringable) are
    /// expected to override this to return `true`.
    fn is_array_stringable_type(&self) -> bool {
        false
    }

    /// Stands in for `instanceof AbstractStringDataType`, used by the same `MetaDataType::get_meta`
    /// port. Implementors of
    /// [`AbstractStringDataType`](crate::program::model::data::abstract_string_data_type::AbstractStringDataType)
    /// are expected to override this to return `true`.
    fn is_string_type(&self) -> bool {
        false
    }

    /// Stands in for `dt instanceof Enum ? (Enum) dt : null`, used by the same `get_metatype`
    /// port to recover [`Enum::is_signed`]. See [`as_pointer`](Self::as_pointer) for why this is
    /// by-reference rather than by-value.
    fn as_enum(&self) -> Option<&dyn Enum> {
        None
    }

    /// Stands in for `dt instanceof Array ? (Array) dt : null`, used by
    /// [`is_undefined_array`](crate::program::model::data::undefined::is_undefined_array) to
    /// recover an array's element type. Mirrors the existing `into_composite`/
    /// `into_array_stringable` downcast stand-ins.
    fn into_array(self: Box<Self>) -> Option<Box<dyn crate::program::model::data::array::Array>> {
        None
    }

    /// Stands in for `dt instanceof Composite ? (Composite) dt : null`, used by
    /// [`CompositeTestUtils::dump`](crate::program::model::data::composite_test_utils::dump) to
    /// recurse into a component's data type only when it is itself a composite.
    fn into_composite(
        self: Box<Self>,
    ) -> Option<Box<dyn crate::program::model::data::composite::Composite>> {
        None
    }

    /// Stands in for `dt instanceof Pointer ? (Pointer) dt : null`, used by
    /// [`NoisyStructureBuilder::add_data_type`](crate::program::model::data::noisy_structure_builder::NoisyStructureBuilder::add_data_type).
    /// A by-reference sibling of [`into_array_stringable`](Self::into_array_stringable)/
    /// [`into_composite`](Self::into_composite) (which consume `Box<Self>`): that caller only
    /// ever holds an `Arc<dyn DataType>`, from which a `Box<Self>` cannot be recovered, so the
    /// downcast is exposed by reference instead.
    fn as_pointer(&self) -> Option<&dyn crate::program::model::data::pointer::Pointer> {
        None
    }

    /// Stands in for `dt instanceof Structure ? (Structure) dt : null`, used by the same port to
    /// check whether a pointer-reference target is an already-populated Structure. See
    /// [`as_pointer`](Self::as_pointer) for why this is by-reference rather than by-value.
    fn as_structure(&self) -> Option<&dyn crate::program::model::data::structure::Structure> {
        None
    }

    /// Stands in for `dt instanceof Array ? (Array) dt : null`, used by
    /// [`VariableOffset`](crate::program::model::listing::variable_offset::VariableOffset)'s
    /// `getObjects()` port to resolve array-indexed sub-operand names. See
    /// [`as_pointer`](Self::as_pointer) for why this is by-reference rather than by-value.
    fn as_array(&self) -> Option<&dyn crate::program::model::data::array::Array> {
        None
    }

    /// Stands in for `dt instanceof PartialUnion ? (PartialUnion) dt : null`, used by the same
    /// port. See [`as_pointer`](Self::as_pointer) for why this is by-reference rather than
    /// by-value.
    fn as_partial_union(
        &self,
    ) -> Option<&dyn crate::program::model::pcode::partial_union::PartialUnion> {
        None
    }

    /// Stands in for `dt instanceof Dynamic ? (Dynamic) dt : null`, used by
    /// [`DataTypeInstance`](crate::program::model::data::data_type_instance::DataTypeInstance)'s
    /// port of `DataTypeInstance.getDataTypeInstance(...)` to recover
    /// [`Dynamic::can_specify_length`]/[`Dynamic::get_dynamic_length`]. See
    /// [`as_pointer`](Self::as_pointer) for why this is by-reference rather than by-value.
    fn as_dynamic(&self) -> Option<&dyn crate::program::model::data::dynamic::Dynamic> {
        None
    }

    /// Stands in for `dt instanceof DynamicDataType ? (DynamicDataType) dt : null`: the types
    /// whose components are laid out from the bytes they are applied to. Used by the listing's
    /// port of `CodeManager.addDataReferences` / `containsAddressComponents`
    /// (`dt instanceof DynamicDataType`), which walks such a type's components for pointers.
    fn as_dynamic_data_type(&self) -> Option<&dyn crate::program::model::data::dynamic_data_type::DynamicDataType> {
        None
    }

    /// Stands in for `dt instanceof FactoryDataType ? (FactoryDataType) dt : null`, used by the
    /// same `DataTypeInstance` port to recover [`FactoryDataType::get_data_type`]. See
    /// [`as_pointer`](Self::as_pointer) for why this is by-reference rather than by-value.
    fn as_factory(&self) -> Option<&dyn crate::program::model::data::factory_data_type::FactoryDataType> {
        None
    }

    /// Stands in for `dt instanceof TypeDef ? (TypeDef) dt : null`, used by
    /// [`DataUtilities`](crate::program::model::data::data_utilities::DataUtilities)'s port of
    /// the private `DataUtilities.isDefaultData(DataType)`, which needs
    /// [`TypeDef::is_auto_named`]/[`TypeDef::get_data_type`] without consuming ownership of the
    /// borrowed `dt`. See [`as_pointer`](Self::as_pointer) for why this is by-reference rather
    /// than by-value.
    fn as_typedef(&self) -> Option<&dyn crate::program::model::data::typedef::TypeDef> {
        None
    }

    /// Stands in for `dt instanceof Composite ? (Composite) dt : null`, used by
    /// [`data_organization_impl`](crate::program::model::data::data_organization_impl)'s port of
    /// `DataOrganizationImpl.getAlignment(DataType)` to recover a composite's own computed
    /// alignment. See [`as_pointer`](Self::as_pointer) for why this is by-reference rather than
    /// by-value.
    fn as_composite(&self) -> Option<&dyn crate::program::model::data::composite::Composite> {
        None
    }

    /// Mutable counterpart to [`as_composite`](Self::as_composite), used by
    /// [`UpdateDataTypeDescriptionQuickFix`](crate::feature::base::replace::items::update_data_type_description_quick_fix::UpdateDataTypeDescriptionQuickFix)'s
    /// port of `execute()`, which needs `Composite.setDescription` (mutable) rather than just a
    /// read-only downcast. Implementors of
    /// [`Composite`](crate::program::model::data::composite::Composite) are expected to override
    /// this (alongside `as_composite`) to return `Some(self)`.
    fn as_composite_mut(&mut self) -> Option<&mut dyn crate::program::model::data::composite::Composite> {
        None
    }

    /// Mutable counterpart to [`as_enum`](Self::as_enum), used by the same
    /// `UpdateDataTypeDescriptionQuickFix::execute()` port as
    /// [`as_composite_mut`](Self::as_composite_mut), which needs `Enum.setDescription`
    /// (mutable). Implementors of [`Enum`](crate::program::model::data::enum_::Enum) are
    /// expected to override this (alongside `as_enum`) to return `Some(self)`.
    fn as_enum_mut(&mut self) -> Option<&mut dyn crate::program::model::data::enum_::Enum> {
        None
    }

    /// Stands in for `dt instanceof AbstractIntegerDataType ? (AbstractIntegerDataType) dt :
    /// null`, used by
    /// [`Declaration::set_data_type`](crate::app::util::cparser::c::declaration::Declaration::set_data_type)'s
    /// port of `Declaration.setDataType(DataType)`, which needs
    /// [`AbstractIntegerDataType::get_opposite_signedness_data_type`] -- not just the
    /// [`is_integer_type`](Self::is_integer_type)/[`is_signed_integer_type`](Self::is_signed_integer_type)
    /// booleans already on this trait for a different, narrower purpose (see those methods' own
    /// docs). See [`as_pointer`](Self::as_pointer) for why this is by-reference rather than
    /// by-value. Implementors of
    /// [`AbstractIntegerDataType`](crate::program::model::data::abstract_integer_data_type::AbstractIntegerDataType)
    /// are expected to override this to return `Some(self)`.
    fn as_abstract_integer(
        &self,
    ) -> Option<&dyn crate::program::model::data::abstract_integer_data_type::AbstractIntegerDataType> {
        None
    }

    /// Stands in for `dt instanceof AbstractStringDataType ? (AbstractStringDataType) dt : null`,
    /// used by [`StringDataInstance`](crate::program::model::data::string_data_instance::StringDataInstance)
    /// to recover a string data type's layout. Concrete string data types override this.
    fn as_abstract_string(
        &self,
    ) -> Option<&dyn crate::program::model::data::abstract_string_data_type::AbstractStringDataType> {
        None
    }

    /// Stands in for `dt instanceof ArrayStringable ? (ArrayStringable) dt : null` on a borrowed
    /// data type (see [`into_array_stringable`](Self::into_array_stringable) for the owned form).
    /// Implementors of
    /// [`ArrayStringable`](crate::program::model::data::array_stringable::ArrayStringable)
    /// override this.
    fn as_array_stringable(
        &self,
    ) -> Option<&dyn crate::program::model::data::array_stringable::ArrayStringable> {
        None
    }

    /// Stands in for `dt instanceof DataTypeWithCharset ? (DataTypeWithCharset) dt : null`, used
    /// by [`StringDataInstance`](crate::program::model::data::string_data_instance::StringDataInstance)
    /// to find the charset of a string or char data type. Implementors of
    /// [`DataTypeWithCharset`](crate::program::model::data::data_type_with_charset::DataTypeWithCharset)
    /// override this.
    fn as_data_type_with_charset(
        &self,
    ) -> Option<&dyn crate::program::model::data::data_type_with_charset::DataTypeWithCharset> {
        None
    }

    /// Stands in for `dt instanceof Union ? (Union) dt : null`, used by
    /// [`DataTypeUtilities::get_merger`](crate::program::database::data::data_type_utilities::DataTypeUtilities::get_merger)
    /// to recover a union operand for merging. See [`as_pointer`](Self::as_pointer) for why this
    /// is by-reference rather than by-value.
    fn as_union(&self) -> Option<&dyn crate::program::model::data::union::Union> {
        None
    }

    /// Stands in for `dt instanceof FunctionDefinition ? (FunctionDefinition) dt : null`, used by
    /// [`DataTypeUtilities`](crate::program::database::data::data_type_utilities::DataTypeUtilities)'s
    /// port of `getDirectContainedDatatypes` to recover a function definition's return type and
    /// arguments. See [`as_pointer`](Self::as_pointer) for why this is by-reference rather than
    /// by-value.
    fn as_function_definition(
        &self,
    ) -> Option<&dyn crate::program::model::data::function_definition::FunctionDefinition> {
        None
    }

    /// Stands in for `dt instanceof BuiltInDataType ? (BuiltInDataType) dt : null`, used by
    /// [`DataTypeUtilities::is_same_kind_data_type`](crate::program::database::data::data_type_utilities::DataTypeUtilities::is_same_kind_data_type)
    /// to detect its "same kind" fallback case for built-in types. See
    /// [`as_pointer`](Self::as_pointer) for why this is by-reference rather than by-value.
    fn as_built_in_data_type(
        &self,
    ) -> Option<&dyn crate::program::model::data::built_in_data_type::BuiltInDataType> {
        None
    }

    /// Stands in for `dt instanceof BuiltIn ? (BuiltIn) dt : null`, used by the same port to
    /// distinguish a shared-superclass `BuiltIn` implementation (which shares "same kind" status
    /// with other implementations of the same concrete superclass) from other `BuiltInDataType`
    /// implementations (which must match exactly), and by
    /// [`DataTypeUtilities`](crate::program::database::data::data_type_utilities::DataTypeUtilities)'s
    /// `canHaveConflictName` port to exclude most `BuiltIn` types from conflict-name handling. See
    /// [`as_pointer`](Self::as_pointer) for why this is by-reference rather than by-value.
    fn as_built_in(&self) -> Option<&dyn crate::program::model::data::built_in::BuiltIn> {
        None
    }

    /// Stands in for `dt instanceof BitFieldDataType ? (BitFieldDataType) dt : null`, used by the
    /// same `DataOrganizationImpl.getAlignment(DataType)` port to recover a bitfield's base data
    /// type. Predates the real [`BitFieldDataType`](crate::program::model::data::bit_field_data_type::BitFieldDataType)
    /// port, so the downcast target is still the
    /// [`seam_stubs::BitFieldDataType`](crate::program::seam_stubs::BitFieldDataType) placeholder
    /// (kept as-is to avoid disturbing its existing call sites); see
    /// [`as_bit_field_data_type`](Self::as_bit_field_data_type) for a downcast to the real,
    /// full-fidelity type. Implementors representing a bitfield are expected to override both
    /// this and [`is_bit_field_type`](Self::is_bit_field_type).
    fn as_bit_field(&self) -> Option<&dyn crate::program::seam_stubs::BitFieldDataType> {
        None
    }

    /// Stands in for `dt instanceof BitFieldDataType ? (BitFieldDataType) dt : null`, downcasting
    /// to the real, fully-ported
    /// [`BitFieldDataType`](crate::program::model::data::bit_field_data_type::BitFieldDataType)
    /// struct rather than the older [`as_bit_field`](Self::as_bit_field) placeholder trait target.
    /// Used by [`BitFieldDataType::is_equivalent`][bfeq]'s port of
    /// `BitFieldDataType.isEquivalent(DataType)`, which needs the other side's declared (not
    /// effective) `bitSize` field -- not exposed by the placeholder trait's `get_bit_size()`.
    ///
    /// [bfeq]: crate::program::model::data::bit_field_data_type::BitFieldDataType
    fn as_bit_field_data_type(
        &self,
    ) -> Option<&crate::program::model::data::bit_field_data_type::BitFieldDataType> {
        None
    }
}

/// Trivial fallback used by this trait's default methods where the Java interface has no
/// meaningful zero-value to fall back on.
struct EmptyDataType;
impl DataType for EmptyDataType {}

/// Trivial fallback used by [`DataType::get_default_settings`].
struct EmptyDataTypeSettings;
impl Settings for EmptyDataTypeSettings {}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDataType;
    impl DataType for MockDataType {}

    #[test]
    fn usable_as_trait_object() {
        let dt = MockDataType;
        let dyn_dt: &dyn DataType = &dt;
        assert_eq!(dyn_dt.get_length(), 0);
        assert!(!dyn_dt.is_zero_length());
        assert!(!dyn_dt.is_not_yet_defined());
        assert!(!dyn_dt.is_pointer());
        assert!(dyn_dt.get_settings_definitions().is_empty());
        assert!(dyn_dt.get_parents().is_empty());
    }

    #[test]
    fn default_display_name_delegates_to_name() {
        struct Named;
        impl DataType for Named {
            fn get_name(&self) -> String {
                "byte".to_string()
            }
        }
        let dt = Named;
        assert_eq!(dt.get_display_name(), "byte");
    }

    #[test]
    fn default_path_name_uses_root_category() {
        struct Named;
        impl DataType for Named {
            fn get_name(&self) -> String {
                "byte".to_string()
            }
        }
        let dt = Named;
        assert_eq!(dt.get_path_name(), "/byte");
    }

    #[test]
    fn overriding_is_pointer_and_aligned_length() {
        struct PointerLike;
        impl DataType for PointerLike {
            fn is_pointer(&self) -> bool {
                true
            }
            fn get_length(&self) -> i32 {
                8
            }
        }
        let dt = PointerLike;
        assert!(dt.is_pointer());
        assert_eq!(dt.get_aligned_length(), 8);
    }

    #[test]
    fn default_encode_value_and_representation_are_unsupported() {
        struct NotEncodable;
        impl DataType for NotEncodable {}

        struct MockBuf;
        impl MemBuffer for MockBuf {
        fn get_byte(&self, _offset: i32) -> Result<u8, crate::program::model::mem::MemoryAccessException> {
            unimplemented!("not exercised by these tests")
        }
        fn get_bytes(&self, _buf: &mut [u8], _offset: i32) -> usize {
            unimplemented!("not exercised by these tests")
        }
        fn is_big_endian(&self) -> bool {
            unimplemented!("not exercised by these tests")
        }
            fn get_address(&self) -> crate::program::model::address::Address {
                crate::program::model::address::SpecialAddress::no_address()
            }
        }

        struct MockSettings;
        impl Settings for MockSettings {}

        let dt = NotEncodable;
        assert!(!dt.is_encodable());
        assert!(dt
            .encode_value(&0i32, &MockBuf, &MockSettings, -1)
            .is_err());
        assert!(dt
            .encode_representation("0", &MockBuf, &MockSettings, -1)
            .is_err());
    }
}
