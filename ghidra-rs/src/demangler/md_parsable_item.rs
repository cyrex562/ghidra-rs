//! The parse tree of the Microsoft demangler: a tagged arena graph.
//!
//! # Shape decision (AGENTS.md "Choosing the Rust shape"; `OWNERSHIP_MIGRATION.md` convention 4)
//!
//! `mdemangler.MDParsableItem` is an abstract class (R11: instance state + abstract behaviour)
//! with ~115 subclasses (`MDType`, `MDDataType`, `MDObject`, `MDQualifier`, `MDTypeInfo`, ...)
//! that the *parser builds dynamically* -- the grammar decides at parse time which subclass to
//! instantiate -- and whose instances are shared (back-references return the *same*
//! `MDDataType`/name object to several parents, and `insert` mutates some of them, e.g.
//! `MDFunctionType.setFromModifier`). `CONVENTION_QUEUE`'s rule for "a hierarchy a parser builds
//! dynamically" is GRAPH, i.e. convention 4: a tagged arena.
//!
//! So there is no `trait MDParsableItem` and no `Box<dyn ..>`:
//!
//! * [`crate::demangler::md_mang::MdMang`] owns the arena (`Vec` of slots);
//! * every cross-reference is a `Copy` [`ItemId`];
//! * the tag is the [`Item`] enum (one payload struct per Java class family; classes that differ
//!   only by a constant -- `MDIntDataType`, `MDInt64DataType`, `MDVoidDataType`, `MDClassType`,
//!   `MDRTTI0..3`, ... -- are one payload with a kind field, since Java's per-class override was
//!   just `getTypeName()` returning a literal);
//! * operations (`parse`, `insert`, `toString`) are `impl MdMang` methods dispatching on the tag,
//!   so adding an operation is one `match` rather than a method on 115 classes;
//! * each slot also carries the Java class' simple name and start-index offset so the
//!   parse-info subclass (`MDMangParseInfo`) can report exactly what Java reports.
//!
//! The `MDMang` subclasses (`MDMangVS2013`, `MDMangVS2015`, `MDMangGhidra`, `MDMangGenericize`,
//! `MDMangParseInfo`) override a small, closed set of hooks, so they are the closed
//! [`crate::demangler::md_mang::Variant`] enum rather than a trait.

use num_bigint::BigInt;

/// Typed, `Copy` handle to a node in an [`crate::demangler::md_mang::MdMang`] arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ItemId(pub(crate) u32);

impl ItemId {
    #[inline]
    pub(crate) fn idx(self) -> usize {
        self.0 as usize
    }
}

/// Per-node metadata: the Java class' simple name and `startIndexOffset` (used only for parse
/// information reporting).
#[derive(Debug, Clone, Copy)]
pub struct ItemMeta {
    /// Simple name of the Java class this node stands for (e.g. `"MDPointerType"`).
    pub class_name: &'static str,
    /// Mirrors `MDParsableItem.startIndexOffset`.
    pub start_index_offset: usize,
}

/// One arena slot.
#[derive(Debug, Clone)]
pub struct Slot {
    pub meta: ItemMeta,
    pub item: Item,
}

/// `MDEncodedNumber` / `MDSignedEncodedNumber`.
#[derive(Debug, Clone)]
pub struct EncodedNumber {
    /// Absolute value (Java keeps the magnitude here and the sign separately).
    pub value: BigInt,
    /// Whether this is the `MDSignedEncodedNumber` flavour (accepts a leading `?`).
    pub signed_kind: bool,
    /// Set when a `?` prefix was parsed (only for the signed flavour).
    pub negative: bool,
}

/// `MDString`.
#[derive(Debug, Clone, Default)]
pub struct MdString {
    pub name: String,
    pub byte_array: Vec<u8>,
    pub char_type: char,
    pub type_size: usize,
    pub crc_pass: bool,
    pub len_val: i32,
    pub crc_val: i64,
    pub has_addr: bool,
    pub addr_val: i64,
}

/// Signedness of an `MDDataType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sign {
    Signed,
    SpecifiedSigned,
    Unsigned,
}

/// The `MDComplexType` subclass tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComplexTag {
    /// `MDComplexType` itself (type code `L`): empty type name.
    Plain,
    Class,
    Coclass,
    Cointerface,
    Struct,
    Union,
    Enum,
}

/// Data carried by `MDComplexType` and its subclasses.
#[derive(Debug, Clone)]
pub struct Complex {
    pub tag: ComplexTag,
    /// The embedded `MDQualifiedName`.
    pub qualified_name: ItemId,
    /// `MDEnumType.enumTypeName` (set while parsing).
    pub enum_type_name: String,
    pub underlying_type_name: String,
    pub underlying_full_type_name: String,
}

/// The `MDModifierType` subclass tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModifierTag {
    Array,
    Question,
    Pointer,
    Reference,
    /// `MDDataReferenceType`
    DataReference,
    DataRightReference,
    FunctionIndirect,
    /// `MDPointerRefDataType`
    PointerRef,
}

/// Data carried by `MDModifierType` and its subclasses.
#[derive(Debug, Clone)]
pub struct Modifier {
    pub tag: ModifierTag,
    pub is_const: bool,
    pub is_volatile: bool,
    pub cv_mod: ItemId,
    pub ref_type: Option<ItemId>,
    /// `MDQuestionModifierType.suffix`.
    pub suffix: Option<String>,
}

/// Which `MDDataType` subclass a node is.
#[derive(Debug, Clone)]
pub enum DataKind {
    /// `MDDataType` itself and the simple built-ins whose only override is `getTypeName()`
    /// (`char`, `short`, `int`, `long`, `float`, `double`, `long double`, `...`).
    Plain,
    /// `MDVoidDataType`.
    Void { printable: bool },
    /// An `MDExtendedType` whose only override is `getTypeName()`.
    Extended,
    /// `MDW64Type`.
    W64 { inner: Option<ItemId> },
    /// `MDCustomType`.
    Custom { qualified_name: Option<ItemId> },
    /// `MDNamedUnspecifiedType`.
    NamedUnspecified { qualified_name: Option<ItemId> },
    /// `MDEmptyParameterType`.
    EmptyParameter,
    /// `MDEndParameterType`.
    EndParameter,
    /// `MDArrayReferencedType`.
    ArrayReferenced { array_string: String, ref_type: Option<ItemId> },
    /// `MDComplexType` and subclasses.
    Complex(Complex),
    /// `MDModifierType` and subclasses.
    Modifier(Modifier),
}

/// `MDDataType` and its subclasses.
#[derive(Debug, Clone)]
pub struct DataType {
    pub sign: Sign,
    /// `MDDataType.typeName` (the literal for the simple kinds).
    pub type_name: Option<String>,
    /// `MDType.name`.
    pub name: String,
    pub kind: DataKind,
}

/// `MDFunctionType`.
#[derive(Debug, Clone)]
pub struct FunctionType {
    pub convention: Option<ItemId>,
    pub ret_type: Option<ItemId>,
    pub args_list: Option<ItemId>,
    pub this_pointer_cv_mod: Option<ItemId>,
    pub throw_attribute: Option<ItemId>,
    pub has_cv_modifier: bool,
    pub has_return: bool,
    pub has_args: bool,
    pub is_type_cast: bool,
    pub from_modifier: bool,
    pub based: Option<ItemId>,
}

/// `MDArgumentsList`.
#[derive(Debug, Clone, Default)]
pub struct ArgumentsList {
    pub args: Vec<ItemId>,
}

/// `MDCallingConvention`.
#[derive(Debug, Clone, Default)]
pub struct CallingConvention {
    pub convention: String,
    pub exported: bool,
}

/// `MDThrowAttribute`.
#[derive(Debug, Clone)]
pub struct ThrowAttribute {
    pub args_list: ItemId,
    pub is_no_except: bool,
    pub has_throw: bool,
}

/// `MDCVMod`'s `CvModifierType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvModType {
    Plain,
    Pointer,
    Reference,
    RightReference,
    Array,
    Question,
    Other,
}

/// `MDCVMod`'s `CvPrefix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvPrefix {
    Ptr64,
    Unaligned,
    Restrict,
}

/// `MDCVMod`.
#[derive(Debug, Clone)]
pub struct CvMod {
    pub is_pointer64: bool,
    pub is_unaligned: bool,
    pub is_restricted: bool,
    pub is_this_pointer_mod: bool,
    pub is_lref: bool,
    pub is_rref: bool,
    pub is_const: bool,
    pub is_volatile: bool,
    pub is_function: bool,
    pub is_based: bool,
    pub is_member: bool,
    pub is_data: bool,
    pub found_managed_property: bool,
    pub is_gc: bool,
    pub is_pin_pointer: bool,
    pub is_cli_property: bool,
    pub is_cli_array: bool,
    pub array_rank: u32,
    pub no_properties: bool,
    pub no_cv: bool,
    pub qual: Option<ItemId>,
    pub this_pointer_cv_mod: Option<ItemId>,
    pub based_type: Option<ItemId>,
    pub prefix_list: Vec<CvPrefix>,
    pub mod_type: CvModType,
}

/// `MDBasedAttribute`.
#[derive(Debug, Clone, Default)]
pub struct BasedAttribute {
    pub based_name: Option<String>,
    pub based_ptr_based: bool,
    pub parsed: bool,
}

/// `MDQualifiedName`.
#[derive(Debug, Clone)]
pub struct QualifiedName {
    pub name: ItemId,
    pub qualification: ItemId,
}

/// `MDQualification`.
#[derive(Debug, Clone, Default)]
pub struct Qualification {
    pub quals: Vec<ItemId>,
}

/// `MDQualifier`.
#[derive(Debug, Clone, Default)]
pub struct Qualifier {
    pub name: Option<ItemId>,
    pub template_name: Option<ItemId>,
    pub name_anonymous: Option<ItemId>,
    pub name_interface: Option<ItemId>,
    pub name_nested: Option<ItemId>,
    pub name_numbered: Option<ItemId>,
    pub name_q: Option<ItemId>,
    pub name_c: Option<ItemId>,
}

/// `MDReusableName`.
#[derive(Debug, Clone, Default)]
pub struct ReusableName {
    pub fragment: Option<ItemId>,
    pub template_name: Option<ItemId>,
    pub special_name: Option<String>,
}

/// `MDFragmentName`.
#[derive(Debug, Clone)]
pub struct FragmentName {
    pub name: Option<String>,
    pub strip_terminator: bool,
}

/// `MDBasicName`.
#[derive(Debug, Clone, Default)]
pub struct BasicName {
    pub special_name: Option<ItemId>,
    pub template_name_and_arguments: Option<ItemId>,
    pub reusable_name: Option<ItemId>,
    pub embedded_object: Option<ItemId>,
    pub embedded_object_qualification: Option<ItemId>,
    pub name_modifier: Option<ItemId>,
}

/// `MDQualifiedBasicName`.
#[derive(Debug, Clone)]
pub struct QualifiedBasicName {
    pub basic_name: ItemId,
    pub qualification: ItemId,
}

/// `MDNestedName`.
#[derive(Debug, Clone, Default)]
pub struct NestedName {
    pub object_cpp: Option<ItemId>,
    pub mangled: String,
}

/// `MDNumberedNamespace`.
#[derive(Debug, Clone)]
pub struct NumberedNamespace {
    pub num: ItemId,
}

/// `MDSpecialName`.
#[derive(Debug, Clone, Default)]
pub struct SpecialName {
    pub name: Option<String>,
    pub is_constructor: bool,
    pub is_destructor: bool,
    pub is_type_cast: bool,
    pub is_qualified: bool,
    pub rtti_number: i32,
    pub mstring: Option<ItemId>,
    pub cast_type_string: Option<String>,
    pub xtor_qual: Option<ItemId>,
    pub cast_type: Option<ItemId>,
}

/// `MDTemplateNameAndArguments`.
#[derive(Debug, Clone, Default)]
pub struct TemplateNameAndArguments {
    pub template_name: Option<ItemId>,
    pub args: Option<ItemId>,
}

/// `MDTemplateArgumentsList`.
#[derive(Debug, Clone, Default)]
pub struct TemplateArgumentsList {
    pub args: Vec<ItemId>,
    pub comma_delimiter: Vec<bool>,
}

/// `MDTemplateConstant`.
#[derive(Debug, Clone, Default)]
pub struct TemplateConstant {
    pub name: String,
    pub address_maybe: String,
}

/// `MDObjectCPP` (and `MDObjectCodeView`).
#[derive(Debug, Clone, Default)]
pub struct ObjectCpp {
    pub hashed_object: Option<ItemId>,
    pub qualified_name: Option<ItemId>,
    pub type_info: Option<ItemId>,
    pub embedded_object_flag: bool,
    pub hashed_object_flag: bool,
    /// `true` for `MDObjectCodeView`.
    pub code_view: bool,
}

/// `MDObjectCPP.MDHashedObject`.
#[derive(Debug, Clone)]
pub struct HashedObject {
    pub hash_string: String,
    pub qualification: ItemId,
}

/// `MDObjectC`.
#[derive(Debug, Clone)]
pub struct ObjectC {
    pub name: ItemId,
    pub convention_index: i32,
    pub num_parameter_bytes: i32,
}

/// The `MDObjectReserved` subclass tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservedKind {
    Bracket,
    Catch,
    CatchSym,
    CatchableType,
    CatchableTypeArray,
    EhHandler,
    ThrowInfo,
    TryBlockTable,
    UnknownReserved,
    UnwindFunclet,
    UnwindTable,
}

/// `MDObjectReserved` and its subclasses.
#[derive(Debug, Clone)]
pub struct ObjectReserved {
    pub kind: ReservedKind,
    pub digits: String,
    pub object_cpp: Option<ItemId>,
    pub object_cpp_list: Vec<ItemId>,
    pub data_type: Option<ItemId>,
    pub remainder: String,
    /// `MDObjectBracket.fragmentName`.
    pub fragment_name: Option<ItemId>,
    /// `MDObjectBracket.dollarOption` (never assigned by the Java parser).
    pub dollar_option: Option<ItemId>,
}

/// `MDTypeInfo.AccessSpecifier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    NotSpecified,
    Private,
    Protected,
    Public,
}

/// `MDTypeInfo.StorageClass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    NotSpecified,
    Static,
    Virtual,
}

/// `MDTypeInfo.PointerFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerFormat {
    NotSpecified,
    Near,
    Far,
}

/// `MDVCall`'s `thisModel`/`callModel` (near or far).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NearFar {
    Near,
    Far,
}

/// `MDVCall.VfptrModel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfptrModel {
    Near,
    Far,
    Based,
}

/// Which `MDVxTable` subclass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VxKind {
    VfTable,
    VbTable,
    Rtti4,
}

/// Which `MDTypeInfo` subclass (and that subclass' own state).
#[derive(Debug, Clone)]
pub enum TypeInfoKind {
    /// `MDTypeInfo` itself.
    Plain,
    /// `MDRTTI0`..`MDRTTI3` (`AbstractMDMetaClass`).
    Rtti(u8),
    /// `MDVariableInfo`.
    Variable { cv_mod: ItemId },
    /// `MDGuard`.
    Guard { guard_number: ItemId },
    /// `MDVxTable` and subclasses (`MDVFTable`, `MDVBTable`, `MDRTTI4`).
    VxTable { which: VxKind, cv_mod: ItemId, nested: Vec<ItemId>, good_nested_termination: bool },
    /// `MDFunctionInfo`.
    Function,
    /// `MDMemberFunctionInfo`.
    MemberFunction,
    /// `MDVFAdjustor`.
    VfAdjustor { adjustment: ItemId },
    /// `MDVtordisp`.
    Vtordisp { vtor_displacement: ItemId, adjustment: ItemId },
    /// `MDVtordispex`.
    Vtordispex { a: ItemId, b: ItemId, c: ItemId, d: ItemId },
    /// `MDVCall`.
    VCall {
        call_index: ItemId,
        this_model: NearFar,
        call_model: NearFar,
        vfptr_model: VfptrModel,
        based_type: Option<ItemId>,
    },
}

/// `MDTypeInfo` and its subclasses.
#[derive(Debug, Clone)]
pub struct TypeInfo {
    pub storage: Storage,
    pub access: Access,
    pub pointer_format: PointerFormat,
    pub is_thunk: bool,
    pub is_member: bool,
    pub is_extern_c: bool,
    pub special_handling_code: char,
    pub md_type: Option<ItemId>,
    pub is_type_cast: bool,
    pub kind: TypeInfoKind,
}

/// `MDDotSeparatedItem`. The Java class keeps its sub-items in a private field with no accessor,
/// so only the demangled text of each piece is retained.
#[derive(Debug, Clone, Default)]
pub struct DotSeparatedItem {
    pub first_is_dot: bool,
    pub sub_items: Vec<Option<String>>,
}

/// The tag of the tagged arena: one variant per `MDParsableItem` class family.
#[derive(Debug, Clone)]
pub enum Item {
    EncodedNumber(EncodedNumber),
    MdString(MdString),
    /// Plain `MDType` (used by `MDGuard`/`MDVxTable` as an empty type).
    MdType,
    Data(DataType),
    Function(FunctionType),
    ArgumentsList(ArgumentsList),
    CallingConvention(CallingConvention),
    ThrowAttribute(ThrowAttribute),
    CvMod(CvMod),
    Based(BasedAttribute),
    QualifiedName(QualifiedName),
    Qualification(Qualification),
    Qualifier(Qualifier),
    ReusableName(ReusableName),
    FragmentName(FragmentName),
    BasicName(BasicName),
    QualifiedBasicName(QualifiedBasicName),
    NestedName(NestedName),
    NumberedNamespace(NumberedNamespace),
    SpecialName(SpecialName),
    TemplateNameAndArguments(TemplateNameAndArguments),
    TemplateArgumentsList(TemplateArgumentsList),
    TemplateConstant(TemplateConstant),
    ObjectCpp(ObjectCpp),
    HashedObject(HashedObject),
    ObjectC(ObjectC),
    Reserved(ObjectReserved),
    TypeInfo(TypeInfo),
    DotSeparated(DotSeparatedItem),
}
