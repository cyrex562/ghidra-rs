//! Minimal placeholder traits for core types not yet ported, used to break
//! dependency cycles. Each placeholder is replaced by the real port later.

use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::swift::nodes::swift_node::{NodeProperties, SwiftNode, SwiftNodeBase};
use crate::program::model::symbol::{Namespace, DELIMITER};
/// Placeholder for `ghidra.app.util.demangler.DemanglerUtil.stripSuperfluousSignatureSpaces`,
/// needed by [`crate::demangler::demangled_type::DemangledType::set_name`].
///
/// `DemanglerUtil` is a concrete class of static utility methods, not an interface, so this is a
/// plain free function rather than a trait; the rest of `DemanglerUtil`'s surface (the
/// `demangle(...)` overloads and `getDemanglers()`) is not modeled since nothing ported yet needs
/// it.
///
/// Removes superfluous function-signature spaces: the leading space before `*`/`&`/`)`, and the
/// trailing space after `(`/`,`.
pub fn strip_superfluous_signature_spaces(s: &str) -> String {
    let step1 = leading_parameter_space_pattern().replace_all(s, "$1");
    trailing_parameter_space_pattern().replace_all(&step1, "$1").into_owned()
}

fn leading_parameter_space_pattern() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r" ([*&)])").unwrap())
}

fn trailing_parameter_space_pattern() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"([(,]) ").unwrap())
}

/// Placeholder for `ghidra.app.util.NamespaceUtils.getNamespaceQualifiedName`, needed by
/// [`crate::demangler::demangled_object::DemangledObjectBase::create_namespace`].
///
/// `NamespaceUtils` is a concrete class of static utility methods, not an interface, so this is a
/// plain free function rather than a trait (the same treatment as
/// [`strip_superfluous_signature_spaces`] above); the rest of `NamespaceUtils` is not modeled
/// since nothing ported yet needs it.
///
/// Renders `symbol_name` prefixed by `namespace`'s full path, e.g. `Foo::Bar::baz`. The
/// original's third parameter, `excludeLibraryName`, is not modeled: its only caller here always
/// passes `false`, and the `true` branch needs the unported `getNamespacePathWithoutLibrary`.
pub fn namespace_qualified_name(namespace: &dyn Namespace, symbol_name: &str) -> String {
    let mut s = String::new();
    if !namespace.is_global() {
        s.push_str(&namespace.get_name_with_path(true));
        s.push_str(DELIMITER);
    }
    s.push_str(symbol_name);
    s
}

#[cfg(test)]
mod strip_superfluous_signature_spaces_tests {
    use super::strip_superfluous_signature_spaces;

    #[test]
    fn removes_spaces_around_parameter_punctuation() {
        // Only the space before `*`/`&`/`)` and the space after `(`/`,` are superfluous; the
        // space before `,` (from a preceding parameter) is left alone, matching Java.
        assert_eq!(
            strip_superfluous_signature_spaces("void foo (int * , char & )"),
            "void foo (int* ,char&)"
        );
    }

    #[test]
    fn leaves_unrelated_spaces_alone() {
        assert_eq!(strip_superfluous_signature_spaces("Foo Bar"), "Foo Bar");
    }
}

/// Placeholder for `ghidra.app.util.demangler.DemangledDataType`, needed by
/// [`crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler`].
///
/// `MicrosoftDemangler`'s ported surface only ever passes this type through (as the return type of
/// `demangleType`/`MicrosoftDemanglerUtil.convertToDemangledDataType`, via the `setMangledContext`
/// it inherits from [`crate::demangler::demangled::Demangled`]), never calling a
/// `DemangledDataType`-specific member, so no members beyond that supertrait are declared here; the
/// real port also carries the full pointer/array/signedness/template surface `DemangledDataType`
/// itself defines (see the much larger suggested stub for it in the dependency-context notes).
pub trait DemangledDataTypeLike: crate::demangler::demangled::Demangled {}

/// `ghidra.app.util.demangler.AbstractDemangledFunctionDefinitionDataType`'s ABSTRACT surface
/// only (the one method with no body in Java, `getTypeString()`).
///
/// Promoted from a bloated placeholder (this trait used to declare every concrete member too) to
/// a real port at
/// [`AbstractDemangledFunctionDefinitionDataTypeBase`](crate::demangler::abstract_demangled_function_definition_data_type::AbstractDemangledFunctionDefinitionDataTypeBase) --
/// see that module for the shared state and concrete behavior (`toSignature`, the accessors,
/// ...). Per `scripts/shape_rules.py`'s directive for this abstract-class-with-state Java type,
/// the shared fields/methods live on that base struct; this trait declares only the one abstract
/// method each concrete subclass (`DemangledFunctionPointer`, and eventually
/// `DemangledFunctionReference`/`DemangledFunctionIndirect`) must supply.
pub trait AbstractDemangledFunctionDefinitionDataType: DemangledDataTypeLike {
    /// Returns the string for this type of reference (e.g. `*` or `&`).
    ///
    /// Mirrors the abstract `getTypeString()`.
    fn get_type_string(&self) -> String;

    /// Mirrors the concrete `toSignature(String)`, which every subclass inherits unmodified.
    /// Declared here (dyn-dispatchable) so [`DemangledDataType::as_function_definition_like`]
    /// can call it uniformly; each implementor's body just forwards to its embedded
    /// [`AbstractDemangledFunctionDefinitionDataTypeBase::to_signature`].
    fn to_signature(&self, name: Option<&str>) -> String;
}

/// Placeholder for `ghidra.app.util.demangler.DemangledDataType`, used by
/// `AbstractDemangledFunctionDefinitionDataType`.
///
/// `DemangledDataType` (766 lines in Java) is not ported -- it models the full C++ pointer/
/// array/class/enum/struct/template type-composition algorithm, which no in-repo caller needs
/// yet. Only the sliver of its surface `AbstractDemangledFunctionDefinitionDataTypeBase::
/// to_signature` genuinely needs is declared here: `get_signature` (already present), and
/// `as_function_definition_like`, which stands in for Java's
/// `instanceof DemangledFunctionPointer/DemangledFunctionReference/DemangledFunctionIndirect`
/// triple-check (those three types are the only `DemangledDataType`s whose signature is composed
/// specially by `toSignature`). Defaults to `None` so any future minimal `DemangledDataType`
/// implementor that is NOT one of those three function-like types needs no changes.
pub trait DemangledDataType: Send + Sync {
    fn get_signature(&self) -> String;

    /// Returns `Some(self)` if this is one of the three function-pointer/reference/indirect
    /// types whose `toSignature` is used directly (rather than just `getSignature()`) when it
    /// appears as a return type. See this trait's docs.
    fn as_function_definition_like(&self) -> Option<&dyn AbstractDemangledFunctionDefinitionDataType> {
        None
    }
}

/// Placeholder for `ghidra.app.util.demangler.microsoft.MicrosoftDemanglerOptions`, needed by
/// [`crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler`].
///
/// Java extends the already-ported [`crate::demangler::demangler_options::DemanglerOptions`] to
/// add Microsoft-specific fields; Rust has no struct inheritance, so this wraps a
/// `DemanglerOptions` by composition instead (the same treatment [`MicrosoftMangledContext`] gives
/// `MangledContext`). Only the members `MicrosoftDemangler` touches are modeled; the real port
/// also carries the `DEFAULT_UNDERLYING_OUTPUT` static and the `Json`-based `toString`.
#[derive(Debug, Clone)]
pub struct MicrosoftDemanglerOptions {
    base: crate::demangler::demangler_options::DemanglerOptions,
    error_on_remaining_chars: bool,
    interpretation: crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation,
    use_encoded_anonymous_namespace: bool,
    apply_udt_argument_type_tag: bool,
}

impl Default for MicrosoftDemanglerOptions {
    /// Mirrors the no-arg constructor's `defaultInits()`.
    fn default() -> Self {
        Self {
            base: crate::demangler::demangler_options::DemanglerOptions::new(),
            error_on_remaining_chars: true,
            interpretation:
                crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation::FunctionIfExists,
            // Mirrors `DEFAULT_MSD_USE_ANON_NS` / `DEFAULT_MSD_APPLY_UDT_TAG`.
            use_encoded_anonymous_namespace: true,
            apply_udt_argument_type_tag: false,
        }
    }
}

impl MicrosoftDemanglerOptions {
    /// Mirrors the default constructor `MicrosoftDemanglerOptions()`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Mirrors `MicrosoftDemanglerOptions(boolean errorOnRemainingCharsArg)`.
    pub fn with_error_on_remaining_chars(error_on_remaining_chars: bool) -> Self {
        Self { error_on_remaining_chars, ..Self::default() }
    }

    /// Mirrors the `MicrosoftDemanglerOptions(DemanglerOptions copy)` copy constructor's `else`
    /// branch: since a plain [`crate::demangler::demangler_options::DemanglerOptions`] is never
    /// also a `MicrosoftDemanglerOptions` in Rust (no downcasting), only the base fields are ever
    /// preserved and the Microsoft-specific ones always fall back to defaults -- the `if (copy
    /// instanceof MicrosoftDemanglerOptions mCopy)` branch is unreachable from this constructor.
    pub fn from_base(base: &crate::demangler::demangler_options::DemanglerOptions) -> Self {
        Self { base: base.clone(), ..Self::default() }
    }

    /// Mirrors `setErrorOnRemainingChars(boolean)`.
    pub fn set_error_on_remaining_chars(&mut self, error_on_remaining_chars_arg: bool) {
        self.error_on_remaining_chars = error_on_remaining_chars_arg;
    }

    /// Mirrors `errorOnRemainingChars()`.
    pub fn error_on_remaining_chars(&self) -> bool {
        self.error_on_remaining_chars
    }

    /// Mirrors `setInterpretation(MsCInterpretation)`.
    pub fn set_interpretation(
        &mut self,
        interpretation_arg: crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation,
    ) {
        self.interpretation = interpretation_arg;
    }

    /// Mirrors `getInterpretation()`.
    pub fn interpretation(
        &self,
    ) -> crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation {
        self.interpretation
    }

    /// Mirrors `setUseEncodedAnonymousNamespace(boolean)`.
    pub fn set_use_encoded_anonymous_namespace(&mut self, use_encoded_anonymous_namespace_arg: bool) {
        self.use_encoded_anonymous_namespace = use_encoded_anonymous_namespace_arg;
    }

    /// Mirrors `getUseEncodedAnonymousNamespace()`.
    pub fn use_encoded_anonymous_namespace(&self) -> bool {
        self.use_encoded_anonymous_namespace
    }

    /// Mirrors `setApplyUdtArgumentTypeTag(boolean)`.
    pub fn set_apply_udt_argument_type_tag(&mut self, apply_udt_argument_type_tag_arg: bool) {
        self.apply_udt_argument_type_tag = apply_udt_argument_type_tag_arg;
    }

    /// Mirrors `getApplyUdtArgumentTypeTag()`.
    pub fn apply_udt_argument_type_tag(&self) -> bool {
        self.apply_udt_argument_type_tag
    }

    /// Mirrors `demangleOnlyKnownPatterns()`, inherited unchanged from the base
    /// `DemanglerOptions`.
    pub fn demangle_only_known_patterns(&self) -> bool {
        self.base.demangle_only_known_patterns()
    }

    /// Returns the wrapped base options.
    ///
    /// Stands in for an upcast to `DemanglerOptions`, which Rust's lack of struct inheritance
    /// doesn't otherwise offer.
    pub fn base(&self) -> &crate::demangler::demangler_options::DemanglerOptions {
        &self.base
    }
}

/// Placeholder for `ghidra.app.util.demangler.microsoft.MicrosoftMangledContext`, needed by
/// [`crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler`].
///
/// Java extends the already-ported [`crate::demangler::mangled_context::MangledContext`]; Rust has
/// no struct inheritance, so this wraps the same four pieces by composition instead, with
/// [`MicrosoftDemanglerOptions`] in place of the base's plain `DemanglerOptions` (the base type has
/// no room for the Microsoft-specific fields -- see [`MicrosoftDemanglerOptions`]'s docs).
/// `shouldInterpretAsFunction`'s `FUNCTION_IF_EXISTS` branch (`getExistingFunction`) needs
/// `Program.getFunctionManager()`, which the already-ported `Program` trait only exposes via
/// `&mut self`; since this context only ever holds a shared `Arc<dyn Program>`, that branch
/// conservatively answers `false` (no existing function determinable) rather than performing the
/// lookup.
pub struct MicrosoftMangledContext {
    program: Option<std::sync::Arc<dyn crate::program::model::listing::Program>>,
    options: MicrosoftDemanglerOptions,
    mangled: String,
    address: Option<crate::program::model::address::Address>,
}

impl MicrosoftMangledContext {
    /// Mirrors `MicrosoftMangledContext(Program, MicrosoftDemanglerOptions, String, Address)`.
    pub fn new(
        program: Option<std::sync::Arc<dyn crate::program::model::listing::Program>>,
        options: MicrosoftDemanglerOptions,
        mangled: impl Into<String>,
        address: Option<crate::program::model::address::Address>,
    ) -> Self {
        Self { program, options, mangled: mangled.into(), address }
    }

    /// Mirrors `getProgram()` (inherited from `MangledContext`).
    pub fn program(&self) -> Option<std::sync::Arc<dyn crate::program::model::listing::Program>> {
        self.program.as_ref().map(std::sync::Arc::clone)
    }

    /// Mirrors the covariant-return override `getOptions()`.
    pub fn options(&self) -> &MicrosoftDemanglerOptions {
        &self.options
    }

    /// Mirrors `getMangled()` (inherited from `MangledContext`).
    pub fn mangled(&self) -> &str {
        &self.mangled
    }

    /// Mirrors `getAddress()` (inherited from `MangledContext`).
    pub fn address(&self) -> Option<crate::program::model::address::Address> {
        self.address.clone()
    }

    /// Mirrors `getArchitectureSize()`.
    pub fn architecture_size(&self) -> i32 {
        match &self.program {
            None => 0,
            Some(program) => program
                .get_address_factory()
                .and_then(|factory| factory.get_default_address_space())
                .map(|space| space.size())
                .unwrap_or(0),
        }
    }

    /// Mirrors the package-private `shouldInterpretAsFunction()`.
    pub fn should_interpret_as_function(&self) -> bool {
        use crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation;
        match self.options.interpretation() {
            MsCInterpretation::Function => true,
            MsCInterpretation::NonFunction => false,
            // See struct docs: the existing-function lookup needs a `&mut dyn Program`, which
            // isn't available from the shared `Arc<dyn Program>` this context holds.
            MsCInterpretation::FunctionIfExists => false,
        }
    }
}

/// Placeholder for `ghidra.app.util.sourcelanguage.SwiftSourceLanguage`, needed by
/// [`crate::demangler::swift::swift_demangler::SwiftDemangler`].
///
/// Java is an abstract class (implementing `SourceLanguage`) whose only member relevant here is
/// its `SWIFT_ID` constant; the rest of the (single-method) `SourceLanguage` surface isn't needed
/// by `SwiftDemangler`, so this is a free function returning that one value rather than a struct.
pub fn swift_source_language_id(
) -> crate::app::util::sourcelanguage::source_language_id::SourceLanguageIdValue {
    crate::app::util::sourcelanguage::source_language_id::SourceLanguageIdValue::new("Swift")
        .expect("\"Swift\" is a valid source language id")
}

/// Placeholder for `ghidra.app.util.demangler.swift.datatypes.SwiftDataTypeUtils.SWIFT_CATEGORY`,
/// needed by [`crate::demangler::swift::swift_demangler::SwiftDemangler`].
///
/// `SwiftDataTypeUtils` is a concrete class of static utility members, not an interface, so this
/// is a plain free function -- the same treatment as [`strip_superfluous_signature_spaces`].
/// Only the `SWIFT_CATEGORY` constant `SwiftDemangler::initialize` needs is modeled; the real
/// port also carries `isSwiftNamespace`/`getSwiftNamespace`/`getCategoryPath`/
/// `extractParameters`.
pub fn swift_category_path() -> crate::program::model::data::category_path::CategoryPath {
    crate::program::model::data::category_path::CategoryPath::parse("/Demangler")
        .expect("\"/Demangler\" is a valid category path")
}

/// Placeholder for `ghidra.app.util.bin.format.swift.SwiftTypeMetadata`, needed by
/// [`crate::demangler::swift::swift_demangler::SwiftDemangler`].
///
/// Java is a concrete class, not an interface (see the dependency-context notes), so this is a
/// plain struct rather than a trait. Only the constructor `SwiftDemangler::initialize` calls is
/// modeled; the real port also carries the full Swift type-metadata parsing/markup surface
/// (`getEntryPoints`, `getFieldDescriptors`, `markup`, ...).
pub struct SwiftTypeMetadata;

impl SwiftTypeMetadata {
    /// Mirrors `SwiftTypeMetadata(Program, TaskMonitor, MessageLog)`, which throws both
    /// `IOException` and `CancelledException`; those are collapsed onto a single `std::io::Error`
    /// here since the real parsing work (and so either failure mode) isn't ported yet.
    pub fn new(
        _program: &dyn crate::program::model::listing::Program,
        _monitor: &dyn crate::util::task::TaskMonitor,
        _log: &crate::app::util::importer::message_log::MessageLog,
    ) -> std::io::Result<Self> {
        Ok(Self)
    }
}

/// `ghidra.app.util.demangler.DemangledLabel`, needed by
/// [`crate::demangler::swift::swift_demangler::SwiftDemangler`], is now fully ported at
/// [`crate::demangler::demangled_label::DemangledLabel`]; re-exported here under its old seam
/// name so call sites (e.g. `swift_demangler`'s `use seam_stubs::{..., DemangledLabel, ...}`)
/// keep compiling unchanged.
pub use crate::demangler::demangled_label::DemangledLabel;

/// Placeholder for `ghidra.app.util.demangler.DemangledUnknown`, needed by
/// [`crate::demangler::swift::nodes::swift_node::SwiftNodeBase::unknown`].
///
/// Java extends `DemangledObject`; Rust has no struct inheritance, so this composes the
/// already-ported [`crate::demangler::demangled_object::DemangledObjectBase`] instead. Only the
/// constructor and the two overrides (`getSignature`, `getName`) are modeled -- the inherited
/// `applyTo`/`generatePlateComment` surface arrives with the real port -- but the
/// [`crate::demangler::demangled::Demangled`] implementation is provided so this can be used
/// wherever a `Demangled` is expected, as the original is.
pub struct DemangledUnknown {
    base: crate::demangler::demangled_object::DemangledObjectBase,
}

impl DemangledUnknown {
    /// Mirrors `DemangledUnknown(String mangled, String originalDemangled, String name)`.
    pub fn new(
        mangled: impl Into<String>,
        original_demangled: Option<String>,
        name: Option<&str>,
    ) -> Self {
        let mut base =
            crate::demangler::demangled_object::DemangledObjectBase::new(mangled, original_demangled);
        base.set_name(name);
        Self { base }
    }

    /// Mirrors the `getSignature(boolean)` override, which ignores `format` and returns the
    /// original demangled string.
    pub fn get_signature_formatted(&self, _format: bool) -> String {
        self.base.original_demangled.clone().unwrap_or_default()
    }
}

impl crate::demangler::demangled::Demangled for DemangledUnknown {
    /// Mirrors `getMangledString()`.
    fn get_mangled_string(&self) -> String {
        self.base.get_mangled_string().to_string()
    }

    /// Mirrors `getOriginalDemangled()`.
    fn get_original_demangled(&self) -> String {
        self.base.original_demangled.clone().unwrap_or_default()
    }

    /// Mirrors the `getName()` override: these items likely have no name, so fall back to the
    /// signature (with symbol-invalid characters replaced), then to `NO_NAME`.
    fn get_name(&self) -> String {
        if let Some(name) = self.base.get_name() {
            if !name.is_empty() {
                return name.to_string();
            }
        }

        let signature = self.get_signature_formatted(true);
        if !signature.is_empty() {
            use crate::program::model::symbol::symbol_utilities::{
                DefaultSymbolUtilities, SymbolUtilities,
            };
            return DefaultSymbolUtilities
                .replace_invalid_chars(Some(&signature), true)
                .unwrap_or_default();
        }

        "NO_NAME".to_string()
    }

    /// Mirrors `setName(String)`.
    fn set_name(&mut self, name: &str) {
        self.base.set_name(Some(name));
    }

    /// Mirrors `getDemangledName()`.
    fn get_demangled_name(&self) -> String {
        self.base.get_demangled_name().unwrap_or_default().to_string()
    }

    /// Mirrors `getNamespace()`.
    fn get_namespace(&self) -> Option<&dyn crate::demangler::demangled::Demangled> {
        self.base.get_namespace()
    }

    /// Mirrors mutable traversal of the namespace chain; see
    /// [`crate::demangler::demangled::Demangled::get_namespace_mut`].
    fn get_namespace_mut(&mut self) -> Option<&mut (dyn crate::demangler::demangled::Demangled + 'static)> {
        self.base.namespace.as_deref_mut()
    }

    /// Mirrors `setNamespace(Demangled)`.
    fn set_namespace(&mut self, namespace: Option<Box<dyn crate::demangler::demangled::Demangled>>) {
        self.base.set_namespace(namespace);
    }

    /// Mirrors `getNamespaceString()`.
    fn get_namespace_string(&self) -> String {
        self.base.namespace_string_with(&self.get_name())
    }

    /// Mirrors `getNamespaceName()`.
    fn get_namespace_name(&self) -> String {
        self.get_name()
    }

    /// Mirrors `getSignature()`, which delegates to `getSignature(false)`.
    fn get_signature(&self) -> String {
        self.get_signature_formatted(false)
    }
}

/// Placeholder for `ghidra.app.util.demangler.swift.nodes.SwiftUnsupportedNode`, needed by
/// [`crate::demangler::swift::swift_demangled_tree::SwiftDemangledTree`].
///
/// Java is a concrete class, not an interface, so this is a plain struct implementing
/// [`SwiftNode`] rather than a trait. `SwiftNode.get`'s ~50-arm dispatch to concrete node
/// subclasses is not ported yet, so [`SwiftDemangledTree`](crate::demangler::swift::swift_demangled_tree::SwiftDemangledTree)
/// currently constructs one of these for every tree node regardless of kind, carrying the real
/// parsed [`crate::demangler::swift::swift_demangled_node_kind::SwiftDemangledNodeKind`] (or its
/// `Unsupported` variant when the native demangler emitted a kind name the enum doesn't
/// recognize) in the node's properties either way.
pub struct SwiftUnsupportedNode {
    base: SwiftNodeBase,
    original_kind: String,
}

impl SwiftUnsupportedNode {
    /// Mirrors `SwiftUnsupportedNode(String originalKind, NodeProperties props)`.
    pub fn new(original_kind: impl Into<String>, properties: NodeProperties) -> Self {
        Self { base: SwiftNodeBase::new(properties), original_kind: original_kind.into() }
    }
}

impl SwiftNode for SwiftUnsupportedNode {
    fn base(&self) -> &SwiftNodeBase {
        &self.base
    }

    /// Mirrors `demangle(SwiftDemangler)`: marks itself as having skipped a child (faithfully
    /// reproducing the original's `skip(this)` self-call) and returns its `getUnknown()`.
    fn demangle(
        &self,
        _demangler: &crate::demangler::swift::swift_demangler::SwiftDemangler,
    ) -> Result<Option<Box<dyn crate::demangler::demangled::Demangled>>, crate::demangler::demangle_exception::DemangledException>
    {
        self.base.skip(self);
        Ok(Some(Box::new(self.base.unknown())))
    }
}

impl std::fmt::Display for SwiftUnsupportedNode {
    /// Mirrors `toString()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.base, self.original_kind)
    }
}
