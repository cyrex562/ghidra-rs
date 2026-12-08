//! The Microsoft demangler driver.
//!
//! Mirrors `mdemangler.MDMang` together with its subclasses `MDMangVS2013`, `MDMangVS2015`,
//! `MDMangGhidra`, `MDMangGenericize` and `MDMangParseInfo`.
//!
//! [`MdMang`] owns the character cursor, the back-reference context stack, the output options and
//! the parse-tree arena (see [`crate::demangler::md_parsable_item`] for the shape decision).
//! The Java subclasses only override a small, closed set of hooks, so they are modelled by the
//! [`Variant`] enum; every hook is a `match` on it.
//!
//! Output is built exactly as in Java: `insert` methods *prepend* to a string builder, so the
//! builder helpers below ([`insert_spaced_string`], [`insert_string`], [`append_string`]) are
//! byte-for-byte ports of `MDMang.insertSpacedString/insertString/appendString`.

use crate::demangler::md_character_iterator::{MdCharacterIterator, DONE};
use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang_genericize::GenericizeState;
use crate::demangler::md_mang_parse_info::ParseInfoState;
use crate::demangler::md_output_options::MdOutputOptions;
use crate::demangler::md_parsable_item::*;

/// Mirrors the nested `MDMang.ProcessingMode` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessingMode {
    DefaultStandard,
    Llvm,
}

/// Which `MDMang` subclass this driver stands for.
#[derive(Debug, Clone)]
pub enum Variant {
    /// `MDMang` itself.
    Base,
    /// `MDMangVS2013` (extends `MDMangVS2015`, but disallows `G`/`H` ref qualifiers).
    Vs2013,
    /// `MDMangVS2015`.
    Vs2015,
    /// `MDMangGhidra` (extends `MDMang`).
    Ghidra { demangle_only_known_patterns: bool },
    /// `MDMangGenericize`.
    Genericize(GenericizeState),
    /// `MDMangParseInfo`.
    ParseInfo(ParseInfoState),
}

impl Variant {
    /// `true` for the Visual Studio subclasses (`MDMangVS2015` and `MDMangVS2013`).
    pub fn is_vs(&self) -> bool {
        matches!(self, Variant::Vs2013 | Variant::Vs2015)
    }
}

/// Mirrors `MDContext`: back-reference lists for names, function parameters and template
/// parameters. Modifier/function contexts *share* the parent's lists and a template context starts
/// fresh name/parameter lists but shares the template-parameter list, so the lists live in pools
/// and a context holds their indices.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Context {
    names: usize,
    params: usize,
    template_params: usize,
}

/// Mirrors `MDMang`.
#[derive(Debug, Clone)]
pub struct MdMang {
    pub(crate) variant: Variant,
    output_options: MdOutputOptions,
    architecture_size: i32,
    is_function: bool,
    mangled: Option<String>,
    iter: MdCharacterIterator,
    error_message: String,
    item: Option<ItemId>,
    error_on_remaining_chars: bool,
    processing_mode: Option<ProcessingMode>,
    pub(crate) slots: Vec<Slot>,
    contexts: Vec<Context>,
    name_lists: Vec<Vec<String>>,
    param_lists: Vec<Vec<ItemId>>,
}

impl MdMang {
    /// Mirrors `MDMang.DONE`.
    pub const DONE: char = DONE;

    /// Creates a driver of the given variant (the Java `new MDMang...()` constructors).
    pub fn with_variant(variant: Variant) -> Self {
        Self {
            variant,
            output_options: MdOutputOptions::new(),
            architecture_size: 32,
            is_function: false,
            mangled: None,
            iter: MdCharacterIterator::new(""),
            error_message: String::new(),
            item: None,
            error_on_remaining_chars: false,
            processing_mode: None,
            slots: Vec::new(),
            contexts: Vec::new(),
            name_lists: Vec::new(),
            param_lists: Vec::new(),
        }
    }

    /// `new MDMang()`.
    pub fn new() -> Self {
        Self::with_variant(Variant::Base)
    }

    /// `new MDMangVS2015()`.
    pub fn new_vs2015() -> Self {
        Self::with_variant(Variant::Vs2015)
    }

    /// `new MDMangVS2013()`.
    pub fn new_vs2013() -> Self {
        Self::with_variant(Variant::Vs2013)
    }

    /// `new MDMangGhidra()`.
    pub fn new_ghidra() -> Self {
        Self::with_variant(Variant::Ghidra { demangle_only_known_patterns: false })
    }

    /// `new MDMangGenericize()`.
    pub fn new_genericize() -> Self {
        Self::with_variant(Variant::Genericize(GenericizeState::default()))
    }

    /// `new MDMangParseInfo()`.
    pub fn new_parse_info() -> Self {
        Self::with_variant(Variant::ParseInfo(ParseInfoState::default()))
    }

    // ----- plain accessors ---------------------------------------------------------------

    /// Mirrors `setMangledSymbol`.
    pub fn set_mangled_symbol(&mut self, mangled: &str) {
        self.mangled = Some(mangled.to_string());
    }

    /// Mirrors `getMangledSymbol` (empty if unset, where Java returns `null`).
    pub fn get_mangled_symbol(&self) -> &str {
        self.mangled.as_deref().unwrap_or("")
    }

    /// Mirrors `setArchitectureSize`.
    pub fn set_architecture_size(&mut self, size: i32) {
        self.architecture_size = size;
    }

    /// Mirrors `getArchitectureSize`.
    pub fn get_architecture_size(&self) -> i32 {
        self.architecture_size
    }

    /// Mirrors `setIsFunction`.
    pub fn set_is_function(&mut self, is_function: bool) {
        self.is_function = is_function;
    }

    /// Mirrors `isFunction`.
    pub fn is_function(&self) -> bool {
        self.is_function
    }

    /// Mirrors `getOutputOptions`.
    pub fn get_output_options(&self) -> &MdOutputOptions {
        &self.output_options
    }

    /// Mutable access to the output options (Java hands out the mutable object).
    pub fn get_output_options_mut(&mut self) -> &mut MdOutputOptions {
        &mut self.output_options
    }

    /// Mirrors `setErrorOnRemainingChars`.
    pub fn set_error_on_remaining_chars(&mut self, error: bool) {
        self.error_on_remaining_chars = error;
    }

    /// Mirrors `errorOnRemainingChars`.
    pub fn error_on_remaining_chars(&self) -> bool {
        self.error_on_remaining_chars
    }

    /// Mirrors `getErrorMessage`.
    pub fn get_error_message(&self) -> &str {
        &self.error_message
    }

    /// Mirrors `MDMangGhidra.setDemangleOnlyKnownPatterns` (no-op for other variants).
    pub fn set_demangle_only_known_patterns(&mut self, only_known: bool) {
        if let Variant::Ghidra { demangle_only_known_patterns } = &mut self.variant {
            *demangle_only_known_patterns = only_known;
        }
    }

    /// Mirrors `getNumCharsRemaining` (may be negative if the cursor ran past the end, as in Java).
    pub fn get_num_chars_remaining(&self) -> i64 {
        self.iter.get_length() as i64 - self.iter.get_index() as i64
    }

    /// Mirrors `setProcessingMode`.
    pub fn set_processing_mode(&mut self, mode: ProcessingMode) {
        self.processing_mode = Some(mode);
    }

    /// Mirrors `getProcessingMode`.
    pub fn get_processing_mode(&self) -> Option<ProcessingMode> {
        self.processing_mode
    }

    /// Mirrors `isLlvmProcessingModeIndex0`.
    pub fn is_llvm_processing_mode_index0(&self) -> bool {
        self.processing_mode == Some(ProcessingMode::Llvm) && self.get_index() == 0
    }

    /// Mirrors `isLlvmProcessingMode`.
    pub fn is_llvm_processing_mode(&self) -> bool {
        self.processing_mode == Some(ProcessingMode::Llvm)
    }

    /// The item produced by the last [`MdMang::demangle`]/[`MdMang::demangle_type`].
    pub fn item(&self) -> Option<ItemId> {
        self.item
    }

    // ----- demangling entry points ---------------------------------------------------------

    /// Mirrors `demangle()` (including the subclass overrides).
    pub fn demangle(&mut self) -> MdResult<Option<ItemId>> {
        match self.variant.clone() {
            Variant::Genericize(_) => {
                self.init_state()?;
                let item = self.determine_item_and_parse()?;
                self.item = Some(item);
                self.append_remainder();
                Ok(Some(item))
            }
            Variant::Ghidra { demangle_only_known_patterns } => {
                if demangle_only_known_patterns {
                    let m = self.get_mangled_symbol();
                    let c0 = m.chars().next().unwrap_or('\0');
                    let known = m.starts_with('?')
                        || m.starts_with('.')
                        || m.starts_with('_')
                        || c0 < 'a'
                        || (c0 >= 'a' && c0 <= 'z')
                        || (c0 >= 'A' && c0 <= 'Z');
                    if !known {
                        return Ok(None);
                    }
                }
                self.demangle_base().map(Some)
            }
            Variant::Vs2015 | Variant::Vs2013 => {
                let item = self.demangle_base()?;
                if let Item::Reserved(r) = &self.slots[item.idx()].item {
                    if r.kind == ReservedKind::Bracket {
                        return Ok(Some(item));
                    }
                    return Err(MdException::new("Invalid mangled symbol."));
                }
                Ok(Some(item))
            }
            _ => self.demangle_base().map(Some),
        }
    }

    fn demangle_base(&mut self) -> MdResult<ItemId> {
        self.init_state()?;
        let mut item = self.determine_item_and_parse()?;
        if self.is_object_cpp(item) {
            item = self.get_embedded_object(item);
        }
        self.item = Some(item);
        let remaining = self.get_num_chars_remaining();
        if self.error_on_remaining_chars && remaining > 0 {
            return Err(MdException::new(format!(
                "MDMang: characters remain after demangling: {remaining}."
            )));
        }
        Ok(item)
    }

    /// Mirrors `demangleType()`.
    pub fn demangle_type(&mut self) -> MdResult<ItemId> {
        self.init_state()?;
        let dt = self.determine_and_parse_data_type(false)?;
        self.item = Some(dt);
        let remaining = self.get_num_chars_remaining();
        if self.error_on_remaining_chars && remaining > 0 {
            return Err(MdException::new(format!(
                "MDMang: characters remain after demangling: {remaining}."
            )));
        }
        Ok(dt)
    }

    /// Mirrors `initState()`.
    pub(crate) fn init_state(&mut self) -> MdResult<()> {
        if self.mangled.as_deref().map_or(true, |m| m.trim().is_empty()) {
            return Err(MdException::new("MDMang: Mangled string is null or blank."));
        }
        self.error_message = String::new();
        self.processing_mode = Some(ProcessingMode::DefaultStandard);
        self.iter = MdCharacterIterator::new(self.mangled.clone().unwrap_or_default());
        self.reset_state();
        Ok(())
    }

    /// Mirrors `resetState()` (including the subclass overrides).
    pub fn reset_state(&mut self) {
        self.contexts = Vec::new();
        self.name_lists = Vec::new();
        self.param_lists = Vec::new();
        self.set_index(0);
        match &mut self.variant {
            Variant::Genericize(g) => g.reset(),
            Variant::ParseInfo(p) => p.reset(),
            _ => {}
        }
    }

    // ----- cursor ------------------------------------------------------------------------------

    /// Mirrors `getIndex`.
    pub fn get_index(&self) -> usize {
        self.iter.get_index()
    }

    /// Mirrors `setIndex`.
    pub fn set_index(&mut self, index: usize) {
        self.iter.set_index(index);
    }

    /// Mirrors `done`.
    pub fn done(&self) -> bool {
        self.peek() == DONE
    }

    /// Mirrors `peek()`.
    pub fn peek(&self) -> char {
        self.iter.peek()
    }

    /// Mirrors `peek(int lookAhead)`.
    pub fn peek_at(&self, look_ahead: usize) -> char {
        self.iter.peek_ahead(look_ahead)
    }

    /// Mirrors `next()`.
    pub fn next(&mut self) -> char {
        self.iter.next()
    }

    /// Mirrors `getAndIncrement()` (the genericizing subclass records the character).
    pub fn get_and_increment(&mut self) -> char {
        let c = self.iter.get_and_increment();
        if let Variant::Genericize(g) = &mut self.variant {
            g.append_char(c);
        }
        c
    }

    /// Mirrors `increment()`.
    pub fn increment(&mut self) {
        if let Variant::Genericize(_) = &self.variant {
            let c = self.iter.get_and_increment();
            if let Variant::Genericize(g) = &mut self.variant {
                g.append_char(c);
            }
        } else {
            self.iter.increment();
        }
    }

    /// Mirrors `increment(int count)`.
    pub fn increment_by(&mut self, count: usize) {
        if let Variant::Genericize(_) = &self.variant {
            for _ in 0..count {
                let c = self.iter.get_and_increment();
                if let Variant::Genericize(g) = &mut self.variant {
                    g.append_char(c);
                }
            }
        } else {
            self.iter.increment_by(count);
        }
    }

    /// Mirrors `positionStartsWith`.
    pub fn position_starts_with(&self, substring: &str) -> bool {
        self.iter.position_starts_with(substring)
    }

    /// The `index`-th character of the mangled symbol (Java `mangled.charAt`).
    pub(crate) fn mangled_char_at(&self, index: usize) -> char {
        self.iter.get_string().chars().nth(index).unwrap_or(DONE)
    }

    /// Characters `begin..end` of the mangled symbol (Java `mangled.substring`).
    pub(crate) fn mangled_substring(&self, begin: usize, end: usize) -> String {
        self.iter.get_string().chars().skip(begin).take(end.saturating_sub(begin)).collect()
    }

    /// Characters from `begin` to the end of the mangled symbol.
    pub(crate) fn mangled_tail(&self, begin: usize) -> String {
        self.iter.get_string().chars().skip(begin).collect()
    }

    /// Length of the mangled symbol in characters.
    pub(crate) fn mangled_len(&self) -> usize {
        self.iter.get_length()
    }

    // ----- context stack ---------------------------------------------------------------------

    fn new_lists(&mut self) -> usize {
        self.name_lists.push(Vec::new());
        self.param_lists.push(Vec::new());
        self.name_lists.len() - 1
    }

    /// Mirrors `getContext()`; a context exists whenever parsing is under way.
    fn current_context(&self) -> Context {
        *self
            .contexts
            .last()
            .expect("MdMang: back-reference context stack is empty (no pushContext)")
    }

    /// Mirrors `pushContext()`.
    pub fn push_context(&mut self) {
        // Name/param lists share an index (they are created together); the template-parameter
        // list is a separate pool entry created at the same time.
        let n = self.new_lists();
        let t = self.new_lists();
        self.contexts.push(Context { names: n, params: n, template_params: t });
    }

    /// Mirrors `pushModifierContext()`.
    pub fn push_modifier_context(&mut self) {
        let c = self.current_context();
        self.contexts.push(c);
    }

    /// Mirrors `pushFunctionContext()`.
    pub fn push_function_context(&mut self) {
        let c = self.current_context();
        self.contexts.push(c);
    }

    /// Mirrors `pushTemplateContext()`.
    pub fn push_template_context(&mut self) {
        let c = self.current_context();
        let n = self.new_lists();
        self.contexts.push(Context { names: n, params: n, template_params: c.template_params });
    }

    /// Mirrors `popContext()`.
    pub fn pop_context(&mut self) {
        self.contexts.pop();
    }

    /// Mirrors `addBackrefName`.
    pub fn add_backref_name(&mut self, name: String) {
        let c = self.current_context();
        self.name_lists[c.names].push(name);
    }

    /// Mirrors `getBackreferenceName`.
    pub fn get_backreference_name(&self, index: usize) -> MdResult<String> {
        let c = self.current_context();
        self.name_lists[c.names]
            .get(index)
            .cloned()
            .ok_or_else(|| MdException::new("Backref Names stack violation"))
    }

    /// Mirrors `addBackrefFunctionParameterMDDataType`.
    pub fn add_backref_function_parameter(&mut self, dt: ItemId) {
        let c = self.current_context();
        self.param_lists[c.params].push(dt);
    }

    /// Mirrors `addBackrefTemplateParameterMDDataType`.
    pub fn add_backref_template_parameter(&mut self, dt: ItemId) {
        let c = self.current_context();
        self.param_lists[c.template_params].push(dt);
    }

    /// Mirrors `getBackreferenceFunctionParameterMDDataType`.
    pub fn get_backreference_function_parameter(&self, index: usize) -> MdResult<ItemId> {
        let c = self.current_context();
        self.param_lists[c.params]
            .get(index)
            .copied()
            .ok_or_else(|| MdException::new("Parameter stack violation"))
    }

    /// Mirrors `getBackreferenceTemplateParameterMDDataType`.
    pub fn get_backreference_template_parameter(&self, index: usize) -> MdResult<ItemId> {
        let c = self.current_context();
        self.param_lists[c.template_params]
            .get(index)
            .copied()
            .ok_or_else(|| MdException::new("Template parameter stack violation"))
    }

    // ----- parse info hooks --------------------------------------------------------------------

    /// Mirrors `parseInfoPushPop`.
    pub fn parse_info_push_pop(&mut self, start_index_offset: usize, name: &str) {
        self.parse_info_push(start_index_offset, name);
        self.parse_info_pop();
    }

    /// Mirrors `parseInfoPush`.
    pub fn parse_info_push(&mut self, start_index_offset: usize, name: &str) {
        let index = self.iter.get_index();
        let mangled: Vec<char> = self.get_mangled_symbol().chars().collect();
        if let Variant::ParseInfo(p) = &mut self.variant {
            p.push(&mangled, index, start_index_offset, name);
        }
    }

    /// Mirrors `parseInfoPop`.
    pub fn parse_info_pop(&mut self) {
        let index = self.iter.get_index();
        let mangled: Vec<char> = self.get_mangled_symbol().chars().collect();
        if let Variant::ParseInfo(p) = &mut self.variant {
            p.pop(&mangled, index);
        }
    }

    // ----- arena ---------------------------------------------------------------------------------

    /// Allocates a node (the Java `new MDxxx(dmang)`).
    pub(crate) fn alloc(&mut self, class_name: &'static str, start_index_offset: usize, item: Item) -> ItemId {
        self.slots.push(Slot { meta: ItemMeta { class_name, start_index_offset }, item });
        ItemId((self.slots.len() - 1) as u32)
    }

    /// The node behind `id`.
    pub fn item_of(&self, id: ItemId) -> &Item {
        &self.slots[id.idx()].item
    }

    pub(crate) fn item_mut(&mut self, id: ItemId) -> &mut Item {
        &mut self.slots[id.idx()].item
    }

    /// The Java simple class name of the node behind `id`.
    pub fn class_name(&self, id: ItemId) -> &'static str {
        self.slots[id.idx()].meta.class_name
    }

    /// Mirrors `MDParsableItem.parse()`.
    pub fn parse(&mut self, id: ItemId) -> MdResult<()> {
        let meta = self.slots[id.idx()].meta;
        self.parse_info_push(meta.start_index_offset, meta.class_name);
        self.parse_internal(id)?;
        self.parse_info_pop();
        Ok(())
    }

    /// Mirrors `MDParsableItem.toString()`.
    pub fn to_string_of(&mut self, id: ItemId) -> String {
        let mut sb = String::new();
        self.insert(id, &mut sb);
        clean_output(&mut sb);
        sb
    }

    fn parse_internal(&mut self, id: ItemId) -> MdResult<()> {
        match &self.slots[id.idx()].item {
            Item::EncodedNumber(_) => self.parse_encoded_number(id),
            Item::MdString(_) => self.parse_md_string(id),
            Item::MdType => Ok(()),
            Item::Data(_) => self.parse_data_type_internal(id),
            Item::Function(_) => self.parse_function_type(id),
            Item::ArgumentsList(_) => self.parse_arguments_list(id),
            Item::CallingConvention(_) => self.parse_calling_convention(id),
            Item::ThrowAttribute(_) => self.parse_throw_attribute(id),
            Item::CvMod(_) => self.parse_cv_mod(id),
            Item::Based(_) => self.parse_based_attribute(id),
            Item::QualifiedName(_) => self.parse_qualified_name(id),
            Item::Qualification(_) => self.parse_qualification(id),
            Item::Qualifier(_) => self.parse_qualifier(id),
            Item::ReusableName(_) => self.parse_reusable_name(id),
            Item::FragmentName(_) => self.parse_fragment_name(id),
            Item::BasicName(_) => self.parse_basic_name(id),
            Item::QualifiedBasicName(_) => self.parse_qualified_basic_name(id),
            Item::NestedName(_) => self.parse_nested_name(id),
            Item::NumberedNamespace(_) => self.parse_numbered_namespace(id),
            Item::SpecialName(_) => self.parse_special_name(id),
            Item::TemplateNameAndArguments(_) => self.parse_template_name_and_arguments(id),
            Item::TemplateArgumentsList(_) => self.parse_template_arguments_list(id),
            Item::TemplateConstant(_) => self.parse_template_constant(id),
            Item::ObjectCpp(_) => self.parse_object_cpp(id),
            Item::HashedObject(_) => self.parse_hashed_object(id),
            Item::ObjectC(_) => self.parse_object_c(id),
            Item::Reserved(_) => self.parse_object_reserved(id),
            Item::TypeInfo(_) => self.parse_type_info(id),
            Item::DotSeparated(_) => self.parse_dot_separated(id),
        }
    }

    /// Mirrors `MDParsableItem.insert(StringBuilder)` (virtual dispatch).
    pub fn insert(&mut self, id: ItemId, sb: &mut String) {
        match &self.slots[id.idx()].item {
            Item::EncodedNumber(_) => self.insert_encoded_number(id, sb),
            Item::MdString(_) => self.insert_md_string(id, sb),
            Item::MdType => {}
            Item::Data(_) => self.insert_data_type(id, sb),
            Item::Function(_) => self.insert_function_type(id, sb),
            Item::ArgumentsList(_) => self.insert_arguments_list(id, sb),
            Item::CallingConvention(_) => self.insert_calling_convention(id, sb),
            Item::ThrowAttribute(_) => self.insert_throw_attribute(id, sb),
            Item::CvMod(_) => self.insert_cv_mod(id, sb),
            Item::Based(_) => self.insert_based_attribute(id, sb),
            Item::QualifiedName(_) => self.insert_qualified_name(id, sb),
            Item::Qualification(_) => self.insert_qualification(id, sb),
            Item::Qualifier(_) => self.insert_qualifier(id, sb),
            Item::ReusableName(_) => self.insert_reusable_name(id, sb),
            Item::FragmentName(_) => self.insert_fragment_name(id, sb),
            Item::BasicName(_) => self.insert_basic_name(id, sb),
            Item::QualifiedBasicName(_) => self.insert_qualified_basic_name(id, sb),
            Item::NestedName(_) => self.insert_nested_name(id, sb),
            Item::NumberedNamespace(_) => self.insert_numbered_namespace(id, sb),
            Item::SpecialName(_) => self.insert_special_name(id, sb),
            Item::TemplateNameAndArguments(_) => self.insert_template_name_and_arguments(id, sb),
            Item::TemplateArgumentsList(_) => self.insert_template_arguments_list(id, sb),
            Item::TemplateConstant(_) => self.insert_template_constant(id, sb),
            Item::ObjectCpp(_) => self.insert_object_cpp(id, sb),
            Item::HashedObject(_) => self.insert_hashed_object(id, sb),
            Item::ObjectC(_) => self.insert_object_c(id, sb),
            Item::Reserved(_) => self.insert_object_reserved(id, sb),
            Item::TypeInfo(_) => self.insert_type_info(id, sb),
            Item::DotSeparated(_) => {}
        }
    }

    // ----- hook methods overridden by subclasses -----------------------------------------------

    /// `MDMang.allowCVModLRefRRef`.
    pub(crate) fn allow_cv_mod_lref_rref(&self) -> bool {
        !matches!(self.variant, Variant::Vs2013)
    }

    /// `MDMang.allowMDTypeInfoParserDefault`.
    pub(crate) fn allow_type_info_parser_default(&self) -> bool {
        self.variant.is_vs()
    }

    /// `MDMang.processQualCAsSpecialFragment` (`false` for every variant).
    pub(crate) fn process_qual_c_as_special_fragment(&self) -> bool {
        false
    }

    /// `MDMang.emptyFirstArgComma`.
    pub(crate) fn empty_first_arg_comma(&self) -> bool {
        self.variant.is_vs()
    }

    /// `MDMang.templateBackrefComma`.
    pub(crate) fn template_backref_comma(&self) -> bool {
        !self.variant.is_vs()
    }

    /// `MDMang.parseEmbeddedObjectSuffix`.
    pub(crate) fn parse_embedded_object_suffix(&mut self) {
        if self.peek() == '@' {
            self.increment();
        }
    }

    /// `MDMang.getEmbeddedObject`.
    pub(crate) fn get_embedded_object(&self, obj: ItemId) -> ItemId {
        if self.variant.is_vs() {
            self.object_cpp_embedded_object(obj)
        } else {
            obj
        }
    }

    fn is_object_cpp(&self, id: ItemId) -> bool {
        matches!(self.slots[id.idx()].item, Item::ObjectCpp(_))
    }

    /// `MDMang.insertManagedPropertiesSuffix`.
    pub(crate) fn insert_managed_properties_suffix_hook(&mut self, sb: &mut String, cv_mod: ItemId) {
        if self.variant.is_vs() {
            return;
        }
        self.cv_mod_insert_managed_properties_suffix(cv_mod, sb);
    }

    /// `MDMang.insertCLIArrayRefSuffix`.
    pub(crate) fn insert_cli_array_ref_suffix(&mut self, sb: &mut String, ref_builder: &str) {
        if self.variant.is_vs() {
            sb.clear();
            insert_string(sb, ref_builder);
        } else {
            insert_spaced_string(sb, ref_builder);
        }
    }

    /// `MDMang.processHashedObject`.
    pub(crate) fn process_hashed_object(&mut self, obj: ItemId) -> MdResult<()> {
        if self.variant.is_vs() {
            Err(MdException::new("cannot parse hashed symbol"))
        } else {
            self.object_cpp_process_hashed_object(obj)
        }
    }

    // ----- Genericize helper -----------------------------------------------------------------

    fn append_remainder(&mut self) {
        let index = self.iter.get_index();
        let len = self.iter.get_length();
        if index < len {
            let tail = self.mangled_tail(index);
            if let Variant::Genericize(g) = &mut self.variant {
                g.append_str(&tail);
            }
        }
    }

    /// Mirrors `MDMangGenericize.getGenericSymbol` (empty for other variants).
    pub fn get_generic_symbol(&self) -> String {
        match &self.variant {
            Variant::Genericize(g) => g.generic_symbol(),
            _ => String::new(),
        }
    }

    /// Mirrors `MDMangParseInfo.getParseInfo` (empty for other variants).
    pub fn get_parse_info(&self) -> String {
        let mangled: Vec<char> = self.get_mangled_symbol().chars().collect();
        match &self.variant {
            Variant::ParseInfo(p) => p.get_parse_info(&mangled),
            _ => String::new(),
        }
    }

    /// Mirrors `MDMangParseInfo.getParseInfoIncremental`.
    pub fn get_parse_info_incremental(&self) -> String {
        match &self.variant {
            Variant::ParseInfo(p) => p.get_parse_info_incremental(),
            _ => String::new(),
        }
    }
}

impl Default for MdMang {
    fn default() -> Self {
        Self::new()
    }
}

// ----- string builder helpers (ports of MDMang.insertSpacedString & friends) -------------------

/// Mirrors `MDMang.insertSpacedString`.
pub fn insert_spaced_string(builder: &mut String, string: &str) {
    if !builder.is_empty() && !string.is_empty() {
        let first = builder.chars().next().unwrap_or('\0');
        let last = string.chars().next_back().unwrap_or('\0');
        if first == ' ' {
            if last == ' ' {
                builder.remove(0);
            }
        } else if last != ' ' {
            builder.insert(0, ' ');
        }
    }
    builder.insert_str(0, string);
}

/// Mirrors `MDMang.insertString`.
pub fn insert_string(builder: &mut String, string: &str) {
    if !builder.is_empty() && !string.is_empty() {
        let first = builder.chars().next().unwrap_or('\0');
        let last = string.chars().next_back().unwrap_or('\0');
        if first == ' ' && last == ' ' {
            builder.remove(0);
        }
    }
    builder.insert_str(0, string);
}

/// Mirrors `MDMang.appendString`.
pub fn append_string(builder: &mut String, string: &str) {
    if !builder.is_empty() && !string.is_empty() {
        let last = builder.chars().next_back().unwrap_or('\0');
        let first = string.chars().next().unwrap_or('\0');
        if last == ' ' && first == ' ' {
            builder.pop();
        }
    }
    builder.push_str(string);
}

/// Mirrors `MDMang.cleanOutput`: truncates at the first NUL.
pub fn clean_output(builder: &mut String) {
    if let Some(pos) = builder.find('\0') {
        builder.truncate(pos);
    }
}

/// Mirrors `MDMang.isEffectivelyEmpty`.
pub fn is_effectively_empty(builder: &str) -> bool {
    builder.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_helpers_match_java() {
        let mut b = String::new();
        insert_spaced_string(&mut b, "int");
        assert_eq!(b, "int");
        insert_spaced_string(&mut b, "unsigned ");
        assert_eq!(b, "unsigned int");
        let mut b = String::from(" x");
        insert_string(&mut b, "a ");
        assert_eq!(b, "a x");
        let mut b = String::from("a ");
        append_string(&mut b, " b");
        assert_eq!(b, "a b");
        let mut b = String::from("abc\0def");
        clean_output(&mut b);
        assert_eq!(b, "abc");
    }

    #[test]
    fn blank_symbol_is_an_error() {
        let mut m = MdMang::new();
        m.set_mangled_symbol("   ");
        assert!(m.demangle().is_err());
    }
}
