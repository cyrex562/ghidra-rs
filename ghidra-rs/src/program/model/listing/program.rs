use crate::framework::model::DomainObject;
use crate::program::database::map::address_map::AddressMap;
use crate::program::model::address::{Address, AddressFactory, AddressSet, AddressSetView};
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::lang::compiler_spec::CompilerSpec;
use crate::program::model::lang::{CompilerSpecID, RegisterRef};
use crate::program::model::listing::{
    AnalysisChanges, BookmarkManager, FunctionManager, Listing, ManagerGuard, ProgramContext,
};
use crate::program::model::mem::Memory;
use crate::program::model::reloc::relocation_table::RelocationTable;
use crate::program::model::symbol::{EquateTable, ExternalManager, Namespace, ReferenceManager, SymbolTable};
use std::sync::Arc;

/// Name of the properties list holding general program information.
///
/// Stands in for `Program.PROGRAM_INFO`.
pub const PROGRAM_INFO: &str = "Program Information";

/// Name of the properties list holding the disassembler's per-program options.
///
/// Stands in for `Program.DISASSEMBLER_PROPERTIES`. The option names registered under it live in
/// [`crate::program::disassemble`].
pub const DISASSEMBLER_PROPERTIES: &str = "Disassembler";

/// Name of the properties list holding each analyzer's per-program options.
///
/// Stands in for `Program.ANALYSIS_PROPERTIES`.
pub const ANALYSIS_PROPERTIES: &str = "Analyzers";

/// Name of the [`PROGRAM_INFO`] option recording whether the program has been analyzed.
///
/// Stands in for `Program.ANALYZED_OPTION_NAME`.
pub const ANALYZED_OPTION_NAME: &str = "Analyzed";

/// Name of the address-set property marking addresses a loader knows to be code (the entry point
/// analyzer disassembles them).
///
/// Stands in for `Program.CODE_MAP_NAME`.
pub const CODE_MAP_NAME: &str = "CodeMap";

/// Name of the address-set property marking `.cold` function parts, which are not function entry
/// points (shared-return analysis skips them).
///
/// Stands in for `Program.COLD_ENTRY_MAP_NAME` (added in the 12.2 release).
pub const COLD_ENTRY_MAP_NAME: &str = "ColdEntries";

/// Reference identity for programs, matching Java: `Program` (like every `DomainObject`) inherits
/// `Object`'s `equals`/`hashCode`, so a `Set<Program>` or `Map<Program, ?>` keys on the instance,
/// not on its contents. Two handles are the same program exactly when they point at the same
/// object.
impl PartialEq for dyn Program {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(
            self as *const dyn Program as *const (),
            other as *const dyn Program as *const (),
        )
    }
}

impl Eq for dyn Program {}

impl std::hash::Hash for dyn Program {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (self as *const dyn Program as *const ()).hash(state);
    }
}

pub trait Program: DomainObject + Send + Sync {
    fn get_name(&self) -> String;
    fn get_language_id(&self) -> String;

    /// Get the language associated with this program.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`CodeUnitFormat`](crate::program::model::listing::code_unit_format::CodeUnitFormat)'s
    /// port of `Program.getLanguage()`, which needs it to check `Language.supportsPcode()`
    /// before performing operand mark-up.
    fn get_language(&self) -> Option<Arc<dyn crate::program::model::lang::Language>> {
        None
    }

    fn get_address_factory(&self) -> Option<Arc<dyn AddressFactory>> {
        None
    }

    fn get_loaded_and_initialized_address_set(&self) -> Box<dyn AddressSetView> {
        Box::new(AddressSet::new())
    }

    fn get_all_initialized_address_set(&self) -> Box<dyn AddressSetView> {
        Box::new(AddressSet::new())
    }

    fn get_listing(&self) -> Option<ManagerGuard<'_, dyn Listing>> {
        None
    }

    /// Whether defined data starts at `addr`: `getListing().getDefinedDataAt(addr) != null`.
    ///
    /// A narrow seam for callers that only ask that question (`CodeUnitFormat` following a
    /// reference to a pointer). The default asks [`Program::get_listing`]; a program whose code
    /// units live in a store rather than a full [`Listing`] (`ProgramDB`) answers from it.
    fn has_defined_data_at(&self, addr: &Address) -> bool {
        self.get_listing().is_some_and(|listing| listing.get_defined_data_at(addr).is_some())
    }

    /// Creates data of `data_type` at `addr`: `getListing().createData(addr, dataType)`, for
    /// fixed-length data types. A narrow seam beside [`Program::get_listing`] for loaders that
    /// lay down data (an ELF loader's GOT pointers); the default has no listing to create in.
    ///
    /// # Errors
    /// A [`CodeUnitInsertionException`] when the data cannot be created (Java's messages:
    /// conflicting code units, insufficient memory), or when the program cannot create data.
    fn create_data(
        &self,
        addr: &Address,
        data_type: Arc<dyn crate::program::model::data::data_type::DataType>,
    ) -> Result<(), crate::program::util::CodeUnitInsertionException> {
        let _ = (addr, data_type);
        Err(crate::program::util::CodeUnitInsertionException::new("program has no listing to create data in"))
    }

    /// [`Program::create_data`] that first clears the undefined data in the way:
    /// `DataUtilities.createData(program, addr, dataType, -1, false,
    /// ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA)`. Defaults to [`Program::create_data`].
    ///
    /// # Errors
    /// As [`Program::create_data`].
    fn create_data_clearing_undefined(
        &self,
        addr: &Address,
        data_type: Arc<dyn crate::program::model::data::data_type::DataType>,
    ) -> Result<(), crate::program::util::CodeUnitInsertionException> {
        self.create_data(addr, data_type)
    }

    /// The size, in bytes, of a pointer in this program's default address space.
    ///
    /// Stands in for `Program.getDefaultPointerSize()`. Grown (defaulted, so existing
    /// implementors keep compiling) for
    /// [`MipsElfRelocationContext`](crate::format::elf::relocation::mips_elf_relocation_context::MipsElfRelocationContext),
    /// which sizes its fabricated GOT entries by it. Java delegates to the program architecture's
    /// data organization; the default here derives the same answer from the default address
    /// space, falling back to 4 when no address factory is available.
    fn get_default_pointer_size(&self) -> i32 {
        self.get_address_factory()
            .and_then(|factory| factory.get_default_address_space())
            .map_or(4, |space| space.pointer_size())
    }

    /// Get the memory for this program.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`DataUtilities`](crate::program::model::data::data_utilities::DataUtilities)'s port of
    /// the private `DataUtilities.getDtInstance`, which needs it to build a `MemBuffer` at a
    /// candidate data address.
    fn get_memory(&self) -> Option<Arc<dyn Memory>> {
        None
    }

    /// Get the memory for this program for modification.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`DecompileDebugFormatManager`](crate::app::util::opinion::decompile_debug_format_manager::DecompileDebugFormatManager),
    /// which writes string bytes into memory and creates blocks for data symbols. Java has only
    /// `getMemory()`, because a Java `Memory` reference is mutable through; this port's
    /// [`get_memory`](Self::get_memory) hands out an `Arc<dyn Memory>`, which is not.
    fn get_memory_mut(&self) -> Option<ManagerGuard<'_, dyn Memory>> {
        None
    }

    /// The namespace representing this program's global symbol scope. Stands in for
    /// `Program.getGlobalNamespace()`.
    ///
    /// Defaults to `None` so existing implementors are unaffected; concrete implementations
    /// should override once global-namespace support is ported. Added for
    /// [`SimpleDiffUtility`](crate::program::util::SimpleDiffUtility::get_symbol).
    fn get_global_namespace(&self) -> Option<Arc<dyn Namespace>> {
        None
    }

    /// Get the reference manager for this program.
    fn get_reference_manager(&self) -> Option<ManagerGuard<'_, dyn ReferenceManager>> {
        None
    }

    /// Get the equate table for this program.
    fn get_equate_table(&self) -> Option<ManagerGuard<'_, dyn EquateTable>> {
        None
    }

    /// Get the symbol table for this program.
    fn get_symbol_table(&self) -> Option<ManagerGuard<'_, dyn SymbolTable>> {
        None
    }

    /// Get the symbol table for this program, for read-only access through a shared handle.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`AddressToSymbolTableRowMapper`](crate::util::table::mapper::address_to_symbol_table_row_mapper::AddressToSymbolTableRowMapper)
    /// and
    /// [`ProgramLocationToSymbolTableRowMapper`](crate::util::table::mapper::program_location_to_symbol_table_row_mapper::ProgramLocationToSymbolTableRowMapper)'s
    /// ports of `SymbolTable symbolTable = program.getSymbolTable();`, both of which only have a
    /// `&dyn Program` available (`TableRowMapper::map`'s `data` parameter). Java has only
    /// `getSymbolTable()`, because a Java `SymbolTable` reference is mutable through; this port's
    /// [`get_symbol_table`](Self::get_symbol_table) hands out a `&mut dyn SymbolTable`, which is
    /// not reachable from `&self` -- the same split
    /// [`get_bookmark_manager`](Self::get_bookmark_manager)/
    /// [`get_bookmark_manager_mut`](Self::get_bookmark_manager_mut) already makes for
    /// `BookmarkManager`.
    fn get_symbol_table_ref(&self) -> Option<Arc<dyn SymbolTable>> {
        None
    }

    /// Get the external manager for this program.
    fn get_external_manager(&self) -> Option<ManagerGuard<'_, dyn ExternalManager>> {
        None
    }

    /// Get the function manager for this program.
    fn get_function_manager(&self) -> Option<ManagerGuard<'_, dyn FunctionManager>> {
        None
    }

    /// Creates a function at `entry` whose body is that one address
    /// (`FunctionManager.createFunction(name, entry, new AddressSet(entry), source)`), named `name`
    /// or, with none, after the symbol there. `Ok` also when a function already starts at `entry`.
    ///
    /// A narrow seam beside [`Program::get_function_manager`] for loaders that mark function
    /// symbols (`ElfProgramBuilder.createOneByteFunction`), for programs that keep their functions
    /// in a store rather than a full [`FunctionManager`]. `None`: the program has no function
    /// storage (the default).
    ///
    /// # Errors
    /// The store's message when the function cannot be created.
    fn create_one_byte_function(
        &self,
        name: Option<&str>,
        entry: &Address,
        source: crate::program::model::symbol::SourceType,
    ) -> Option<Result<(), String>> {
        let _ = (name, entry, source);
        None
    }

    /// Get the relocation table for this program.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`dyld_chained_fixups::fixup_chained_pointers`](crate::format::macho::commands::chained::dyld_chained_fixups::fixup_chained_pointers)'s
    /// port of `Program.getRelocationTable()`, which needs it to record each chained-pointer
    /// fixup's outcome.
    fn get_relocation_table(&self) -> Option<ManagerGuard<'_, dyn RelocationTable>> {
        None
    }

    /// Get the bookmark manager for this program.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`GenSignatures`](crate::feature::bsim::query::gen_signatures::GenSignatures)'s port of
    /// `GenSignatures.recoverAttributes`, which reads the bookmarks at a function's entry point
    /// to recover the BSim function-tag flags. `&self` rather than `&mut self` because the
    /// program is reached through a shared handle there.
    fn get_bookmark_manager(&self) -> Option<Arc<dyn BookmarkManager>> {
        None
    }

    /// Get the bookmark manager for this program for modification.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`DyldCacheProgramBuilder`](crate::app::util::opinion::dyld_cache_program_builder::DyldCacheProgramBuilder),
    /// which records one `Dyld Cache Header` info bookmark per cache file. Java has only
    /// `getBookmarkManager()`, because a Java `BookmarkManager` reference is mutable through;
    /// this port's [`get_bookmark_manager`](Self::get_bookmark_manager) hands out an
    /// `Arc<dyn BookmarkManager>`, which is not -- the same split
    /// [`get_memory_mut`](Self::get_memory_mut) makes.
    fn get_bookmark_manager_mut(&self) -> Option<ManagerGuard<'_, dyn BookmarkManager>> {
        None
    }

    /// Set the program's image base, optionally committing the change (i.e. relocating every
    /// existing memory block along with it) rather than merely recording it.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`DyldCacheProgramBuilder`](crate::app::util::opinion::dyld_cache_program_builder::DyldCacheProgramBuilder),
    /// which sets the image base to the cache's base address before mapping anything. Stands in
    /// for `Program.setImageBase(Address, boolean)`; Java's `LockException`/`IllegalStateException`
    /// (raised when the caller holds no exclusive lock, or when the program has changed since it
    /// was opened) collapse into the same `io::Error` channel as its `AddressOverflowException`,
    /// as elsewhere in this port.
    ///
    /// Defaults to accepting and discarding the request, matching
    /// [`set_preferred_root_namespace_category_path`](Self::set_preferred_root_namespace_category_path):
    /// no in-repo `Program` implementor tracks an image base it can move yet.
    fn set_image_base(&self, base: Address, commit: bool) -> std::io::Result<()> {
        let _ = (base, commit);
        Ok(())
    }

    /// The MD5 hash of the executable this program was imported from, as a lower-case hex
    /// string, or `None` if the program was not imported from a file.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`GenSignatures::open_program`](crate::feature::bsim::query::gen_signatures::GenSignatures::open_program),
    /// which uses it as the executable record's identity and falls back to a metadata hash when
    /// it is absent. Stands in for `Program.getExecutableMD5()`.
    fn get_executable_md5(&self) -> Option<String> {
        None
    }

    /// The date the program was created, in milliseconds since the epoch.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`GenSignatures`](crate::feature::bsim::query::gen_signatures::GenSignatures), which
    /// stamps it onto the executable record. Java's `Program.getCreationDate()` returns a
    /// `Date`; dates are reduced to epoch milliseconds throughout the BSim port (see
    /// `ExecutableRecord`), and `0` is Java's `ExecutableRecord.EMPTY_DATE`.
    fn get_creation_date(&self) -> i64 {
        0
    }

    /// Get the data type manager for this program.
    ///
    /// Unlike the other manager accessors above, this is `&self` rather than `&mut self`: it is
    /// reached through the shared `Arc<dyn Program>` handed back by
    /// [`Variable::get_program`](crate::program::model::listing::Variable::get_program) and
    /// [`Function::get_program`](crate::program::model::listing::Function::get_program), which
    /// only allow read access.
    fn get_data_type_manager(&self) -> Option<Box<dyn DataTypeManager>> {
        None
    }

    /// Get the path to the program's executable file.
    ///
    /// Returns an empty string if the executable path is not set or unknown.
    fn get_executable_path(&self) -> String {
        String::new()
    }

    /// Get the executable format for this program (e.g., "ELF", "PE", "Mach-O").
    ///
    /// Returns an empty string if the format is not set or unknown.
    fn get_executable_format(&self) -> String {
        String::new()
    }

    /// Get a name for the compiler that produced this program, if known.
    ///
    /// Returns an empty string if the compiler is not set or unknown.
    fn get_compiler(&self) -> String {
        String::new()
    }

    /// Get the ID of the compiler spec associated with this program, if known.
    fn get_compiler_spec_id(&self) -> Option<CompilerSpecID> {
        None
    }

    /// Get a register by name.
    ///
    /// Returns the register with the given name, or `None` if not found.
    fn get_register(&self, _name: &str) -> Option<RegisterRef> {
        None
    }

    /// Get the register whose storage covers the given address, or `None` if `address` does not
    /// correspond to a register.
    ///
    /// Stands in for `Program.getRegister(Varnode)`/`Program.getRegister(Address)`, used by
    /// [`VariableUtilities`](crate::program::model::listing::variable_utilities::VariableUtilities)
    /// before a full register/address map is ported.
    fn get_register_at(&self, _address: &Address) -> Option<RegisterRef> {
        None
    }

    /// Get the compiler specification associated with this program's language, if known.
    ///
    /// Stands in for `Program.getCompilerSpec()`, used by
    /// [`VariableUtilities`](crate::program::model::listing::variable_utilities::VariableUtilities)
    /// before `ProgramDB`'s architecture wiring is ported.
    fn get_compiler_spec(&self) -> Option<Box<dyn CompilerSpec>> {
        None
    }

    /// Gets the preferred root data type category path which corresponds to the global namespace
    /// of a namespace-based storage area. Preference is given to this category when searching
    /// for data types within a specific namespace. See
    /// [`DataTypeUtilities`](crate::program::database::data::data_type_utilities::DataTypeUtilities)
    /// and its various `find_*` methods for usage details.
    ///
    /// Java returns a nullable `CategoryPath` (`null` if not set or invalid); this port instead
    /// defaults to [`CategoryPath::ROOT`](ROOT), since the "no namespace constraint" fallback
    /// used throughout `DataTypeUtilities`'s category-matching logic already treats the root
    /// category as the "unconstrained" sentinel. A real `ProgramDB`-equivalent implementor with a
    /// genuine preferred-root-namespace setting should override this.
    fn get_preferred_root_namespace_category_path(&self) -> CategoryPath {
        ROOT.clone()
    }

    /// Drain the changes auto-analysis reacts to (see [`AnalysisChanges`]): what the program's
    /// stores recorded since the last call.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`AutoAnalysisManager`](crate::app::plugin::core::analysis::auto_analysis_manager::AutoAnalysisManager),
    /// which replaces Java's `DomainObjectListener` with this explicit drain. A program with no
    /// recording stores reports no changes.
    fn take_analysis_changes(&self) -> AnalysisChanges {
        AnalysisChanges::new()
    }

    /// This program as a [`ProgramDB`](crate::program::database::program_db::ProgramDB), for
    /// analyzers and commands that work on the database's stores (an analyzer receives the
    /// program only as `&mut dyn Program`). `None` for any other program.
    fn as_program_db(&self) -> Option<&crate::program::database::program_db::ProgramDB> {
        None
    }

    /// The number of instructions: `getListing().getNumInstructions()`, for programs that
    /// answer without a full [`Listing`]. Grown (defaulted) for `reAnalyzeAll`.
    fn get_num_instructions(&self) -> i64 {
        self.get_listing().map_or(0, |listing| listing.get_num_instructions())
    }

    /// The number of defined data: `getListing().getNumDefinedData()`, for programs that answer
    /// without a full [`Listing`]. Grown (defaulted) for `reAnalyzeAll`.
    fn get_num_defined_data(&self) -> i64 {
        self.get_listing().map_or(0, |listing| listing.get_num_defined_data())
    }

    /// Whether the program has any function: `getFunctionManager().getFunctions(true).hasNext()`.
    /// Grown (defaulted) for `reAnalyzeAll`; a program with no function storage has none.
    fn has_functions(&self) -> bool {
        false
    }

    /// Get the program context (register value ranges keyed by address) associated with this
    /// program's language.
    fn get_program_context(&self) -> Option<ManagerGuard<'_, dyn ProgramContext>> {
        None
    }

    /// Get the program's image base address, if known.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`PointerDataType`](crate::program::model::data::pointer_data_type::PointerDataType)'s
    /// port of `PointerDataType.getAddressValue`, which needs it to resolve an
    /// image-base-relative pointer.
    fn get_image_base(&self) -> Option<Address> {
        None
    }

    /// Get the minimum address in this program's memory, or `None` if it has no memory blocks.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`GenericDataTypeProgramLocation`](crate::app::plugin::core::navigation::locationreferences::generic_data_type_program_location::GenericDataTypeProgramLocation)'s
    /// port of `Program.getMinAddress()`, used to anchor a dummy, listing-independent location at
    /// some real address in the program. Java can return `null` (a program with no memory); a
    /// caller that needs a definite address (as `GenericDataTypeProgramLocation`'s constructor
    /// does) must handle `None` itself, since this port's `ProgramLocation::get_address` is
    /// non-nullable.
    fn get_min_address(&self) -> Option<Address> {
        None
    }

    /// Get the address map used to encode/decode this program's addresses into the compact
    /// integer keys ("address IDs") that on-disk records store.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`VTMatchMarkupItemTableDBAdapterV0`](crate::feature::vt::api::main::db::vt_match_markup_item_table_db_adapter_v0::VTMatchMarkupItemTableDBAdapterV0)'s
    /// port of `VTMatchMarkupItemTableDBAdapterV0.getAddressID`, which needs it to call
    /// `AddressMap.getKey`.
    fn get_address_map(&self) -> Option<Arc<dyn AddressMap>> {
        None
    }

    /// Get the source language IDs of the source languages found in the program (e.g. the
    /// language the program was originally written in, if it was compiled from something other
    /// than the target's native language).
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`SwiftDemangler::can_demangle`](crate::demangler::swift::swift_demangler::SwiftDemangler)'s
    /// port of `Program.getSourceLanguageIDs()`, which is itself a `default` method on the Java
    /// interface returning an empty set; this mirrors that same default.
    fn get_source_language_ids(
        &self,
    ) -> Vec<crate::app::util::sourcelanguage::source_language_id::SourceLanguageIdValue> {
        Vec::new()
    }

    /// Sets the preferred root data type category path corresponding to the global namespace of
    /// a namespace-based storage area.
    ///
    /// Grown (defaulted, so existing implementors keep compiling) for
    /// [`SwiftDemangler::initialize`](crate::demangler::swift::swift_demangler::SwiftDemangler)'s
    /// port of `Program.setPreferredRootNamespaceCategoryPath(String)`. Unlike the Java interface
    /// (whose method is abstract, not defaulted), this defaults to a no-op since no in-repo
    /// `Program` implementor tracks this setting yet.
    fn set_preferred_root_namespace_category_path(
        &mut self,
        _category_path: crate::program::model::data::category_path::CategoryPath,
    ) {
    }
}
