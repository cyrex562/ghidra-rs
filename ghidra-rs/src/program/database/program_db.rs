use crate::framework::db::DBHandle;
use crate::framework::model::DomainObject;
use crate::program::database::code::listing_store::{CodeUnitSummary, DefinedData, ListingStore};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::named_type_store::{CategorizedTypes, NamedTypeStore};
use crate::program::util::CodeUnitInsertionException;
use crate::program::database::map::AddressMapDB;
use crate::program::database::mem::MemoryMapDB;
use crate::program::database::bookmark::BookmarkStore;
use crate::program::database::reloc::relocation_store::RelocationStore;
use crate::program::model::reloc::RelocationTable;
use crate::program::database::external::{ExtLocId, ExternalError, ExternalStore};
use crate::program::database::function::{FunctionError, FunctionId, FunctionStore};
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::database::references::{ReferenceRecord, ReferenceStore};
use crate::program::database::symbol::namespace_manager::NamespaceManagerDB;
use crate::program::database::symbol::SymbolManagerDB;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::listing::{FlowOverride, ManagerGuard, Program};
use crate::program::model::address::factory::AddressFactory;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::symbol::SourceType;
use crate::program::model::mem::Memory;
use crate::program::database::symbol::DynamicSymbolSource;
use crate::program::database::symbol::dynamic_symbol::{DataLabelPrefix, DynamicDataLabel};
use crate::program::model::listing::code_unit_format::{CodeUnitFormat, DefaultCodeUnitFormat};
use crate::program::model::listing::Instruction;
use crate::program::disassemble::DisassembledInstruction;
use crate::program::model::symbol::{ReferenceManager, SymbolTable};
use crate::program::seam_stubs::CodeUnitFormatOptions;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, RwLock, TryLockError, Weak};
use crate::program::database::register::{
    ProgramRegisterContextDB, ProgramRegisterContextHost, SharedProgramContext,
};
use crate::program::model::listing::context_change_exception::ContextChangeException;
use crate::program::model::listing::ProgramContext;

/// An analysis an analyzer asked for while it ran, to be queued by the analysis manager after
/// the analyzer returns (Java's `AutoAnalysisManager.scheduleOneTimeAnalysis` and
/// `createFunction`/`disassemble`, which an analyzer calls on the manager it looks up; here
/// analyzers are not handed the manager, so the request travels on the program).
#[derive(Clone)]
pub struct DeferredAnalysis {
    /// The task's name, as `getTimedTasks` lists it.
    pub name: String,
    /// The queue priority: lower runs sooner.
    pub priority: i32,
    /// The addresses the analysis is for.
    pub set: AddressSet,
    /// Runs the analysis; its answer is the command's success.
    pub run: Arc<dyn Fn(&ProgramDB, &AddressSet, &dyn crate::util::task::TaskMonitor) -> bool + Send + Sync>,
}

/// There is no instruction at the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoInstructionError(pub Address);

impl std::fmt::Display for NoInstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "No instruction at address {}", self.0)
    }
}

impl std::error::Error for NoInstructionError {}

pub struct ProgramDB {
    db_handle: Arc<RwLock<DBHandle>>,
    name: String,
    language: Arc<SleighLanguage>,
    addr_map: Arc<RwLock<AddressMapDB>>,
    memory: Arc<RwLock<MemoryMapDB>>,
    namespace_mgr: Arc<RwLock<NamespaceManagerDB>>,
    symbol_mgr: Arc<RwLock<SymbolManagerDB>>,
    /// The program's code units (Java's `CodeManager` store).
    listing: Arc<RwLock<ListingStore>>,
    /// The program's references (Java's `ReferenceDBManager` store), shared with the listing,
    /// which maintains its instructions' default references in it.
    references: Arc<RwLock<ReferenceStore>>,
    /// The program's functions (Java's `FunctionManagerDB` store); their names live in the
    /// symbol manager.
    functions: Arc<RwLock<FunctionStore>>,
    /// The program's bookmarks (Java's `BookmarkDBManager` store).
    bookmarks: Arc<RwLock<BookmarkStore>>,
    /// The program's relocations (Java's `RelocationManager` store).
    relocations: Arc<RwLock<RelocationStore>>,
    /// The program's external libraries and locations (Java's `ExternalManagerDB` store). Lock
    /// order: functions, then externals, then symbols.
    externals: Arc<RwLock<ExternalStore>>,
    /// The program's register context (Java's `ProgramRegisterContextDB`, the `ProgramContext`).
    /// Lock order: the listing before the context; the context's own write guard looks the
    /// listing up with `try_read` only (see [`ListingContextHost`]).
    program_context: Arc<RwLock<ProgramRegisterContextDB>>,
    /// The program's image base (Java keeps it in `AddressMapDB` and the program's stored
    /// options). A new program's image base is address 0 of the default space.
    image_base: Arc<RwLock<Address>>,
    /// The compiler spec the loader chose; `None` until set, when the language's default
    /// answers (see [`Program::get_compiler_spec_id`]).
    compiler_spec_id: Arc<RwLock<Option<crate::program::model::lang::CompilerSpecID>>>,
    /// The loader's name (`Program.getExecutableFormat`); empty until set.
    executable_format: Arc<RwLock<String>>,
    /// The path of the file the program was imported from (`Program.getExecutablePath`).
    executable_path: Arc<RwLock<String>>,
    /// The named types the program's signatures mention, by category path and name (what
    /// `DataTypeManager.getDataType(CategoryPath, String)` holds for a type the program model keeps
    /// by name only); filled by the DWARF importer, the data archives and the demangler.
    named_types: Arc<RwLock<Arc<NamedTypeStore>>>,
    /// The named structures, unions, enums and typedefs of the data created in the program, by
    /// category path and name: what `DataUtilities.createData` resolves into the program's data
    /// type manager. A snapshot is handed out whole (see [`ProgramDB::program_data_types`]).
    resolved_types: Arc<RwLock<Arc<CategorizedTypes<Arc<dyn DataType>>>>>,
    /// The compiler the loader recognised (`Program.getCompiler`); empty until set.
    compiler: Arc<RwLock<String>>,
    /// The locations auto-analysis protects from clearing
    /// (`AutoAnalysisManager.getProtectedLocations`). The analysis manager owns the set and
    /// publishes it here before each analyzer runs, as analyzers are not handed the manager.
    analysis_protected_locations: Arc<RwLock<AddressSet>>,
    /// Named address-set properties (Java's `AddressSetPropertyMap`s), by name.
    address_set_properties: Arc<RwLock<HashMap<String, AddressSet>>>,
    /// Analyses analyzers asked for that the manager has not queued yet.
    deferred_analyses: Arc<Mutex<Vec<DeferredAnalysis>>>,
    /// Code an analyzer told the manager it defined (`AutoAnalysisManager.codeDefined`), for the
    /// manager to report to the instruction analyzers with the changes the stores recorded.
    code_defined_by_analyzers: Arc<Mutex<AddressSet>>,
    /// The functions analyzers reported defined again (see [`ProgramDB::function_defined`]).
    functions_defined_by_analyzers: Arc<Mutex<AddressSet>>,
    /// The comments set on code units (Java's `CommentsDBAdapter` rows), by address and type.
    comments: Arc<RwLock<HashMap<(Address, crate::program::model::listing::CommentType), String>>>,
    /// The boolean entries of the program's `Program.PROGRAM_INFO` options that are set
    /// (`DWARF Loaded`, ...).
    program_info_flags: Arc<RwLock<std::collections::HashSet<String>>>,
    /// The string and boolean entries loaders write to the program's `Program.PROGRAM_INFO`
    /// options (`Mach-O File Type`, `Required Library [   0]`, `Relocatable`, ...), by name, in
    /// the text `Options.getValueAsString` shows.
    program_info: Arc<RwLock<std::collections::BTreeMap<String, String>>>,
}

impl ProgramDB {
    pub fn new(name: String, language: Arc<SleighLanguage>) -> io::Result<Self> {
        let db_handle = Arc::new(RwLock::new(DBHandle::new()?));
        let addr_map = Arc::new(RwLock::new(AddressMapDB::new(
            db_handle.clone(),
            language.get_address_factory(),
        )?));
        let memory = MemoryMapDB::new(
            db_handle.clone(),
            addr_map.clone(),
            crate::framework::data::OpenMode::Create,
            language.is_big_endian(),
            &crate::util::task::DummyMonitor,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        let namespace_mgr = Arc::new(RwLock::new(NamespaceManagerDB::new(
            db_handle.clone(),
            addr_map.clone(),
        )?));

        let symbol_mgr = Arc::new(RwLock::new(SymbolManagerDB::new(
            db_handle.clone(),
            addr_map.clone(),
            namespace_mgr.clone(),
            true,
        )?));

        let image_base = language
            .get_address_factory()
            .get_default_address_space()
            .map(|space| space.address(0))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "language has no default address space"))?;

        let program_info = Arc::new(RwLock::new(std::collections::BTreeMap::new()));
        let relocations = Arc::new(RwLock::new(RelocationStore::new(memory.clone(), program_info.clone())));
        let references = Arc::new(RwLock::new(ReferenceStore::new()));
        let image_base = Arc::new(RwLock::new(image_base));
        let listing = Arc::new(RwLock::new(ListingStore::with_references(language.clone(), references.clone())));
        listing.write().unwrap_or_else(|p| p.into_inner()).set_image_base_handle(image_base.clone());

        // `ProgramDB` creation: the language's default context, then the compiler spec's (which
        // takes precedence); context writes over instructions are refused from here on
        // (`CodeManager.activateContextLocking`).
        let compiler_spec = Self::default_compiler_spec(&language, None);
        let mut context_db = ProgramRegisterContextDB::new_in_memory(
            language.clone(),
            compiler_spec.as_ref().map(|c| c.as_ref() as &dyn crate::program::model::lang::CompilerSpec),
        );
        context_db.set_program(Arc::new(ListingContextHost {
            listing: Arc::downgrade(&listing),
            memory: memory.clone(),
        }));
        let program_context = Arc::new(RwLock::new(context_db));
        listing
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .set_program_context(SharedProgramContext::new(program_context.clone()));

        let functions = Arc::new(RwLock::new(FunctionStore::new()));
        let externals = Arc::new(RwLock::new(ExternalStore::new()));
        symbol_mgr.write().unwrap_or_else(|p| p.into_inner()).set_dynamic_symbol_source(Arc::new(ProgramDynamicSymbols {
            listing: listing.clone(),
            references: references.clone(),
            functions: functions.clone(),
            externals: externals.clone(),
            memory: memory.clone(),
            big_endian: language.is_big_endian(),
        }));
        Ok(Self {
            listing,
            program_context,
            references,
            functions,
            bookmarks: Arc::new(RwLock::new(BookmarkStore::new())),
            relocations,
            externals,
            image_base,
            compiler_spec_id: Arc::new(RwLock::new(None)),
            executable_format: Arc::new(RwLock::new(String::new())),
            executable_path: Arc::new(RwLock::new(String::new())),
            named_types: Arc::new(RwLock::new(Arc::new(NamedTypeStore::new()))),
            resolved_types: Arc::new(RwLock::new(Arc::new(CategorizedTypes::new()))),
            compiler: Arc::new(RwLock::new(String::new())),
            analysis_protected_locations: Arc::new(RwLock::new(AddressSet::new())),
            address_set_properties: Arc::new(RwLock::new(HashMap::new())),
            deferred_analyses: Arc::new(Mutex::new(Vec::new())),
            code_defined_by_analyzers: Arc::new(Mutex::new(AddressSet::new())),
            functions_defined_by_analyzers: Arc::new(Mutex::new(AddressSet::new())),
            comments: Arc::new(RwLock::new(HashMap::new())),
            program_info_flags: Arc::new(RwLock::new(std::collections::HashSet::new())),
            program_info,
            db_handle,
            name,
            language,
            addr_map,
            memory,
            namespace_mgr,
            symbol_mgr,
        })
    }

    /// Another handle on this same program: every store, the image base, the compiler spec and
    /// the executable format are shared with `self`, so a change through either handle is seen
    /// through both (Java passes the one `Program` object around; this is that reference).
    ///
    /// For code that needs to own a `ProgramDB` (an `Arc<ProgramDB>` held by the constant
    /// propagator) while the caller only has a borrow, as an analyzer does.
    pub fn shared_handle(&self) -> ProgramDB {
        ProgramDB {
            program_context: self.program_context.clone(),
            db_handle: self.db_handle.clone(),
            name: self.name.clone(),
            language: self.language.clone(),
            addr_map: self.addr_map.clone(),
            memory: self.memory.clone(),
            namespace_mgr: self.namespace_mgr.clone(),
            symbol_mgr: self.symbol_mgr.clone(),
            listing: self.listing.clone(),
            references: self.references.clone(),
            functions: self.functions.clone(),
            bookmarks: self.bookmarks.clone(),
            relocations: self.relocations.clone(),
            externals: self.externals.clone(),
            image_base: self.image_base.clone(),
            compiler_spec_id: self.compiler_spec_id.clone(),
            executable_format: self.executable_format.clone(),
            executable_path: self.executable_path.clone(),
            named_types: self.named_types.clone(),
            resolved_types: self.resolved_types.clone(),
            compiler: self.compiler.clone(),
            analysis_protected_locations: self.analysis_protected_locations.clone(),
            address_set_properties: self.address_set_properties.clone(),
            deferred_analyses: self.deferred_analyses.clone(),
            code_defined_by_analyzers: self.code_defined_by_analyzers.clone(),
            functions_defined_by_analyzers: self.functions_defined_by_analyzers.clone(),
            comments: self.comments.clone(),
            program_info_flags: self.program_info_flags.clone(),
            program_info: self.program_info.clone(),
        }
    }

    /// Whether the boolean `Program.PROGRAM_INFO` option `name` is set (`options.getBoolean(name,
    /// false)`), as the DWARF analyzer's `DWARF Loaded` is once the DWARF has been imported.
    pub fn is_program_info_flag_set(&self, name: &str) -> bool {
        self.program_info_flags.read().unwrap_or_else(|p| p.into_inner()).contains(name)
    }

    /// Sets the boolean `Program.PROGRAM_INFO` option `name` (`options.setBoolean(name, true)`).
    pub fn set_program_info_flag(&self, name: &str) {
        self.program_info_flags.write().unwrap_or_else(|p| p.into_inner()).insert(name.to_string());
    }

    /// Sets the `Program.PROGRAM_INFO` option `name` to `value` (`options.setString(name, value)`;
    /// a boolean is stored as `true`/`false`, as `Options.getValueAsString` shows it).
    pub fn set_program_info(&self, name: &str, value: &str) {
        self.program_info.write().unwrap_or_else(|p| p.into_inner()).insert(name.to_string(), value.to_string());
    }

    /// The `Program.PROGRAM_INFO` option `name` as text (`options.getValueAsString(name)`), if set
    /// through [`ProgramDB::set_program_info`].
    pub fn get_program_info(&self, name: &str) -> Option<String> {
        self.program_info.read().unwrap_or_else(|p| p.into_inner()).get(name).cloned()
    }

    pub fn get_memory(&self) -> Arc<RwLock<MemoryMapDB>> {
        self.memory.clone()
    }

    /// `ProgramDB.createOverlaySpace`: a new overlay of `base_space` named `overlay_space_name`.
    ///
    /// # Errors
    /// The name is not a valid space name, or another space already has it.
    ///
    /// # Panics
    /// `base_space` is not a valid overlay base space (Java's `IllegalArgumentException`).
    pub fn create_overlay_space(
        &self,
        overlay_space_name: &str,
        base_space: &Arc<crate::program::model::address::AddressSpace>,
    ) -> Result<Arc<crate::program::model::address::AddressSpace>, crate::program::database::program_address_factory::CheckOverlayNameError> {
        let factory = self.addr_map.read().unwrap_or_else(|p| p.into_inner()).get_program_address_factory();
        factory.create_overlay_space(overlay_space_name, base_space)
    }

    /// `ProgramDB.removeOverlaySpace`: removes the named overlay space if no memory block is
    /// defined in it. `Ok(false)` when a block still is; `Err` when there is no such overlay.
    pub fn remove_overlay_space(&self, overlay_space_name: &str) -> Result<bool, String> {
        let factory = self.addr_map.read().unwrap_or_else(|p| p.into_inner()).get_program_address_factory();
        let space = AddressFactory::get_address_space_by_name(&*factory, overlay_space_name)
            .filter(|s| s.is_overlay_space())
            .ok_or_else(|| format!("Overlay {overlay_space_name} not found"))?;
        let in_use = {
            let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
            memory.get_blocks().iter().any(|b| b.read().unwrap().get_start().space() == &space)
        };
        if in_use {
            return Ok(false); // memory blocks are still defined
        }
        Ok(factory.remove_overlay_space(overlay_space_name))
    }

    /// Sets (`Some`) or clears (`None`) the comment of `comment_type` at `address`: Java's
    /// `Listing.setComment(Address, CommentType, String)`. The store keeps the text by address,
    /// so it outlives the code units there (Java drops a comment with its code unit's range when
    /// the code is cleared with `clearComments`; nothing here clears them).
    pub fn set_comment(&self, address: &Address, comment_type: crate::program::model::listing::CommentType, comment: Option<&str>) {
        let mut comments = self.comments.write().unwrap_or_else(|p| p.into_inner());
        match comment {
            Some(text) => {
                comments.insert((address.clone(), comment_type), text.to_string());
            }
            None => {
                comments.remove(&(address.clone(), comment_type));
            }
        }
    }

    /// The comment of `comment_type` at `address`, if one is set: Java's
    /// `Listing.getComment(CommentType, Address)`.
    pub fn get_comment(&self, comment_type: crate::program::model::listing::CommentType, address: &Address) -> Option<String> {
        self.comments.read().unwrap_or_else(|p| p.into_inner()).get(&(address.clone(), comment_type)).cloned()
    }

    /// The addresses that have a comment of `comment_type`, in no particular order: the keys of
    /// Java's `Listing.getCommentAddressIterator(CommentType, AddressSetView, boolean)` before
    /// it restricts them to an address set.
    pub fn comment_addresses(&self, comment_type: crate::program::model::listing::CommentType) -> Vec<Address> {
        self.comments
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .filter(|(_, t)| *t == comment_type)
            .map(|(a, _)| a.clone())
            .collect()
    }

    pub fn get_symbol_table(&self) -> Arc<RwLock<SymbolManagerDB>> {
        self.symbol_mgr.clone()
    }

    /// The compiler specs the program's language lists (Java's
    /// `Language.getCompatibleCompilerSpecDescriptions`), by ID.
    pub fn compatible_compiler_spec_ids(&self) -> Vec<crate::program::model::lang::CompilerSpecID> {
        use crate::program::model::lang::Language;
        Language::get_compatible_compiler_spec_descriptions(&*self.language)
            .iter()
            .map(|description| description.get_compiler_spec_id())
            .collect()
    }

    /// Records the compiler spec the loader chose (what `ProgramDB` stores at creation).
    /// Not validated against the language's list.
    ///
    /// The compiler spec's default context values are applied to the program context over those
    /// already there (`ProgramRegisterContextDB.initializeDefaultValues` takes the spec at
    /// creation; here it is chosen afterwards).
    pub fn set_compiler_spec_id(&self, id: crate::program::model::lang::CompilerSpecID) {
        let compiler_spec = Self::default_compiler_spec(&self.language, Some(&id));
        *self.compiler_spec_id.write().unwrap_or_else(|p| p.into_inner()) = Some(id);
        if let Some(compiler_spec) = compiler_spec {
            self.program_context
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .apply_compiler_spec_defaults(compiler_spec.as_ref());
        }
    }

    /// The compiler spec `id` names, or the language's default (its first compatible one) for
    /// `None`; `None` when the language does not offer it.
    fn default_compiler_spec(
        language: &Arc<SleighLanguage>,
        id: Option<&crate::program::model::lang::CompilerSpecID>,
    ) -> Option<Arc<crate::program::model::lang::BasicCompilerSpec>> {
        use crate::program::model::lang::Language;
        let id = match id {
            Some(id) => id.clone(),
            None => Language::get_compatible_compiler_spec_descriptions(&**language).first()?.get_compiler_spec_id(),
        };
        language.get_basic_compiler_spec_by_id(&id).ok()
    }

    /// The program's compiler spec (Java's `getCompilerSpec()`), `None` when the language does
    /// not offer the one the program names.
    pub fn basic_compiler_spec(&self) -> Option<Arc<crate::program::model::lang::BasicCompilerSpec>> {
        let id = Program::get_compiler_spec_id(self)?;
        self.language.get_basic_compiler_spec_by_id(&id).ok()
    }

    /// The compiler-spec and calling-convention facts a function's stack frame is measured with
    /// ([`FrameGeometry`](crate::program::database::function::FrameGeometry)):
    /// the stack's growth direction and `VariableUtilities.getBaseStackParamOffset` for a
    /// function whose calling convention is named `calling_convention` (`None`: unknown, so the
    /// compiler spec's default convention). The base offset is the convention's first stack
    /// parameter offset, else its stack shift, and unknown when the spec has no such convention.
    pub fn frame_geometry(&self, calling_convention: Option<&str>) -> crate::program::database::function::FrameGeometry {
        use crate::program::model::lang::CompilerSpec;
        let spec = self.basic_compiler_spec();
        let grows_negative = spec.as_ref().is_some_and(|spec| spec.stack_grows_negative());
        let convention = spec.as_ref().and_then(|spec| {
            calling_convention
                .and_then(|name| spec.get_calling_convention(name))
                .or_else(|| spec.get_default_calling_convention())
        });
        let base_param_offset = convention.map(|model| match model.get_stack_parameter_offset() {
            Some(offset) => offset as i32,
            None => model.get_stackshift(),
        });
        crate::program::database::function::FrameGeometry { grows_negative, base_param_offset }
    }

    /// The program's register context store (Java's `getProgramContext()`), shared with the
    /// listing, which saves the context each instruction was decoded under into it.
    pub fn get_program_context_store(&self) -> Arc<RwLock<ProgramRegisterContextDB>> {
        self.program_context.clone()
    }

    /// A cloneable [`ProgramContext`] over the program's register context, for code that keeps
    /// the context beyond a call (the disassembler, a constant propagator): each of its calls
    /// takes the context's lock for that call only.
    pub fn program_context_handle(&self) -> SharedProgramContext {
        SharedProgramContext::new(self.program_context.clone())
    }

    /// Publishes the analysis manager's protected locations
    /// (`AutoAnalysisManager.getProtectedLocations`): the manager calls this before it runs an
    /// analyzer, replacing what was published before.
    pub fn set_analysis_protected_locations(&self, locations: &AddressSet) {
        *self.analysis_protected_locations.write().unwrap_or_else(|p| p.into_inner()) = locations.clone();
    }

    /// The addresses of the address-set property `name` (empty when it was never set): Java's
    /// `Program.getAddressSetPropertyMap(name).getAddressSet()`.
    pub fn address_set_property(&self, name: &str) -> AddressSet {
        self.address_set_properties.read().unwrap_or_else(|p| p.into_inner()).get(name).cloned().unwrap_or_default()
    }

    /// Adds `addr` to the address-set property `name`, creating the property if need be
    /// (`AddressSetPropertyMap.add(addr, addr)`).
    pub fn add_to_address_set_property(&self, name: &str, addr: &Address) {
        self.address_set_properties
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .entry(name.to_string())
            .or_default()
            .add_address(addr);
    }

    /// Removes the addresses of `set` from the address-set property `name`
    /// (`AddressSetPropertyMap.remove(AddressSetView)`).
    pub fn remove_from_address_set_property(&self, name: &str, set: &dyn AddressSetView) {
        if let Some(property) = self.address_set_properties.write().unwrap_or_else(|p| p.into_inner()).get_mut(name) {
            property.delete_set(set);
        }
    }

    /// Records an analysis for the analysis manager to queue once the running analyzer returns.
    pub fn request_analysis(&self, request: DeferredAnalysis) {
        self.deferred_analyses.lock().unwrap_or_else(|p| p.into_inner()).push(request);
    }

    /// `AutoAnalysisManager.codeDefined(AddressSetView)` for an analyzer, which is not handed the
    /// manager: records `set` as code that was defined, so the next
    /// [`take_analysis_changes`](Program::take_analysis_changes) reports it among the
    /// instructions added and the manager schedules the instruction analyzers over it.
    pub fn code_defined(&self, set: &dyn AddressSetView) {
        self.code_defined_by_analyzers.lock().unwrap_or_else(|p| p.into_inner()).add_set(set);
    }

    /// `AutoAnalysisManager.functionDefined(AddressSetView)` for an analyzer, which is not handed the manager: records
    /// `set` as functions that were defined, so the next [`take_analysis_changes`](Program::take_analysis_changes)
    /// reports it among the functions added and the manager schedules the function analyzers over it again.
    pub fn function_defined(&self, set: &dyn AddressSetView) {
        self.functions_defined_by_analyzers.lock().unwrap_or_else(|p| p.into_inner()).add_set(set);
    }

    /// Takes the analyses requested since the last call, in request order.
    pub fn take_deferred_analyses(&self) -> Vec<DeferredAnalysis> {
        std::mem::take(&mut *self.deferred_analyses.lock().unwrap_or_else(|p| p.into_inner()))
    }

    /// The protected locations the analysis manager last published (see
    /// [`ProgramDB::set_analysis_protected_locations`]); empty outside analysis.
    pub fn analysis_protected_locations(&self) -> AddressSet {
        self.analysis_protected_locations.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// `DataUtilities.createData` resolves the data's type into the program's data type manager,
    /// the named structures, unions, enums and typedefs it holds with it: the type is recorded
    /// (and, through its components, array elements and pointees, the types it is made of) under
    /// its name, the first type of a name staying. The decompiler describes a type its signatures
    /// only name (`IMAGE_SECTION_HEADER *`) from here.
    fn resolve_data_type(&self, data_type: &Arc<dyn DataType>) {
        let mut found: Vec<(String, String, Arc<dyn DataType>)> = Vec::new();
        collect_named_types(data_type, &mut found);
        if found.is_empty() {
            return;
        }
        let mut guard = self.resolved_types.write().unwrap_or_else(|p| p.into_inner());
        for (category, name, dt) in found {
            if !guard.contains(&category, &name) {
                Arc::make_mut(&mut *guard).insert(&category, &name, dt);
            }
        }
    }

    /// Sets the mutability setting of the data at `address` (`MutabilitySettingsDefinition.setChoice`
    /// on the data): [`NORMAL`](crate::program::model::data::mutability_settings_definition::NORMAL),
    /// `VOLATILE`, `CONSTANT` or `WRITABLE`. The setting is the data's: it is cleared with the
    /// data (`clearCodeUnits`). Returns whether there is defined data at `address` to hold it.
    pub fn set_data_mutability(&self, address: &Address, choice: i32) -> bool {
        self.listing.write().unwrap_or_else(|p| p.into_inner()).set_data_mutability(address, choice)
    }

    /// The mutability setting the data at `address` holds of its own, if one was set (see
    /// [`ProgramDB::set_data_mutability`]).
    pub fn data_mutability(&self, address: &Address) -> Option<i32> {
        self.listing.read().unwrap_or_else(|p| p.into_inner()).data_mutability(address)
    }

    /// The named data types the program's data resolved (see `resolve_data_type`), by category
    /// path and name, as of now (a snapshot a decompile reads without holding the program).
    pub fn program_data_types(&self) -> Arc<CategorizedTypes<Arc<dyn DataType>>> {
        self.resolved_types.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Records what a named type of the program's signatures is (a typedef's target, a function
    /// definition's prototype), as the data type manager would hold it: the type of `category`
    /// (a path, `/` for the root) and `name`, replacing the one already there.
    pub fn set_named_type_definition(
        &self,
        category: &str,
        name: &str,
        definition: crate::program::model::data::function_definition_value::NamedTypeDefinition,
    ) {
        Arc::make_mut(&mut *self.named_types.write().unwrap_or_else(|p| p.into_inner())).insert(category, name, definition);
    }

    /// `VariableUtilities.findOrCreateClassStruct(GhidraClass, DataTypeManager)`: the structure of
    /// the class `class_name` whose namespace is `parent_namespace` (the names from the global
    /// namespace down, as `Namespace.getPathList` of the class's parent), found or made.
    ///
    /// An existing structure is found as `DataTypeUtilities.findExistingClassStruct` finds it: a
    /// structure of that name whose category path ends in the path of the class's parent
    /// namespace (preferred) or of the class itself, the shortest category path first. Otherwise
    /// `createPlaceholderClassStruct` makes an empty structure in the category of the parent
    /// namespace, or in the category of the class itself when a type of that name is already in
    /// the parent's, and makes none when that is taken as well.
    ///
    /// Answers the category path of the class structure, `None` when there is none.
    pub fn find_or_create_class_structure(&self, parent_namespace: &[String], class_name: &str) -> Option<String> {
        use crate::program::model::data::named_type_store::relative_category_path;
        use crate::program::model::data::function_definition_value::{CompositeValue, NamedTypeDefinition};
        let parent_path = relative_category_path(parent_namespace);
        let class_path = format!("{}/{}", parent_path, crate::program::model::data::category_path::CategoryPath::escape_string(class_name));
        let store = self.named_type_definitions();

        // findExistingClassStruct: the first preferred match, else the first secondary match, of
        // the structures of the name by shortest category path
        let mut structures: Vec<&str> = store
            .find_data_types(class_name)
            .iter()
            .filter(|(_, definition)| matches!(definition, NamedTypeDefinition::Structure(_)))
            .map(|(category, _)| category.as_str())
            .collect();
        structures.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        let mut secondary = None;
        for category in structures {
            if category.ends_with(&parent_path) {
                return Some(category.to_string());
            }
            if secondary.is_none() && category.ends_with(&class_path) {
                secondary = Some(category);
            }
        }
        if let Some(category) = secondary {
            return Some(category.to_string());
        }

        // createPlaceholderClassStruct
        let mut category = if parent_path.is_empty() { "/".to_string() } else { parent_path };
        if store.contains(&category, class_name) {
            // If a data-type already exists in the parent, try to create in the child
            category = class_path;
            if store.contains(&category, class_name) {
                return None;
            }
        }
        self.set_named_type_definition(
            &category,
            class_name,
            NamedTypeDefinition::Structure(CompositeValue { length: 0, alignment: 1, components: Vec::new() }),
        );
        Some(category)
    }

    /// The definitions recorded for the program's named types, by category path and name, as of
    /// now (a snapshot a decompile reads without holding the program).
    pub fn named_type_definitions(&self) -> Arc<NamedTypeStore> {
        self.named_types.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Records the path of the file the program was imported from (`Program.setExecutablePath`); the PDB
    /// analyzer looks for the program's PDB beside it.
    pub fn set_executable_path(&self, path: &str) {
        *self.executable_path.write().unwrap_or_else(|p| p.into_inner()) = path.to_string();
    }

    /// Records the executable format the loader read (`Program.setExecutableFormat`), e.g. the
    /// ELF loader's name.
    pub fn set_executable_format(&self, format: &str) {
        *self.executable_format.write().unwrap_or_else(|p| p.into_inner()) = format.to_string();
    }

    /// Records the compiler the loader recognised (`Program.setCompiler`), e.g. the PE loader's
    /// `clang:unknown`.
    pub fn set_compiler(&self, compiler: &str) {
        *self.compiler.write().unwrap_or_else(|p| p.into_inner()) = compiler.to_string();
    }

    pub fn get_language(&self) -> &Arc<SleighLanguage> {
        &self.language
    }

    /// The program's code-unit store, shared: lock it for writing to create or clear
    /// instructions, for reading to query them (with [`ProgramDB::get_memory`] for their bytes).
    pub fn get_listing_store(&self) -> Arc<RwLock<ListingStore>> {
        self.listing.clone()
    }

    /// The program's reference store, shared: lock it for reading to query references, for
    /// writing to add or remove them. Lock order: never take the listing lock while holding this
    /// one (creating or clearing instructions takes the listing lock, then this one).
    pub fn get_reference_store(&self) -> Arc<RwLock<ReferenceStore>> {
        self.references.clone()
    }

    /// The program's function store, shared: lock it for reading to query functions, for writing
    /// to change them. Operations that create, rename or remove a function also change its
    /// symbol: use [`ProgramDB::create_function`] and friends, or take this lock before the
    /// symbol table's (never the other way round).
    pub fn get_function_store(&self) -> Arc<RwLock<FunctionStore>> {
        self.functions.clone()
    }

    /// The program's bookmark store, shared. Independent of the other stores: it holds no lock
    /// while another is taken.
    pub fn get_bookmark_store(&self) -> Arc<RwLock<BookmarkStore>> {
        self.bookmarks.clone()
    }

    /// The program's relocation store, shared (Java's `RelocationManager`). Independent of the
    /// other stores, except that adding a relocation reads the memory map (so never hold the
    /// memory write lock while adding one).
    pub fn get_relocation_store(&self) -> Arc<RwLock<RelocationStore>> {
        self.relocations.clone()
    }

    /// `InstructionDB.setFlowOverride` for the instruction at `addr` (see
    /// [`ListingStore::set_flow_override`]): returns `Ok(true)` when the override changed, and
    /// retypes the instruction's flow references in the reference store. Lock order: listing,
    /// then references.
    ///
    /// # Errors
    /// [`NoInstructionError`] when there is no instruction at `addr`.
    pub fn set_flow_override(&self, addr: &Address, flow: FlowOverride) -> Result<bool, NoInstructionError> {
        let memory = MemoryMapDB::as_memory(&self.memory);
        let mut listing = self.listing.write().unwrap_or_else(|p| p.into_inner());
        let id = listing.instruction_at(addr).ok_or_else(|| NoInstructionError(addr.clone()))?;
        Ok(listing.set_flow_override(id, flow, memory.as_ref()))
    }

    /// `FunctionManagerDB.createFunction` (see [`FunctionStore::create_function`]) with
    /// the check that needs the listing: "Function entryPoint may not be created on defined
    /// data". Takes the listing read lock (released), then the function and symbol write locks.
    ///
    /// # Errors
    /// As [`FunctionStore::create_function`], and [`FunctionError::IllegalArgument`] for defined
    /// data at `entry`.
    pub fn create_function(
        &self,
        name: &str,
        entry: &Address,
        body: &dyn AddressSetView,
        source: SourceType,
    ) -> Result<FunctionId, FunctionError> {
        self.create_function_in(name, crate::program::model::symbol::GLOBAL_NAMESPACE_ID, entry, body, source)
    }

    /// [`ProgramDB::create_function`] with the function symbol created in the namespace `namespace_id`
    /// (`FunctionManagerDB.createFunction(name, nameSpace, entryPoint, body, source)`).
    ///
    /// # Errors
    /// As [`ProgramDB::create_function`].
    pub fn create_function_in(
        &self,
        name: &str,
        namespace_id: i64,
        entry: &Address,
        body: &dyn AddressSetView,
        source: SourceType,
    ) -> Result<FunctionId, FunctionError> {
        self.check_entry_not_data(entry)?;
        let mut functions = self.functions.write().unwrap_or_else(|p| p.into_inner());
        let mut symbols = self.symbol_mgr.write().unwrap_or_else(|p| p.into_inner());
        functions.create_function_in(name, namespace_id, entry, body, source, &mut symbols)
    }

    /// `FunctionManagerDB.createThunkFunction` (see [`FunctionStore::create_thunk_function`]),
    /// with the same defined-data check and locking as [`ProgramDB::create_function`].
    ///
    /// # Errors
    /// As [`FunctionStore::create_thunk_function`] and [`ProgramDB::create_function`].
    pub fn create_thunk_function(
        &self,
        name: &str,
        entry: &Address,
        body: &dyn AddressSetView,
        thunked: FunctionId,
        source: SourceType,
    ) -> Result<FunctionId, FunctionError> {
        self.check_entry_not_data(entry)?;
        let mut functions = self.functions.write().unwrap_or_else(|p| p.into_inner());
        let externals = self.externals.read().unwrap_or_else(|p| p.into_inner());
        let mut symbols = self.symbol_mgr.write().unwrap_or_else(|p| p.into_inner());
        functions.create_thunk_function(name, entry, body, thunked, source, &mut symbols, &externals)
    }

    /// The program's external store, shared: lock it for reading to query libraries and
    /// locations. To add one use [`ProgramDB::add_ext_function`] and
    /// [`ProgramDB::set_external_path`], which keep the function store in step. Lock order: after
    /// the function store, before the symbol table.
    pub fn get_external_store(&self) -> Arc<RwLock<ExternalStore>> {
        self.externals.clone()
    }

    /// `ExternalManagerDB.addExtFunction(libraryName, label, null, source)`: the external
    /// function called `name` in `library` (`None` is `<EXTERNAL>`, `Library.UNKNOWN`), created
    /// with its location when there is none. As in Java the location is reused when the library
    /// already has one of that name, and the function is created for it if it lacked one, so
    /// the same name in the same library is always the same function. Returns the location and
    /// its function. Takes the function and external write locks.
    ///
    /// # Errors
    /// As [`ExternalStore::add_location`].
    pub fn add_ext_function(
        &self,
        library: Option<&str>,
        name: &str,
        source: SourceType,
    ) -> Result<(ExtLocId, FunctionId), ExternalError> {
        let factory = self.addr_map.read().unwrap_or_else(|p| p.into_inner()).get_address_factory();
        let mut functions = self.functions.write().unwrap_or_else(|p| p.into_inner());
        let mut externals = self.externals.write().unwrap_or_else(|p| p.into_inner());
        let (location, _) = externals.add_location(library, Some(name), None, source, &*factory)?;
        if let Some(function) = externals.location(location).and_then(|l| l.function()) {
            return Ok((location, function));
        }
        let function = functions
            .create_external_function(location, &externals)
            .map_err(|e| ExternalError::IllegalArgument(e.to_string()))?;
        externals.set_function(location, function);
        Ok((location, function))
    }

    /// `ExternalLocationDB.createFunction`: the function of the external location `location`,
    /// created if it has none. Takes the function and external write locks.
    ///
    /// # Errors
    /// [`ExternalError::IllegalArgument`] when the location does not exist.
    pub fn create_ext_location_function(&self, location: ExtLocId) -> Result<FunctionId, ExternalError> {
        let mut functions = self.functions.write().unwrap_or_else(|p| p.into_inner());
        let mut externals = self.externals.write().unwrap_or_else(|p| p.into_inner());
        let Some(existing) = externals.location(location) else {
            return Err(ExternalError::IllegalArgument("external location not found".to_string()));
        };
        if let Some(function) = existing.function() {
            return Ok(function);
        }
        let function = functions
            .create_external_function(location, &externals)
            .map_err(|e| ExternalError::IllegalArgument(e.to_string()))?;
        externals.set_function(location, function);
        Ok(function)
    }

    /// The external function standing for the address `addr` outside the program's memory, as
    /// `CreateThunkFunctionCmd.getExternalFunction` finds it: a location of the external store at
    /// that memory address (the first one) gets a function if it has none; with none, an
    /// address-only location is added to `<EXTERNAL>` with a DEFAULT source.
    ///
    /// # Errors
    /// As [`ExternalStore::add_location`].
    pub fn external_function_for_address(&self, addr: &Address) -> Result<FunctionId, ExternalError> {
        let existing = {
            let externals = self.externals.read().unwrap_or_else(|p| p.into_inner());
            let found = externals.locations_at_memory_address(addr).next().map(|l| l.id());
            found
        };
        let location = match existing {
            Some(location) => location,
            None => {
                let factory = self.addr_map.read().unwrap_or_else(|p| p.into_inner()).get_address_factory();
                self.externals
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .add_location(None, None, Some(addr), SourceType::Default, &*factory)?
                    .0
            }
        };
        self.create_ext_location_function(location)
    }

    /// `ExternalManagerDB.setExternalPath` (see [`ExternalStore::set_external_path`]).
    ///
    /// # Errors
    /// As [`ExternalStore::set_external_path`].
    pub fn set_external_path(&self, library: &str, path: Option<&str>, user_defined: bool) -> Result<(), ExternalError> {
        self.externals.write().unwrap_or_else(|p| p.into_inner()).set_external_path(library, path, user_defined)
    }

    /// The loader step of `ElfProgramBuilder.evaluateElfSymbol` for a fake-external import: the
    /// (one-byte) function at `entry` becomes a thunk of the external function `name` in
    /// `library` (`None` is `<EXTERNAL>`), created if need be with `source`
    /// (`addExtFunction` + `setThunkedFunction`). Nothing happens when the function at `entry`
    /// is already a thunk. Callers revert the thunk's symbol with
    /// [`ProgramDB::remove_function_symbol_special_at`].
    ///
    /// # Errors
    /// The message of the external or function store when `name` cannot be added or the thunk
    /// cannot be made; `Err` too when no function starts at `entry`.
    pub fn thunk_function_to_external(
        &self,
        entry: &Address,
        library: Option<&str>,
        name: &str,
        source: SourceType,
    ) -> Result<(), String> {
        let function = {
            let functions = self.functions.read().unwrap_or_else(|p| p.into_inner());
            let record = functions.function_at(entry).ok_or_else(|| format!("no function at {entry}"))?;
            if record.is_thunk() {
                return Ok(());
            }
            record.id()
        };
        let (_, external) = self.add_ext_function(library, name, source).map_err(|e| e.to_string())?;
        let mut functions = self.functions.write().unwrap_or_else(|p| p.into_inner());
        functions.set_thunked_function(function, Some(external)).map_err(|e| e.to_string())
    }

    /// `SymbolTable.removeSymbolSpecial` on the symbol of the function at `entry` (see
    /// [`FunctionStore::remove_function_symbol_special`]): the symbol reverts to DEFAULT, so a
    /// thunk reads as its target's name, or absorbs another symbol there. False when there is
    /// no function at `entry` or nothing changed.
    pub fn remove_function_symbol_special_at(&self, entry: &Address) -> bool {
        let functions = self.functions.read().unwrap_or_else(|p| p.into_inner());
        let Some(id) = functions.function_at(entry).map(|r| r.id()) else { return false };
        let mut symbols = self.symbol_mgr.write().unwrap_or_else(|p| p.into_inner());
        functions.remove_function_symbol_special(id, &mut symbols)
    }

    /// `Symbol.getName()` for a symbol of this program: a DEFAULT-source function symbol reads as
    /// the function's name (`FunctionSymbol.getName`), which for a thunk is its target's, so an
    /// import's linkage function in the EXTERNAL block is named after the import. Every other
    /// symbol is its own name. Takes the function, external and symbol read locks in turn, so
    /// do not call it while holding any of them.
    pub fn symbol_display_name(&self, symbol: &dyn crate::program::model::symbol::Symbol) -> String {
        if symbol.get_symbol_type() == crate::program::model::symbol::SymbolType::Function
            && symbol.get_source() == SourceType::Default
        {
            if let Some(name) = self.function_name_at(&symbol.get_address()) {
                return name;
            }
        }
        symbol.get_name().to_string()
    }

    /// `Function.getName` of the function starting at `entry` (see [`FunctionStore::function_name`]);
    /// `None` when there is none. Takes the function, external and symbol read locks.
    pub fn function_name_at(&self, entry: &Address) -> Option<String> {
        let functions = self.functions.read().unwrap_or_else(|p| p.into_inner());
        let externals = self.externals.read().unwrap_or_else(|p| p.into_inner());
        let symbols = self.symbol_mgr.read().unwrap_or_else(|p| p.into_inner());
        let function = functions.function_at(entry)?;
        functions.function_name(function.id(), &symbols, &externals)
    }

    /// Whether `addr` is in the memory block the loaders name `EXTERNAL`
    /// (`MemoryBlock.EXTERNAL_BLOCK_NAME`), where imported symbols get their pointer slots.
    pub fn is_external_block_address(&self, addr: &Address) -> bool {
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        memory.get_block_handle(addr).is_some_and(|b| b.read().unwrap_or_else(|p| p.into_inner()).get_name() == EXTERNAL_BLOCK_NAME)
    }

    /// `FunctionManagerDB.removeFunction` (see [`FunctionStore::remove_function`]). Takes the
    /// function and symbol write locks.
    pub fn remove_function(&self, entry: &Address) -> bool {
        let mut functions = self.functions.write().unwrap_or_else(|p| p.into_inner());
        let mut symbols = self.symbol_mgr.write().unwrap_or_else(|p| p.into_inner());
        functions.remove_function(entry, &mut symbols)
    }

    fn check_entry_not_data(&self, entry: &Address) -> Result<(), FunctionError> {
        if self.defined_data_at(entry).is_some() {
            return Err(FunctionError::IllegalArgument(
                "Function entryPoint may not be created on defined data".to_string(),
            ));
        }
        Ok(())
    }

    /// The references from `from`, in the order added (see
    /// [`ReferenceStore::references_from`]). Takes the reference read lock for the call.
    pub fn references_from(&self, from: &Address) -> Vec<ReferenceRecord> {
        self.references.read().unwrap_or_else(|p| p.into_inner()).references_from(from)
    }

    /// The references to `to`, in the order added (see [`ReferenceStore::references_to`]).
    /// Takes the reference read lock for the call.
    pub fn references_to(&self, to: &Address) -> Vec<ReferenceRecord> {
        self.references.read().unwrap_or_else(|p| p.into_inner()).references_to(to)
    }

    /// The code units intersecting `[start, end]`, in address order: instructions, defined data,
    /// and an undefined byte at every other memory address (see [`ListingStore::code_units`]). Takes
    /// the listing and memory read locks for the duration of the call.
    pub fn code_units(&self, start: &Address, end: &Address) -> Vec<CodeUnitSummary> {
        let listing = self.listing.read().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        listing.code_units(&*memory, start, end).collect()
    }

    /// The instructions starting in `[start, end]`, in address order (see
    /// [`ListingStore::instruction_summaries`]). Takes the listing and memory read locks for the
    /// duration of the call.
    pub fn instruction_summaries(&self, start: &Address, end: &Address) -> Vec<CodeUnitSummary> {
        let listing = self.listing.read().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        listing.instruction_summaries(&*memory, start, end).collect()
    }

    /// The defined data starting in `[start, end]`, in address order (see
    /// [`ListingStore::data_summaries`]): each with [`CodeUnitKind::Data`], the data type's
    /// mnemonic (`addr`, `dq`, ...) and its default value representation as the one operand.
    /// Takes the listing and memory read locks for the duration of the call.
    ///
    /// [`CodeUnitKind::Data`]: crate::program::database::code::listing_store::CodeUnitKind::Data
    pub fn data_summaries(&self, start: &Address, end: &Address) -> Vec<CodeUnitSummary> {
        let listing = self.listing.read().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        listing.data_summaries(&*memory, start, end).collect()
    }

    /// Creates data of `data_type` at `address` (see [`ListingStore::create_data`]): Java's
    /// `Listing.createData(Address, DataType)`. Takes the listing write lock (and, for pointer
    /// data, the reference write lock under it) and the memory read lock.
    ///
    /// # Errors
    /// As [`ListingStore::create_data`].
    pub fn create_data(
        &self,
        address: &Address,
        data_type: Arc<dyn DataType>,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        let mut listing = self.listing.write().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        let created = listing.create_data(&*memory, address.clone(), data_type.clone(), -1);
        drop((memory, listing));
        if created.is_ok() {
            self.resolve_data_type(&data_type);
        }
        created
    }

    /// As [`ProgramDB::create_data`], first clearing the undefined data in the way (see
    /// [`ListingStore::create_data_clearing_undefined`]).
    ///
    /// # Errors
    /// As [`ListingStore::create_data`].
    pub fn create_data_clearing_undefined(
        &self,
        address: &Address,
        data_type: Arc<dyn DataType>,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        let mut listing = self.listing.write().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        let created = listing.create_data_clearing_undefined(&*memory, address.clone(), data_type.clone(), -1);
        drop((memory, listing));
        if created.is_ok() {
            self.resolve_data_type(&data_type);
        }
        created
    }

    /// As [`ProgramDB::create_data_clearing_undefined`] for a dynamic-length data type (a string):
    /// `length` is the number of bytes it covers (`DataUtilities.createData(program, addr,
    /// dataType, length, false, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA)`).
    ///
    /// # Errors
    /// As [`ListingStore::create_data`].
    pub fn create_data_clearing_undefined_with_length(
        &self,
        address: &Address,
        data_type: Arc<dyn DataType>,
        length: i32,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        let mut listing = self.listing.write().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        let created = listing.create_data_clearing_undefined(&*memory, address.clone(), data_type.clone(), length);
        drop((memory, listing));
        if created.is_ok() {
            self.resolve_data_type(&data_type);
        }
        created
    }

    /// As [`ProgramDB::create_data`] for a dynamic-length data type (a string): `length` is the
    /// number of bytes it covers (`DataUtilities.createData(program, addr, dataType, length,
    /// ...)`); a type with a length of its own ignores it.
    ///
    /// # Errors
    /// As [`ListingStore::create_data`].
    pub fn create_data_with_length(
        &self,
        address: &Address,
        data_type: Arc<dyn DataType>,
        length: i32,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        let mut listing = self.listing.write().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        let created = listing.create_data(&*memory, address.clone(), data_type.clone(), length);
        drop((memory, listing));
        if created.is_ok() {
            self.resolve_data_type(&data_type);
        }
        created
    }

    /// As [`ProgramDB::create_data_with_length`], first clearing the data in the way as
    /// `DataUtilities.createData(program, addr, dataType, length, false,
    /// ClearDataMode.CLEAR_ALL_CONFLICT_DATA)` does (see
    /// [`ListingStore::create_data_clearing_conflicts`]).
    ///
    /// # Errors
    /// As [`ListingStore::create_data_clearing_conflicts`].
    pub fn create_data_clearing_conflicts_with_length(
        &self,
        address: &Address,
        data_type: Arc<dyn DataType>,
        length: i32,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        let mut listing = self.listing.write().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        let created = listing.create_data_clearing_conflicts(&*memory, address.clone(), data_type.clone(), length);
        drop((memory, listing));
        if created.is_ok() {
            self.resolve_data_type(&data_type);
        }
        created
    }

    /// As [`ProgramDB::create_data_with_length`], clearing the code unit at `address` when the data
    /// cannot be created otherwise, as `DataUtilities.createData(program, addr, dataType, length,
    /// ClearDataMode.CLEAR_SINGLE_DATA)` does (see [`ListingStore::create_data_clearing_single`]).
    ///
    /// # Errors
    /// As [`ListingStore::create_data_clearing_single`].
    pub fn create_data_clearing_single_with_length(
        &self,
        address: &Address,
        data_type: Arc<dyn DataType>,
        length: i32,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        let mut listing = self.listing.write().unwrap_or_else(|p| p.into_inner());
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        let created = listing.create_data_clearing_single(&*memory, address.clone(), data_type.clone(), length);
        drop((memory, listing));
        if created.is_ok() {
            self.resolve_data_type(&data_type);
        }
        created
    }

    /// The defined data containing `address`, if any (a copy; see
    /// [`ListingStore::defined_data_containing`]). Takes the listing read lock for the call.
    pub fn defined_data_containing(&self, address: &Address) -> Option<DefinedData> {
        self.listing.read().unwrap_or_else(|p| p.into_inner()).defined_data_containing(address).cloned()
    }

    /// `DataUtilities.isUndefinedRange(program, start, end)`: whether `start` and `end` are in
    /// one memory block and only undefined data lies between them (see
    /// [`ListingStore::is_undefined_range`]).
    pub fn is_undefined_range(&self, start: &Address, end: &Address) -> bool {
        {
            let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
            match Memory::get_block(&*memory, start) {
                Some(block) if block.contains(end) => {}
                _ => return false,
            }
        }
        self.listing.read().unwrap_or_else(|p| p.into_inner()).is_undefined_range(start, end)
    }

    /// The defined data starting at `address`, if any (a copy; see
    /// [`ListingStore::defined_data_at`]). Takes the listing read lock for the call.
    pub fn defined_data_at(&self, address: &Address) -> Option<DefinedData> {
        self.listing.read().unwrap_or_else(|p| p.into_inner()).defined_data_at(address).cloned()
    }
}

/// The program's answer to [`ProgramRegisterContextDB`]'s context-write guard: Java's
/// `CodeManager.checkContextWrite`, over the listing.
///
/// The listing is looked up with `try_read`. A write lock held there is the code manager laying
/// instructions down (Java's `creatingInstruction` window, which `checkContextWrite` lets
/// through) and the context writes it makes are not validated at all
/// ([`ProgramRegisterContextDB::save_instruction_context`]); waiting for it from inside the
/// context's own write lock would invert the lock order (listing before context). The listing is
/// held weakly: it holds the context handle in turn.
struct ListingContextHost {
    listing: Weak<RwLock<ListingStore>>,
    memory: Arc<RwLock<MemoryMapDB>>,
}

impl ProgramRegisterContextHost for ListingContextHost {
    fn check_context_write(&self, start: &Address, end: &Address) -> Result<(), ContextChangeException> {
        let in_memory = AddressSetView::contains_range(
            self.memory.read().unwrap_or_else(|p| p.into_inner()).get_address_set(),
            start,
            end,
        );
        if !in_memory {
            return Ok(());
        }
        let Some(listing) = self.listing.upgrade() else { return Ok(()) };
        let listing = match listing.try_read() {
            Ok(listing) => listing,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return Ok(()),
        };
        let fail = listing.instruction_containing(start).is_some()
            || listing.instruction_after(start).is_some_and(|id| listing.record(id).address() <= end);
        if fail {
            return Err(ContextChangeException::new("Context register change conflicts with one or more instructions"));
        }
        Ok(())
    }
}

/// A code unit's text as the listing shows it: the mnemonic and operands through
/// `CodeUnitFormat` with the listing's default options, so operand addresses with a reference
/// read as the destination's symbol (stored or dynamic). See [`ProgramDB::operand_display`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperandDisplay {
    /// `CodeUnitFormat.getMnemonicRepresentation`.
    pub mnemonic: String,
    /// `CodeUnitFormat.getOperandRepresentationString` of each operand, in order.
    pub operands: Vec<String>,
    /// The operand field: the operands laid out with the instruction's separators the way
    /// [`CodeUnitSummary::operand_text`] lays out the default representations
    /// (`qword ptr [DAT_00103fd8]`, `RAX,qword ptr [LAB_00101234]`).
    pub operand_field: String,
}

/// What [`SymbolManagerDB`] asks the program for dynamic symbols: the reference store's
/// reference levels and the listing's instructions and defined data. Each answer takes one store's read lock.
struct ProgramDynamicSymbols {
    listing: Arc<RwLock<ListingStore>>,
    references: Arc<RwLock<ReferenceStore>>,
    functions: Arc<RwLock<FunctionStore>>,
    externals: Arc<RwLock<ExternalStore>>,
    memory: Arc<RwLock<MemoryMapDB>>,
    big_endian: bool,
}

impl DynamicSymbolSource for ProgramDynamicSymbols {
    /// The function store's, then the external store's read lock; the caller is the symbol
    /// manager, which passes itself in `symbols` rather than have this take its lock again.
    fn function_name_at(&self, addr: &Address, symbols: &SymbolManagerDB) -> Option<String> {
        let functions = self.functions.read().unwrap_or_else(|p| p.into_inner());
        let externals = self.externals.read().unwrap_or_else(|p| p.into_inner());
        let id = functions.function_at(addr)?.id();
        functions.function_name(id, symbols, &externals)
    }

    fn reference_level(&self, addr: &Address) -> Option<i8> {
        self.references.read().unwrap_or_else(|p| p.into_inner()).reference_level(addr)
    }

    fn instruction_containing(&self, addr: &Address) -> Option<Address> {
        let listing = self.listing.read().unwrap_or_else(|p| p.into_inner());
        listing.instruction_containing(addr).map(|id| listing.record(id).address().clone())
    }

    /// The listing's defined data (its read lock, released), then its primary operand-0
    /// memory reference (the reference read lock).
    fn defined_data_containing(&self, addr: &Address) -> Option<DynamicDataLabel> {
        let data = self.listing.read().unwrap_or_else(|p| p.into_inner()).defined_data_containing(addr)?.clone();
        let start = data.address().clone();
        let prefix = if data.is_pointer() {
            DataLabelPrefix::Pointer
        } else {
            // the data's bytes are read once the listing's lock is released
            let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
            DataLabelPrefix::Fixed(data.default_label_prefix_at(&*memory, self.big_endian, addr))
        };
        let reference_target = self
            .references
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .primary_reference_from(&start, 0)
            .map(|r| crate::program::model::symbol::Reference::to_address(&r))
            .filter(|to| to.is_memory_address());
        Some(DynamicDataLabel { start, prefix, reference_target })
    }
}

impl ProgramDB {
    /// The instruction or defined data at `address` as the listing displays it
    /// (`CodeUnitFormat` with [`CodeUnitFormatOptions::browser_default`]): references on
    /// operands read as their destinations' symbols, a referenced address without one as its
    /// dynamic label (`LAB_`, `SUB_`, `DAT_`, ...), a READ of a pointer to a named symbol as
    /// `->` and that name. Defined data shows its data type's mnemonic (`addr`, `dq`) and one
    /// operand, `getDataValueRepresentation`: the symbol its primary reference reaches
    /// (`__libc_start_main` for a GOT pointer to that import), else its default value
    /// representation. `None` when no instruction or defined data starts at `address` (or an
    /// instruction's bytes can no longer be read).
    ///
    /// Takes the listing and memory read locks to build the instruction and releases them
    /// before formatting, which takes the reference, symbol, listing and memory locks in turn;
    /// do not call it while holding any of them.
    pub fn operand_display(self: &Arc<Self>, address: &Address) -> Option<OperandDisplay> {
        let instruction = {
            let listing = self.listing.read().unwrap_or_else(|p| p.into_inner());
            let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
            let Some(id) = listing.instruction_at(address) else {
                let summary = listing.defined_data_at(address)?.summary(&*memory, self.language.is_big_endian());
                drop(memory);
                drop(listing);
                return Some(self.data_operand_display(summary));
            };
            let program: Arc<dyn Program> = self.clone();
            listing.to_instruction(id, &*memory, Some(program), SleighLanguage::get_address_factory(&self.language))?
        };
        let format = DefaultCodeUnitFormat::with_options(CodeUnitFormatOptions::browser_default());
        Some(Self::instruction_operand_display(&format, &instruction))
    }

    /// [`operand_display`](Self::operand_display) of every instruction and defined data
    /// starting in `[start, end]`, in address order. Takes the listing and memory read locks
    /// once to build the range's code units and releases them before formatting (each operand's
    /// formatting takes the reference, symbol, listing and memory locks in turn, as
    /// `operand_display` does); do not call it while holding any of them.
    pub fn operand_displays(self: &Arc<Self>, start: &Address, end: &Address) -> Vec<(Address, OperandDisplay)> {
        let (instructions, data) = {
            let listing = self.listing.read().unwrap_or_else(|p| p.into_inner());
            let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
            let program: Arc<dyn Program> = self.clone();
            let factory = SleighLanguage::get_address_factory(&self.language);
            let instructions: Vec<(Address, DisassembledInstruction)> = listing
                .instructions_in(start, end)
                .filter_map(|id| {
                    let address = listing.record(id).address().clone();
                    let instruction = listing.to_instruction(id, &*memory, Some(program.clone()), factory.clone())?;
                    Some((address, instruction))
                })
                .collect();
            let big_endian = self.language.is_big_endian();
            let data: Vec<CodeUnitSummary> =
                listing.defined_data_in(start, end).map(|d| d.summary(&*memory, big_endian)).collect();
            (instructions, data)
        };
        let format = DefaultCodeUnitFormat::with_options(CodeUnitFormatOptions::browser_default());
        let mut shown: Vec<(Address, OperandDisplay)> = instructions
            .iter()
            .map(|(address, instruction)| (address.clone(), Self::instruction_operand_display(&format, instruction)))
            .collect();
        shown.extend(data.into_iter().map(|summary| (summary.address.clone(), self.data_operand_display(summary))));
        shown.sort_by(|a, b| a.0.cmp(&b.0));
        shown
    }

    /// An instruction's mnemonic, operands and operand field through `format`.
    fn instruction_operand_display(format: &DefaultCodeUnitFormat, instruction: &DisassembledInstruction) -> OperandDisplay {
        let mnemonic = format.get_mnemonic_representation(instruction);
        let instr: &dyn Instruction = instruction;
        let count = instr.get_num_operands();
        let operands: Vec<String> =
            (0..count).map(|i| format.get_operand_representation_string(instruction, i)).collect();
        let mut operand_field = instr.get_separator(0).unwrap_or_default();
        for (i, operand) in operands.iter().enumerate() {
            operand_field.push_str(operand);
            if let Some(separator) = instr.get_separator(i as i32 + 1) {
                operand_field.push_str(&separator);
            }
        }
        OperandDisplay { mnemonic, operands, operand_field }
    }
}

impl ProgramDB {
    /// `CodeUnitFormat.getDataValueRepresentation` for non-composite data under the browser
    /// options: a memory reference on operand 0 reads as the symbol it reaches (stored or
    /// dynamic; no namespace or offcut decoration yet), else the default value representation
    /// in `summary`. Takes the reference and symbol locks in turn.
    fn data_operand_display(&self, summary: CodeUnitSummary) -> OperandDisplay {
        let reference = self
            .references
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .primary_reference_from(&summary.address, 0);
        let symbol = reference.and_then(|reference| {
            let symbols = self.symbol_mgr.read().unwrap_or_else(|p| p.into_inner());
            symbols.get_symbol_for_reference(&reference).ok().flatten()
        });
        let label = symbol.map(|s| self.symbol_display_name(s.as_ref()));
        let operand = label.unwrap_or(summary.operand_text);
        OperandDisplay { mnemonic: summary.mnemonic, operands: vec![operand.clone()], operand_field: operand }
    }
}

impl DomainObject for ProgramDB {
    /// A `ProgramDB` here is a local, unversioned database the caller owns outright, so -- as
    /// Java's `DomainObjectAdapterDB.hasExclusiveAccess` answers for a program with no shared
    /// checkout -- access is always exclusive.
    fn has_exclusive_access(&self) -> bool {
        true
    }
}

impl Program for ProgramDB {
    fn get_name(&self) -> String {
        self.name.clone()
    }

    fn get_language_id(&self) -> String {
        self.language.get_id().to_string()
    }

    /// The program's address factory: the language's spaces plus the program's overlay spaces
    /// (`ProgramDB.getAddressFactory`).
    fn get_address_factory(&self) -> Option<std::sync::Arc<dyn crate::program::model::address::AddressFactory>> {
        Some(self.addr_map.read().unwrap_or_else(|p| p.into_inner()).get_address_factory())
    }

    /// Delegates to the memory map, as Java's `ProgramDB` does.
    fn get_loaded_and_initialized_address_set(&self) -> std::boxed::Box<dyn crate::program::model::address::AddressSetView> {
        Memory::get_loaded_and_initialized_address_set(&*self.memory.read().unwrap_or_else(|p| p.into_inner()))
    }

    /// Delegates to the memory map, as Java's `ProgramDB` does.
    fn get_all_initialized_address_set(&self) -> std::boxed::Box<dyn crate::program::model::address::AddressSetView> {
        Memory::get_all_initialized_address_set(&*self.memory.read().unwrap_or_else(|p| p.into_inner()))
    }

    /// The program's symbol table, write-locked for the life of the returned handle.
    ///
    /// Stands in for `ProgramDB.getSymbolTable()`. The symbol manager is already shared with the
    /// other managers as an `Arc<RwLock<_>>`, so the handle locks that same lock: a symbol created
    /// through it is visible through [`ProgramDB::get_symbol_table`]'s shared handle and through
    /// every later handle.
    fn get_symbol_table(&self) -> Option<ManagerGuard<'_, dyn SymbolTable>> {
        Some(ManagerGuard::write(&*self.symbol_mgr))
    }

    /// The program's reference store as a [`ReferenceManager`], write-locked for the life of
    /// the handle. Stands in for `ProgramDB.getReferenceManager()` (memory references only, see
    /// [`ReferenceStore`]'s `ReferenceManager` impl). Lock order: never ask for it while
    /// holding the reference store's lock, nor take the listing lock while holding it.
    fn get_reference_manager(&self) -> Option<ManagerGuard<'_, dyn ReferenceManager>> {
        Some(ManagerGuard::write(&*self.references))
    }

    /// Drains what the listing and function stores recorded (takes their write locks in turn).
    fn take_analysis_changes(&self) -> crate::program::model::listing::AnalysisChanges {
        // one lock at a time: the listing's, then the functions'
        let mut changes = self.listing.write().unwrap_or_else(|p| p.into_inner()).take_changes();
        changes.merge(self.functions.write().unwrap_or_else(|p| p.into_inner()).take_changes());
        changes.code_added.add_set(&std::mem::take(&mut *self.code_defined_by_analyzers.lock().unwrap_or_else(|p| p.into_inner())));
        changes.functions_added.add_set(&std::mem::take(&mut *self.functions_defined_by_analyzers.lock().unwrap_or_else(|p| p.into_inner())));
        changes
    }

    fn create_one_byte_function(
        &self,
        name: Option<&str>,
        entry: &Address,
        source: SourceType,
    ) -> Option<Result<(), String>> {
        if self.functions.read().unwrap_or_else(|p| p.into_inner()).function_at(entry).is_some() {
            return Some(Ok(()));
        }
        let name = match name {
            Some(name) => name.to_string(),
            None => {
                let symbols = self.symbol_mgr.read().unwrap_or_else(|p| p.into_inner());
                match symbols.stored_primary_symbol(entry).ok().flatten() {
                    Some(symbol) if symbol.get_source() != SourceType::Default => symbol.get_name().to_string(),
                    _ => SymbolManagerDB::default_function_name(entry),
                }
            }
        };
        let body = crate::program::model::address::AddressSet::from_address(entry.clone());
        Some(self.create_function(&name, entry, &body, source).map(|_| ()).map_err(|e| e.to_string()))
    }

    /// The program's register context, write-locked for the life of the returned handle. Stands
    /// in for `ProgramDB.getProgramContext()`. Take it for a short, self-contained piece of work:
    /// a [`SharedProgramContext`] used while it is held would wait on it forever.
    fn get_program_context(&self) -> Option<ManagerGuard<'_, dyn ProgramContext>> {
        Some(ManagerGuard::write(&*self.program_context))
    }

    fn as_program_db(&self) -> Option<&ProgramDB> {
        Some(self)
    }

    /// The root of the program's namespace tree (`ProgramDB.getGlobalNamespace()`).
    fn get_global_namespace(&self) -> Option<Arc<dyn crate::program::model::symbol::Namespace>> {
        Some(crate::program::database::symbol::namespace_ref::global_namespace())
    }

    /// The program's relocation table, write-locked for the life of the returned handle. Stands
    /// in for `ProgramDB.getRelocationTable()`.
    fn get_relocation_table(&self) -> Option<ManagerGuard<'_, dyn RelocationTable>> {
        Some(ManagerGuard::write(&*self.relocations))
    }

    fn has_functions(&self) -> bool {
        self.functions.read().unwrap_or_else(|p| p.into_inner()).function_count() != 0
    }

    fn get_num_instructions(&self) -> i64 {
        self.listing.read().unwrap_or_else(|p| p.into_inner()).num_instructions() as i64
    }

    fn get_num_defined_data(&self) -> i64 {
        self.listing.read().unwrap_or_else(|p| p.into_inner()).num_defined_data() as i64
    }

    /// Answers from the listing store (takes its read lock for the call).
    fn has_defined_data_at(&self, addr: &Address) -> bool {
        self.listing.read().unwrap_or_else(|p| p.into_inner()).defined_data_at(addr).is_some()
    }

    /// [`ProgramDB::create_data`] through the program seam.
    fn create_data(&self, addr: &Address, data_type: Arc<dyn DataType>) -> Result<(), CodeUnitInsertionException> {
        ProgramDB::create_data(self, addr, data_type).map(|_| ())
    }

    /// [`ProgramDB::create_data_clearing_undefined`] through the program seam.
    fn create_data_clearing_undefined(
        &self,
        addr: &Address,
        data_type: Arc<dyn DataType>,
    ) -> Result<(), CodeUnitInsertionException> {
        ProgramDB::create_data_clearing_undefined(self, addr, data_type).map(|_| ())
    }

    /// The program's memory, write-locked for the life of the returned handle. Stands in for
    /// `ProgramDB.getMemory()` where the caller modifies memory.
    fn get_memory_mut(&self) -> Option<ManagerGuard<'_, dyn Memory>> {
        Some(ManagerGuard::write(&*self.memory))
    }

    /// A read handle on the program's memory that does not keep the memory map alive (see
    /// [`MemoryMapDB::as_memory`]). Stands in for `ProgramDB.getMemory()` where the caller only
    /// reads.
    fn get_memory(&self) -> Option<Arc<dyn Memory>> {
        Some(MemoryMapDB::as_memory(&self.memory))
    }

    /// The language's default compiler spec: the first its description lists (Java's
    /// `Language.getDefaultCompilerSpec`, which `ProgramDB` stores when the loader does not pick
    /// another; no loader here picks one yet).
    fn get_executable_path(&self) -> String {
        self.executable_path.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn get_executable_format(&self) -> String {
        self.executable_format.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn get_compiler(&self) -> String {
        self.compiler.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn get_compiler_spec_id(&self) -> Option<crate::program::model::lang::CompilerSpecID> {
        use crate::program::model::lang::Language;
        if let Some(id) = self.compiler_spec_id.read().unwrap_or_else(|p| p.into_inner()).clone() {
            return Some(id);
        }
        Language::get_compatible_compiler_spec_descriptions(&*self.language)
            .first()
            .map(|description| description.get_compiler_spec_id())
    }

    fn get_language(&self) -> Option<Arc<dyn crate::program::model::lang::Language>> {
        Some(self.language.clone())
    }

    /// `ProgramDB.getMinAddress()`: the lowest address of the program's memory blocks, `None`
    /// when it has none.
    fn get_min_address(&self) -> Option<Address> {
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        Memory::get_block_handles(&*memory)
            .iter()
            .map(|block| block.read().unwrap_or_else(|p| p.into_inner()).get_start())
            .min()
    }

    /// `ProgramDB.getRegister(String)`: the language's register of that name.
    fn get_register(&self, name: &str) -> Option<crate::program::model::lang::RegisterRef> {
        crate::program::model::lang::Language::get_register_by_name(&*self.language, name)
    }

    fn get_image_base(&self) -> Option<Address> {
        Some(self.image_base.read().unwrap_or_else(|p| p.into_inner()).clone())
    }

    /// Mirrors `ProgramDB.setImageBase(Address, boolean)` for a program whose memory is still
    /// empty -- the case a loader hits, since it sets the image base before creating blocks.
    ///
    /// # Errors
    /// `InvalidInput` if `base` is not in the default address space (Java's
    /// `IllegalArgumentException`); `Unsupported` if blocks already exist, because relocating
    /// existing blocks to a new image base (Java's `MemoryMapDB.setImageBase` / key re-encoding
    /// in `AddressMapDB`) is not ported.
    fn set_image_base(&self, base: Address, commit: bool) -> io::Result<()> {
        let _ = commit;
        let mut image_base = self.image_base.write().unwrap_or_else(|p| p.into_inner());
        if *image_base == base {
            return Ok(());
        }
        let default_space = self.language.get_address_factory().get_default_address_space();
        if default_space.as_ref() != Some(base.space()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Image base must be in the default address space",
            ));
        }
        if !self.memory.read().unwrap_or_else(|p| p.into_inner()).get_blocks().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "changing the image base of a program with memory blocks is not supported",
            ));
        }
        *image_base = base;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::program::model::address::factory::AddressFactory;
    use crate::program::model::address::Address;
    use crate::program::model::pcode::PackedDecode;
    use crate::program::model::symbol::{SourceType, SymbolTable};

    #[test]
    fn test_program_db_symbols() {
        let mut data = vec![];
        // <sleigh version="4" bigendian="false">
        data.extend_from_slice(&[0x60, 0xA1, 0xE0, 0xA2, 0x21, 4, 0xE0, 0xA3, 0x10]);
        // <spaces defaultspace="ram">
        data.extend_from_slice(&[0x60, 0xA2, 0xE0, 0xA9, 0x71, 3, b'r', b'a', b'm']);
        // <space_other/>
        data.extend_from_slice(&[0x60, 0xAD, 0xA0, 0xAD]);
        // <space name="ram" size="4" index="1" delay="1"/>
        data.extend_from_slice(&[
            0x60, 0xA5, 0xCC, 0x71, 3, b'r', b'a', b'm', 0xCF, 0x21, 4, 0xC9, 0x21, 1, 0xE0, 0xAA,
            0x21, 1, 0xA0, 0xA5,
        ]);
        // </spaces>
        data.extend_from_slice(&[0xA0, 0x80 | 34]);
        // <symbol_table scopesize="1" symbolsize="0">
        data.extend_from_slice(&[0x60, 0xA6, 0xE0, 0xAD, 0x21, 1, 0xE0, 0xAE, 0x21, 0]);
        // <scope id="0" parent="0"/>
        data.extend_from_slice(&[0x56, 0xC3, 0x41, 0, 0xD6, 0x41, 0, 0x96]);
        // </symbol_table>
        data.extend_from_slice(&[0xA0, 0x80 | 38]);
        // </sleigh>
        data.extend_from_slice(&[0xA0, 0x80 | 33]);

        let factory = Arc::new(crate::program::model::address::DefaultAddressFactory::new(
            vec![],
        ));
        let decoder = PackedDecode::new(factory, data);
        let language = Arc::new(SleighLanguage::decode(&decoder, "test".to_string()).unwrap());

        let program = ProgramDB::new("test_prog".to_string(), language.clone()).unwrap();

        let space = language
            .get_address_factory()
            .get_address_space_by_name("ram")
            .unwrap();
        let addr = Address::new(space.clone(), 0x1000);

        {
            let symbol_table_arc = program.get_symbol_table();
            let mut symbol_table = symbol_table_arc.write().unwrap();
            symbol_table
                .create_label(&addr, "test_label", SourceType::UserDefined)
                .unwrap();
        }

        let symbol_table_arc = program.get_symbol_table();
        let symbol_table = symbol_table_arc.read().unwrap();
        let symbols = symbol_table.get_symbols(&addr).unwrap();
        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].get_name(), "test_label");
    }

    pub(crate) fn test_program() -> (ProgramDB, Address) {
        let mut data = vec![];
        data.extend_from_slice(&[0x60, 0xA1, 0xE0, 0xA2, 0x21, 4, 0xE0, 0xA3, 0x10]);
        data.extend_from_slice(&[0x60, 0xA2, 0xE0, 0xA9, 0x71, 3, b'r', b'a', b'm']);
        data.extend_from_slice(&[0x60, 0xAD, 0xA0, 0xAD]);
        data.extend_from_slice(&[
            0x60, 0xA5, 0xCC, 0x71, 3, b'r', b'a', b'm', 0xCF, 0x21, 4, 0xC9, 0x21, 1, 0xE0, 0xAA,
            0x21, 1, 0xA0, 0xA5,
        ]);
        data.extend_from_slice(&[0xA0, 0x80 | 34]);
        data.extend_from_slice(&[0x60, 0xA6, 0xE0, 0xAD, 0x21, 1, 0xE0, 0xAE, 0x21, 0]);
        data.extend_from_slice(&[0x56, 0xC3, 0x41, 0, 0xD6, 0x41, 0, 0x96]);
        data.extend_from_slice(&[0xA0, 0x80 | 38]);
        data.extend_from_slice(&[0xA0, 0x80 | 33]);
        let factory = Arc::new(crate::program::model::address::DefaultAddressFactory::new(
            vec![],
        ));
        let decoder = PackedDecode::new(factory, data);
        let language = Arc::new(SleighLanguage::decode(&decoder, "test".to_string()).unwrap());
        let space = language
            .get_address_factory()
            .get_address_space_by_name("ram")
            .unwrap();
        let program = ProgramDB::new("test_prog".to_string(), language).unwrap();
        (program, Address::new(space, 0x1000))
    }

    #[test]
    fn the_min_address_is_the_start_of_the_lowest_block_and_none_without_blocks() {
        let (program, addr) = test_program();
        assert_eq!(Program::get_min_address(&program), None);
        program
            .get_memory()
            .write()
            .unwrap()
            .create_initialized_block("high", &addr.add_wrap(0x100), Some(&mut &[1u8, 2][..]), 2, None, false)
            .unwrap();
        assert_eq!(Program::get_min_address(&program), Some(addr.add_wrap(0x100)));
        program.get_memory().write().unwrap().create_initialized_block("low", &addr, Some(&mut &[1u8][..]), 1, None, false).unwrap();
        assert_eq!(Program::get_min_address(&program), Some(addr));
    }

    #[test]
    fn a_register_is_looked_up_by_name_in_the_programs_language() {
        // the toy language has no registers
        let (program, _) = test_program();
        assert!(Program::get_register(&program, "r0").is_none());
        assert_eq!(
            Program::get_register(&program, "r0").map(|r| r.name().to_string()),
            crate::program::model::lang::Language::get_register_by_name(&**program.get_language(), "r0")
                .map(|r| r.name().to_string())
        );
    }

    #[test]
    fn a_new_programs_memory_is_all_undefined_code_units() {
        let (program, addr) = test_program();
        program
            .get_memory()
            .write()
            .unwrap()
            .create_initialized_block("b", &addr, Some(&mut &[0x6a, 0x00][..]), 2, None, false)
            .unwrap();
        let units = program.code_units(&addr, &addr.add_wrap(5));
        assert_eq!(units.iter().map(|u| u.operand_text.as_str()).collect::<Vec<_>>(), vec!["6Ah", "00h"]);
        assert!(units.iter().all(|u| !u.is_instruction() && u.mnemonic == "??"));
        assert_eq!(program.get_listing_store().read().unwrap().num_instructions(), 0);
    }

    #[test]
    fn data_created_through_the_program_seam_is_answered_from_the_listing_store() {
        let (program, addr) = test_program();
        program
            .get_memory()
            .write()
            .unwrap()
            .create_initialized_block("b", &addr, Some(&mut &[0x04, 0x10, 0x00, 0x00, 0x6a][..]), 5, None, false) // little-endian 0x1004
            .unwrap();
        let pointer: Arc<dyn DataType> = Arc::new(
            crate::program::model::data::pointer_data_type::PointerDataType::new_with(None::<Arc<dyn DataType>>, 4, None)
                .unwrap(),
        );
        let seam: &dyn Program = &program;
        assert!(!seam.has_defined_data_at(&addr));
        seam.create_data(&addr, pointer.clone()).unwrap();
        assert!(seam.has_defined_data_at(&addr));
        assert!(!seam.has_defined_data_at(&addr.add_wrap(1)));
        assert_eq!(
            seam.create_data(&addr.add_wrap(2), pointer).unwrap_err().message(),
            "Insufficent memory at address ram:0x1002 (length: 4 bytes)"
        );
        let units = program.code_units(&addr, &addr.add_wrap(4));
        assert_eq!(units.len(), 2);
        assert!(units[0].is_defined_data());
        assert_eq!(program.data_summaries(&addr, &addr.add_wrap(4)), units[..1].to_vec());
        assert_eq!(program.defined_data_at(&addr).map(|d| d.length()), Some(4));
        // the pointer's default reference (to 0x1004), which its operand reads as
        assert_eq!(program.references_from(&addr).len(), 1);
        let program = Arc::new(program);
        let shown = program.operand_display(&addr).unwrap();
        assert_eq!((shown.mnemonic.as_str(), shown.operand_field.as_str()), ("addr", "DAT_00001004"));
        program
            .get_symbol_table()
            .write()
            .unwrap()
            .create_label(&addr.add_wrap(4), "target", SourceType::UserDefined)
            .unwrap();
        assert_eq!(program.operand_display(&addr).unwrap().operands, vec!["target".to_string()]);
        assert!(program.operand_display(&addr.add_wrap(1)).is_none());
        assert_eq!(
            program.operand_displays(&addr, &addr.add_wrap(4)),
            vec![(addr.clone(), program.operand_display(&addr).unwrap())]
        );
    }

    #[test]
    fn the_structures_of_created_data_are_resolved_into_the_programs_types_by_name() {
        use crate::program::model::data::composite::Composite;
        use crate::program::model::data::structure_data_type::StructureDataType;
        use crate::program::model::data::word_data_type::WordDataType;
        let (program, addr) = test_program();
        program.get_memory().write().unwrap().create_initialized_block("b", &addr, Some(&mut &[0u8; 16][..]), 16, None, false).unwrap();
        let mut inner = StructureDataType::new("INNER", 0);
        inner.add_with_name(Box::new(WordDataType::new(None)), Some("w".to_string()), None).unwrap();
        let mut outer = StructureDataType::new("OUTER", 0);
        outer
            .add_with_name(Box::new(crate::program::model::data::dword_data_type::DWordDataType::new(None)), Some("d".to_string()), None)
            .unwrap();
        outer.add_with_name(Box::new(inner), Some("inner".to_string()), None).unwrap();
        assert!(program.program_data_types().is_empty());
        let outer: Arc<dyn DataType> = Arc::new(outer);
        program.create_data(&addr, outer).unwrap();
        let types = program.program_data_types();
        // the structure and the structure it holds, each under its name
        assert_eq!(types.get("/", "OUTER").map(|t| t.get_length()), Some(6));
        assert_eq!(types.get("/", "INNER").map(|t| t.get_length()), Some(2));
        assert_eq!(types.len(), 2);
    }

    #[test]
    fn the_first_type_of_a_name_stays_resolved() {
        use crate::program::model::data::composite::Composite;
        use crate::program::model::data::structure_data_type::StructureDataType;
        let (program, addr) = test_program();
        program.get_memory().write().unwrap().create_initialized_block("b", &addr, Some(&mut &[0u8; 16][..]), 16, None, false).unwrap();
        let mut first = StructureDataType::new("S", 0);
        first.add_with_name(Box::new(crate::program::model::data::dword_data_type::DWordDataType::new(None)), None, None).unwrap();
        let mut second = StructureDataType::new("S", 0);
        second.add_with_name(Box::new(crate::program::model::data::qword_data_type::QWordDataType::new(None)), None, None).unwrap();
        program.create_data(&addr, Arc::new(first)).unwrap();
        program.create_data(&addr.add_wrap(8), Arc::new(second)).unwrap();
        assert_eq!(program.program_data_types().get("/", "S").map(|t| t.get_length()), Some(4));
    }

    #[test]
    fn referenced_data_is_named_as_javas_dynamic_data_names() {
        use crate::program::model::symbol::RefType;
        let (program, addr) = test_program();
        // 0x1000: pointer -> 0x1008 ; 0x1004: pointer -> itself ; 0x1008: dword
        let bytes = [0x08, 0x10, 0, 0, 0x04, 0x10, 0, 0, 0x2a, 0, 0, 0];
        program.get_memory().write().unwrap().create_initialized_block("b", &addr, Some(&mut &bytes[..]), 12, None, false).unwrap();
        let pointer: Arc<dyn DataType> = Arc::new(
            crate::program::model::data::pointer_data_type::PointerDataType::new_with(None::<Arc<dyn DataType>>, 4, None)
                .unwrap(),
        );
        let dword: Arc<dyn DataType> = Arc::new(crate::program::model::data::dword_data_type::DWordDataType::new(None));
        program.create_data(&addr, pointer.clone()).unwrap();
        program.create_data(&addr.add_wrap(4), pointer).unwrap();
        program.create_data(&addr.add_wrap(8), dword).unwrap();
        // something (in the dword, but not at its start) reads the first pointer, and two bytes
        // into it
        for to in [addr.clone(), addr.add_wrap(2)] {
            program
                .get_reference_store()
                .write()
                .unwrap()
                .add_memory_reference(addr.add_wrap(11), to, RefType::Read, SourceType::UserDefined, 0)
                .unwrap();
        }
        let name = |offset: i64| {
            program.get_symbol_table().read().unwrap().get_primary_symbol(&addr.add_wrap(offset)).unwrap().map(|s| s.get_name().to_string())
        };
        assert_eq!(name(8).as_deref(), Some("DWORD_00001008"), "the dword the first pointer reaches");
        assert_eq!(name(0).as_deref(), Some("PTR_DWORD_00001000"));
        assert_eq!(name(2).as_deref(), Some("PTR_DWORD_00001000+2"));
        assert_eq!(name(4).as_deref(), Some("PTR_LOOP_00001004"));
        program.get_symbol_table().write().unwrap().create_label(&addr.add_wrap(8), "answer", SourceType::UserDefined).unwrap();
        assert_eq!(name(0).as_deref(), Some("PTR_answer_00001000"));
        program.get_symbol_table().write().unwrap().create_label(&addr, "table", SourceType::UserDefined).unwrap();
        assert_eq!(name(2).as_deref(), Some("table+2"));
    }

    #[test]
    fn defined_strings_are_named_after_their_characters() {
        use crate::program::model::symbol::RefType;
        let (program, addr) = test_program();
        // 0x1000: "_washer\0" (a string label is `s_` and the characters), 0x1008: "a b\0" (the
        // space is dropped, an underscore marks the gap)
        let bytes = *b"_washer\0a b\0";
        program.get_memory().write().unwrap().create_initialized_block("b", &addr, Some(&mut &bytes[..]), 12, None, false).unwrap();
        let string: Arc<dyn DataType> = Arc::new(crate::program::model::data::string_data_type::StringDataType::new(None));
        program.create_data_with_length(&addr, string.clone(), 8).unwrap();
        program.create_data_with_length(&addr.add_wrap(8), string, 4).unwrap();
        // nothing reads the strings yet: a reference decides a dynamic symbol exists at all, so
        // a reference to each, and one to the offcut byte of the second
        for to in [addr.clone(), addr.add_wrap(8), addr.add_wrap(9)] {
            program
                .get_reference_store()
                .write()
                .unwrap()
                .add_memory_reference(addr.add_wrap(11), to, RefType::Read, SourceType::UserDefined, 0)
                .unwrap();
        }
        let name = |offset: i64| {
            program.get_symbol_table().read().unwrap().get_primary_symbol(&addr.add_wrap(offset)).unwrap().map(|s| s.get_name().to_string())
        };
        assert_eq!(name(0).as_deref(), Some("s__washer_00001000"));
        assert_eq!(name(8).as_deref(), Some("s_a_b_00001008"));
        // StringDataInstance.getOffcutLabelString: the label of the string from that byte on
        assert_eq!(name(9).as_deref(), Some("s_b_00001008+1"));
    }

    #[test]
    fn program_db_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ProgramDB>();
    }

    #[test]
    fn two_managers_can_be_held_at_once_from_a_shared_program() {
        let (program, addr) = test_program();
        let program: &dyn Program = &program;
        let mut symbol_table = program.get_symbol_table().expect("symbol table");
        let memory = program.get_memory_mut().expect("memory");
        symbol_table
            .create_label(&addr, "both_held", SourceType::UserDefined)
            .unwrap();
        assert!(memory.get_block(&addr).is_none());
        assert_eq!(symbol_table.get_symbols(&addr).unwrap().len(), 1);
    }

    #[test]
    fn mutation_through_one_handle_is_visible_through_the_next() {
        let (program, addr) = test_program();
        let shared: Arc<dyn Program> = Arc::new(program);
        let other_owner = Arc::clone(&shared);
        shared
            .get_symbol_table()
            .unwrap()
            .create_label(&addr, "via_first", SourceType::UserDefined)
            .unwrap();
        let symbols = other_owner.get_symbol_table().unwrap().get_symbols(&addr).unwrap();
        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].get_name(), "via_first");
    }

    #[test]
    fn trait_handle_and_inherent_shared_handle_see_the_same_symbol_table() {
        let (program, addr) = test_program();
        Program::get_symbol_table(&program)
            .unwrap()
            .create_label(&addr, "trait_side", SourceType::UserDefined)
            .unwrap();
        let shared = program.get_symbol_table();
        let symbols = shared.read().unwrap().get_symbols(&addr).unwrap();
        assert_eq!(symbols[0].get_name(), "trait_side");
    }

    #[test]
    fn handles_can_be_used_from_other_threads() {
        let (program, addr) = test_program();
        let shared: Arc<dyn Program> = Arc::new(program);
        let workers: Vec<_> = (0..4)
            .map(|i| {
                let program = Arc::clone(&shared);
                let addr = addr.clone();
                std::thread::spawn(move || {
                    program
                        .get_symbol_table()
                        .unwrap()
                        .create_label(&addr, &format!("label_{i}"), SourceType::UserDefined)
                        .unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(shared.get_symbol_table().unwrap().get_symbols(&addr).unwrap().len(), 4);
    }

    #[test]
    fn add_ext_function_reuses_a_name_in_a_library_and_numbers_locations_in_creation_order() {
        let (program, _) = test_program();
        let (puts_loc, puts) = program.add_ext_function(None, "puts", SourceType::Imported).unwrap();
        let (sin_loc, sin) = program.add_ext_function(Some("libm.so.6"), "sin", SourceType::Imported).unwrap();
        let (exit_loc, exit) = program.add_ext_function(None, "exit", SourceType::Imported).unwrap();
        // the same name in the same library is the same location and function
        assert_eq!(program.add_ext_function(None, "puts", SourceType::UserDefined).unwrap(), (puts_loc, puts));
        // the same name in another library is another
        let (other_loc, other) = program.add_ext_function(Some("libm.so.6"), "puts", SourceType::Imported).unwrap();
        assert!(other_loc != puts_loc && other != puts);

        let externals = program.get_external_store();
        let externals = externals.read().unwrap();
        let ext_addrs: Vec<u32> =
            [puts_loc, sin_loc, exit_loc, other_loc].iter().map(|l| externals.location(*l).unwrap().ext_addr()).collect();
        assert_eq!(ext_addrs, vec![1, 2, 3, 4]);
        assert_eq!(externals.library_names(), vec!["<EXTERNAL>", "libm.so.6"]);
        assert_eq!(externals.location(sin_loc).unwrap().function(), Some(sin));

        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        assert_eq!(functions.function_name(exit, &symbols, &externals).as_deref(), Some("exit"));
        assert_eq!(functions.function(puts).unwrap().entry().to_string(), "EXTERNAL:0x1");
        assert_eq!(functions.function_count(), 4);
        assert_eq!(functions.functions().count(), 0, "memory iteration does not yield externals");
        assert_eq!(functions.external_functions().count(), 4);
    }

    #[test]
    fn add_ext_function_gives_a_function_to_a_location_that_lacked_one() {
        let (program, _) = test_program();
        let (loc, _) = {
            let factory = program.language.get_address_factory();
            program
                .externals
                .write()
                .unwrap()
                .add_location(None, Some("later"), None, SourceType::Imported, &*factory)
                .unwrap()
        };
        let (again, function) = program.add_ext_function(None, "later", SourceType::Imported).unwrap();
        assert_eq!(again, loc);
        assert_eq!(program.get_function_store().read().unwrap().external_functions().count(), 1);
        assert_eq!(program.get_external_store().read().unwrap().location(loc).unwrap().function(), Some(function));
    }

    #[test]
    fn add_ext_function_rejects_blank_and_invalid_names() {
        let (program, _) = test_program();
        let blank = program.add_ext_function(None, " ", SourceType::Imported).unwrap_err();
        assert_eq!(blank.to_string(), "Either an external label or address is required");
        let invalid = program.add_ext_function(None, "a b", SourceType::Imported).unwrap_err();
        assert_eq!(invalid.to_string(), "Symbol name contains invalid characters: a b");
        assert_eq!(program.get_function_store().read().unwrap().function_count(), 0);
    }

    #[test]
    fn a_thunk_chain_ends_at_an_external_function_and_no_return_follows_it() {
        let (program, addr) = test_program();
        let (_, exit) = program.add_ext_function(None, "exit", SourceType::Imported).unwrap();
        let at = |offset: i64| Address::new(addr.space().clone(), offset);
        let body = |offset: i64| crate::program::model::address::AddressSet::from_address(at(offset));
        let slot = program.create_thunk_function("", &at(0x2000), &body(0x2000), exit, SourceType::Default).unwrap();
        let plt = program.create_thunk_function("", &at(0x1000), &body(0x1000), slot, SourceType::Default).unwrap();
        let functions = program.get_function_store();
        assert!(!functions.read().unwrap().has_no_return(plt));
        assert!(functions.write().unwrap().set_no_return(exit, true));
        assert!(functions.read().unwrap().has_no_return(plt) && functions.read().unwrap().has_no_return(slot));
        let externals = program.get_external_store();
        let symbols = program.get_symbol_table();
        let name = functions
            .read()
            .unwrap()
            .function_name(plt, &symbols.read().unwrap(), &externals.read().unwrap());
        assert_eq!(name.as_deref(), Some("exit"));
    }

    #[test]
    fn set_external_path_goes_to_the_external_store() {
        let (program, _) = test_program();
        program.set_external_path("libc.so.6", Some("/lib/libc"), false).unwrap();
        assert_eq!(program.get_external_store().read().unwrap().library_path("libc.so.6"), Some("/lib/libc"));
        let err = program.set_external_path("libc.so.6", Some("lib"), false).unwrap_err();
        assert_eq!(err.to_string(), "Absolute path must begin with '/'");
    }

    #[test]
    fn external_block_addresses_are_those_of_the_block_named_external() {
        let (program, addr) = test_program();
        let space = addr.space().clone();
        let at = |offset: i64| Address::new(space.clone(), offset);
        {
            let as_program: &dyn Program = &program;
            let mut memory = as_program.get_memory_mut().expect("memory");
            memory.create_uninitialized_block(EXTERNAL_BLOCK_NAME, &at(0x8000), 0x10, false).unwrap();
            memory.create_uninitialized_block(".bss", &at(0x9000), 0x10, false).unwrap();
        }
        assert!(program.is_external_block_address(&at(0x8000)));
        assert!(program.is_external_block_address(&at(0x800f)));
        assert!(!program.is_external_block_address(&at(0x8010)));
        assert!(!program.is_external_block_address(&at(0x9000)), "another block");
        assert!(!program.is_external_block_address(&at(0x100)), "no block");
    }

    #[test]
    fn a_class_structure_is_found_or_made_in_the_category_of_its_namespace() {
        use crate::program::model::data::function_definition_value::{CompositeValue, NamedTypeDefinition, SignatureDataType};
        let empty = || NamedTypeDefinition::Structure(CompositeValue { length: 0, alignment: 1, components: Vec::new() });
        let (program, _) = test_program();
        let names = |parts: &[&str]| parts.iter().map(|part| part.to_string()).collect::<Vec<_>>();
        // no type of the name: an empty structure is made in the category of the class's parent
        // namespace, the root for a class of the global namespace
        assert_eq!(program.find_or_create_class_structure(&[], "Fresh").as_deref(), Some("/"));
        assert!(matches!(program.named_type_definitions().get("/", "Fresh"), Some(NamedTypeDefinition::Structure(v)) if v.length == 0));
        assert_eq!(program.find_or_create_class_structure(&names(&["ns", "inner"]), "Made").as_deref(), Some("/ns/inner"));
        assert!(program.named_type_definitions().contains("/ns/inner", "Made"));
        // a second ask finds the structure instead of making another
        assert_eq!(program.find_or_create_class_structure(&names(&["ns", "inner"]), "Made").as_deref(), Some("/ns/inner"));
        assert_eq!(program.named_type_definitions().find_data_types("Made").len(), 1);

        // a structure the demangler put in `/Demangler/<namespace>` is the class's structure
        program.set_named_type_definition("/Demangler/geo", "Shape", empty());
        assert_eq!(program.find_or_create_class_structure(&names(&["geo"]), "Shape").as_deref(), Some("/Demangler/geo"));
        assert_eq!(program.named_type_definitions().find_data_types("Shape").len(), 1);
        // one in an unrelated category is not
        program.set_named_type_definition("/elsewhere", "Poly", empty());
        assert_eq!(program.find_or_create_class_structure(&names(&["geo"]), "Poly").as_deref(), Some("/geo"));
        assert_eq!(program.named_type_definitions().find_data_types("Poly").len(), 2);

        // a type of the name that is not a structure in the parent's category sends the structure
        // to the category of the class itself; when that is taken as well there is none
        let typedef = NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("int".into()), length: 4 };
        program.set_named_type_definition("/", "Word", typedef.clone());
        assert_eq!(program.find_or_create_class_structure(&[], "Word").as_deref(), Some("/Word"));
        assert_eq!(program.named_type_definitions().get("/", "Word"), Some(&typedef));
        program.set_named_type_definition("/k", "Both", typedef.clone());
        program.set_named_type_definition("/k/Both", "Both", typedef.clone());
        assert_eq!(program.find_or_create_class_structure(&names(&["k"]), "Both"), None);
    }
}


/// The named composites, enums and typedefs that `data_type` is or is made of: through the
/// components of a structure or union, the element of an array, the target of a pointer and the
/// base of a typedef (what `DataTypeManager.resolve` copies together with a type). A type already
/// in `found` is not walked again, so a structure that points to itself ends the walk.
fn collect_named_types(data_type: &Arc<dyn DataType>, found: &mut Vec<(String, String, Arc<dyn DataType>)>) {
    let dt: &dyn DataType = &**data_type;
    if dt.is_structure() || dt.is_union() || dt.as_enum().is_some() || dt.is_typedef() {
        let name = dt.get_name();
        let category = dt.get_category_path().get_path();
        if found.iter().any(|(c, n, _)| *c == category && *n == name) {
            return;
        }
        found.push((category, name, data_type.clone()));
    }
    if let Some(td) = dt.as_typedef() {
        collect_named_types(&Arc::from(td.get_data_type()), found);
    } else if let Some(c) = dt.as_composite() {
        for comp in c.get_defined_components() {
            collect_named_types(&Arc::from(comp.get_data_type()), found);
        }
    } else if let Some(a) = dt.as_array() {
        collect_named_types(&Arc::from(a.get_data_type()), found);
    } else if let Some(p) = dt.as_pointer() {
        if let Some(target) = p.get_data_type() {
            collect_named_types(&Arc::from(target), found);
        }
    }
}
