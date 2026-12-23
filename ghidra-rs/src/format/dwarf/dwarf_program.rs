//! Port of `ghidra.app.util.bin.format.dwarf.DWARFProgram`: a Ghidra program together with the
//! DWARF specific reference data the [data type](super::dwarf_data_type_importer) and
//! [function](super::dwarf_function_importer) importers use, and some helper functions.
//!
//! # Rust shape
//!
//! * The struct implements the [`DWARFProgram`](crate::format::seam_stubs::DWARFProgram) trait the
//!   already-ported DWARF classes read their program through (they sit on a dependency cycle
//!   with it).
//! * Java's `DWARFProgram` holds the Ghidra `Program`; importers here take the `ProgramDB` as an
//!   argument, and this holds the few facts about it that its answers need (the language, the
//!   memory, the compiler spec's stack direction), read when it is created.
//! * It is created as an [`Arc`] (the container it owns keeps a `Weak` handle back to it) and
//!   is [`init`](DWARFProgram::init)ialized before use, as in Java.
//!
//! # Not ported
//!
//! * `isDWARF`'s external debug file test and Mach-O `.dSYM` test, and `hasDWARFData`: only a
//!   program with the DWARF sections itself is recognized. The section provider is the plain
//!   [`BaseSectionProvider`](crate::format::dwarf::sectionprovider::base_section_provider::BaseSectionProvider),
//!   so compressed sections (`.zdebug_*`, `SHF_COMPRESSED`) are not understood.
//! * The program base address fixup (`setProgramBaseAddressFixup`, which `DIEContainer.init` sets
//!   from the ELF original image base) is worked out in [`DWARFProgram::new`] from the program and
//!   applied by [`DWARFProgram::init`]; the "has relocations" test looks at the program's
//!   `.debug_info`/`.debug_ranges` memory blocks only (the file-bytes provider has no relocations).
//! * `getFunctionFixups` (a `ClassSearcher` scan): the fixups are the fixed list in
//!   [`funcfixup`](super::funcfixup).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::format::dwarf::attribs::dwarf_attribute_id::DWARFAttributeId;
use crate::format::dwarf::die_aggregate::DIEAggregate;
use crate::format::dwarf::die_container::{DIEContainer, DwarfSections, IndexError};
use crate::format::dwarf::dwarf_data_type_manager::DWARFDataTypeManager;
use crate::format::dwarf::dwarf_encoding::DWARFEncoding;
use crate::format::dwarf::dwarf_import_options::DWARFImportOptions;
use crate::format::dwarf::dwarf_import_summary::DWARFImportSummary;
use crate::format::dwarf::dwarf_name::DWARFName;
use crate::format::dwarf::dwarf_range::DWARFRange;
use crate::format::dwarf::dwarf_register_mappings::DWARFRegisterMappings;
use crate::format::dwarf::dwarf_register_mappings_manager::{get_mapping_for_lang, has_dwarf_register_mapping};
use crate::format::dwarf::dwarf_source_language::DWARFSourceLanguage;
use crate::format::dwarf::dwarf_tag::DWARFTag;
use crate::format::dwarf::dwarf_util;
use crate::format::dwarf::sectionprovider::base_section_provider::BaseSectionProvider;
use crate::format::dwarf::sectionprovider::dwarf_section_id::MINIMAL_DWARF_SECTIONS;
use crate::format::dwarf::sectionprovider::dwarf_section_provider::DWARFSectionProvider;
use crate::format::dwarf::sectionprovider::file_bytes_section_provider::FileBytesSectionProvider;
use crate::format::dwarf::string_table::StringTableCharset;
use crate::format::golang::rtti::go_symbol_name::GoSymbolName;
use crate::format::seam_stubs::{DIEContainer as DIEContainerApi, DWARFProgram as DWARFProgramApi};
use crate::program::database::mem::memory_map_db::MemoryMapDB;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSpace, AddressSpaceType};
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::lang::language::Language;
use crate::program::model::lang::CompilerSpec;
use crate::program::model::listing::Program;
use crate::program::model::symbol::MAX_SYMBOL_NAME_LENGTH;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `DWARFProgram.DWARF_ROOT_NAME`.
pub const DWARF_ROOT_NAME: &str = "DWARF";
/// `DWARFProgram.DWARF_BOOKMARK_CAT`.
pub const DWARF_BOOKMARK_CAT: &str = "DWARF";

const NAME_HASH_REPLACEMENT_SIZE: usize = 8 + 2 + 2;
const ELLIPSES_STR: &str = "...";

/// `DWARFProgram.DWARF_ROOT_CATPATH`.
pub fn dwarf_root_cat_path() -> CategoryPath {
    ROOT.extend(&[DWARF_ROOT_NAME])
}

/// `DWARFProgram.UNCAT_CATPATH`.
pub fn uncat_cat_path() -> CategoryPath {
    dwarf_root_cat_path().extend(&["_UNCATEGORIZED_"])
}

/// Java's `String.hashCode()`, which the shortened names embed.
fn java_string_hash(s: &str) -> i32 {
    let mut hash: i32 = 0;
    for unit in s.encode_utf16() {
        hash = hash.wrapping_mul(31).wrapping_add(unit as i32);
    }
    hash
}

/// Why initializing a [`DWARFProgram`] failed.
#[derive(Debug)]
pub enum InitError {
    /// The monitor was cancelled.
    Cancelled(CancelledException),
    /// The DWARF data could not be read or is invalid.
    Dwarf(io::Error),
}

impl From<io::Error> for InitError {
    fn from(error: io::Error) -> Self {
        InitError::Dwarf(error)
    }
}

impl From<IndexError> for InitError {
    fn from(error: IndexError) -> Self {
        match error {
            IndexError::Cancelled(c) => InitError::Cancelled(c),
            IndexError::Dwarf(e) => InitError::Dwarf(e),
        }
    }
}

impl std::fmt::Display for InitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InitError::Cancelled(_) => f.write_str("cancelled"),
            InitError::Dwarf(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for InitError {}

/// A Ghidra program with its DWARF reference data. See the module docs.
pub struct DWARFProgram {
    language: Arc<dyn Language>,
    memory: Arc<RwLock<MemoryMapDB>>,
    root_dni: Arc<DWARFName>,
    uncat_data_type_root: Arc<DWARFName>,
    import_options: DWARFImportOptions,
    import_summary: DWARFImportSummary,
    section_provider: Mutex<Option<Box<dyn DWARFSectionProvider>>>,
    program_base_address_fixup: AtomicI64,
    /// What `DIEContainer.init` sets the fixup to: the image base minus the ELF original image base, unless the
    /// DWARF sections carry relocations the loader already applied.
    initial_base_address_fixup: i64,
    addr0_is_tombstone: AtomicBool,
    little_endian: bool,
    default_int_size: i32,
    stack_space: Arc<AddressSpace>,
    stack_grows_negative: bool,
    register_mappings: Option<Arc<DWARFRegisterMappings>>,
    dni_cache: Mutex<HashMap<u64, Arc<DWARFName>>>,
    dwarf_dtm: DWARFDataTypeManager,
    die_container: Arc<DIEContainer>,
}

impl DWARFProgram {
    /// Returns true if the program probably has DWARF information: it is an ELF or PE program with
    /// (at least) the `.debug_info` and `.debug_abbrev` sections (`isDWARF`).
    pub fn is_dwarf(program: &ProgramDB) -> bool {
        use crate::app::util::opinion::elf_loader::ELF_NAME;
        let format = Program::get_executable_format(program);
        // `PeLoader.PE_NAME`
        const PE_NAME: &str = "Portable Executable (PE)";
        if format != ELF_NAME && format != PE_NAME {
            return false;
        }
        Self::has_expected_dwarf_sections(program)
    }

    fn has_expected_dwarf_sections(program: &ProgramDB) -> bool {
        Self::create_section_provider_for(program, &crate::util::task::DummyMonitor).is_some()
    }

    /// `DWARFSectionProviderFactory.createSectionProviderFor(Program, TaskMonitor)`, for the
    /// providers that exist: the program's DWARF sections as memory blocks
    /// ([`BaseSectionProvider`]), or else, for a program whose loader did not make blocks of its
    /// non-loaded sections, those in its original file bytes
    /// ([`FileBytesSectionProvider`]). `None` if the program has neither.
    pub fn create_section_provider_for(program: &ProgramDB, monitor: &dyn TaskMonitor) -> Option<Box<dyn DWARFSectionProvider>> {
        let base = BaseSectionProvider::create_section_provider_for(Arc::new(program.shared_handle()), monitor);
        if base.has_section(&MINIMAL_DWARF_SECTIONS) {
            return Some(Box::new(base));
        }
        FileBytesSectionProvider::create_section_provider_for(program)
            .filter(|provider| provider.has_section(&MINIMAL_DWARF_SECTIONS))
            .map(|provider| Box::new(provider) as Box<dyn DWARFSectionProvider>)
    }

    /// `DWARFProgram(Program, DWARFImportOptions, DWARFSectionProvider)`.
    ///
    /// # Errors
    /// An error if the language's DWARF register mapping file is invalid.
    pub fn new(
        program: &ProgramDB,
        import_options: DWARFImportOptions,
        section_provider: Box<dyn DWARFSectionProvider>,
    ) -> io::Result<Arc<DWARFProgram>> {
        let language: Arc<dyn Language> = program.get_language().clone();
        let default_int_size = language.get_default_space().pointer_size();
        let spec = program.basic_compiler_spec();
        let stack_grows_negative = spec.as_ref().is_none_or(|spec| spec.stack_grows_negative());
        let data_organization = spec.as_ref().map(|spec| spec.get_data_organization());
        let charset = if import_options.get_charset("UTF-8").eq_ignore_ascii_case("US-ASCII") {
            StringTableCharset::Ascii
        } else {
            StringTableCharset::Utf8
        };
        let register_mappings = if has_dwarf_register_mapping(language.as_ref())? {
            Some(get_mapping_for_lang(language.as_ref())?)
        } else {
            None
        };
        let little_endian = !language.is_big_endian();
        let pointer_bits = default_int_size * 8;
        let stack_space = AddressSpace::new("stack", pointer_bits, 1, AddressSpaceType::Stack, 0);
        let dwarf_dtm = DWARFDataTypeManager::new(data_organization.as_deref(), default_int_size, !little_endian);

        Ok(Arc::new_cyclic(|weak: &Weak<DWARFProgram>| DWARFProgram {
            language,
            memory: program.get_memory(),
            root_dni: DWARFName::create_root(dwarf_root_cat_path()),
            uncat_data_type_root: DWARFName::create_root(uncat_cat_path()),
            import_options,
            import_summary: DWARFImportSummary::new(),
            section_provider: Mutex::new(Some(section_provider)),
            program_base_address_fixup: AtomicI64::new(0),
            initial_base_address_fixup: Self::compute_base_address_fixup(program),
            addr0_is_tombstone: AtomicBool::new(false),
            little_endian,
            default_int_size,
            stack_space,
            stack_grows_negative,
            register_mappings,
            dni_cache: Mutex::new(HashMap::new()),
            dwarf_dtm,
            die_container: DIEContainer::new(weak.clone(), little_endian, default_int_size, charset),
        }))
    }

    /// The tail of `DIEContainer.init`: with no relocations in `.debug_info`/`.debug_ranges` (the loader already
    /// applied those), a program whose image base is not the ELF original image base gets
    /// `imageBase - originalImageBase` added to the static addresses found in DWARF (a shared library or PIE loaded
    /// at a base other than the one it was linked for).
    fn compute_base_address_fixup(program: &ProgramDB) -> i64 {
        use crate::app::util::opinion::elf_loader::ELF_ORIGINAL_IMAGE_BASE_PROPERTY;
        let base = BaseSectionProvider::new(Arc::new(program.shared_handle()));
        let relocations = program.get_relocation_store();
        let relocations = relocations.read().unwrap_or_else(|p| p.into_inner());
        let has_relocations = [".debug_info", ".debug_ranges"].iter().any(|name| {
            base.get_section(name).is_some_and(|block| relocations.has_relocation_in_range(&block.get_start(), &block.get_end()))
        });
        if has_relocations {
            return 0;
        }
        let image_base = Program::get_image_base(program).map_or(0, |a| a.offset());
        // `ElfLoader.getElfOriginalImageBase(Program)`, read from the program info the ELF builder wrote
        let original_image_base = program
            .get_program_info(ELF_ORIGINAL_IMAGE_BASE_PROPERTY)
            .and_then(|oib| crate::util::seam_stubs::NumericUtilities::parse_hex_long(&oib).ok());
        match original_image_base {
            Some(oib) if oib != image_base => image_base.wrapping_sub(oib),
            _ => 0,
        }
    }

    /// `init(TaskMonitor)`: reads and indexes the available DWARF information.
    ///
    /// # Errors
    /// [`InitError::Cancelled`] if cancelled, otherwise bad or invalid DWARF information.
    pub fn init(self: &Arc<Self>, monitor: &dyn TaskMonitor) -> Result<(), InitError> {
        let sections = {
            let guard = self.section_provider.lock().unwrap_or_else(|p| p.into_inner());
            let provider = guard
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DWARFProgram is closed"))?;
            DwarfSections::read_from(provider.as_ref(), monitor)?
        };
        self.die_container.init(sections)?;
        self.set_program_base_address_fixup(self.initial_base_address_fixup);
        self.die_container.index_data(monitor)?;
        Ok(())
    }

    /// `close()`: closes the section provider and drops what caches can be dropped (the indexed
    /// DIEs live as long as the program: see [`DIEContainer`]'s docs).
    pub fn close(&self) -> io::Result<()> {
        if let Some(mut provider) = self.section_provider.lock().unwrap_or_else(|p| p.into_inner()).take() {
            provider.close()?;
        }
        self.die_container.close();
        self.dni_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        Ok(())
    }

    /// `getDIEContainer()`.
    pub fn get_die_container(&self) -> &Arc<DIEContainer> {
        &self.die_container
    }

    /// `getImportOptions()`.
    pub fn get_import_options(&self) -> &DWARFImportOptions {
        &self.import_options
    }

    /// `getImportSummary()`.
    pub fn get_import_summary(&self) -> &DWARFImportSummary {
        &self.import_summary
    }

    /// `getDwarfDTM()`.
    pub fn get_dwarf_dtm(&self) -> &DWARFDataTypeManager {
        &self.dwarf_dtm
    }

    /// `isBigEndian()`.
    pub fn is_big_endian(&self) -> bool {
        !self.little_endian
    }

    /// `isLittleEndian()`.
    pub fn is_little_endian(&self) -> bool {
        self.little_endian
    }

    /// `getRegisterMappings()`: `None` when the language has no DWARF register mapping file.
    pub fn get_register_mappings(&self) -> Option<&Arc<DWARFRegisterMappings>> {
        self.register_mappings.as_ref()
    }

    /// `getRootDNI()`.
    pub fn get_root_dni(&self) -> &Arc<DWARFName> {
        &self.root_dni
    }

    /// `getUncategorizedRootDNI()`.
    pub fn get_uncategorized_root_dni(&self) -> &Arc<DWARFName> {
        &self.uncat_data_type_root
    }

    /// `getStackSpace()`.
    pub fn get_stack_space(&self) -> &Arc<AddressSpace> {
        &self.stack_space
    }

    /// `getProgramBaseAddressFixup()`: a value to add to the static addresses found in DWARF to
    /// make them agree with the imported program.
    pub fn get_program_base_address_fixup(&self) -> i64 {
        self.program_base_address_fixup.load(Ordering::Relaxed)
    }

    /// `setProgramBaseAddressFixup(long)`: also works out whether address 0 is a tombstone.
    pub fn set_program_base_address_fixup(&self, fixup: i64) {
        self.program_base_address_fixup.store(fixup, Ordering::Relaxed);
        let zero = self.get_code_address(0);
        self.addr0_is_tombstone.store(!self.is_executable(&zero), Ordering::Relaxed);
    }

    fn is_executable(&self, address: &Address) -> bool {
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        memory
            .get_block(address)
            .is_some_and(|block| block.read().unwrap_or_else(|p| p.into_inner()).is_execute())
    }

    /// Whether `address` is in an executable memory block (`getMemory().getExecuteSet()
    /// .contains(address)`).
    pub fn is_executable_address(&self, address: &Address) -> bool {
        self.is_executable(address)
    }

    /// `getAddressRange(DWARFRange, boolean)`: the Ghidra address range (inclusive end) of a DWARF
    /// range (exclusive end).
    pub fn get_address_range(&self, range: &DWARFRange) -> (Address, Address) {
        let fixup = self.get_program_base_address_fixup();
        let space = self.language.get_default_space();
        let start = space.address((range.from() as i64).wrapping_add(fixup));
        let end = space.address((range.to() as i64).wrapping_sub(1).wrapping_add(fixup));
        (start, end)
    }

    /// `getCodeAddress(long)`.
    pub fn get_code_address(&self, offset: i64) -> Address {
        self.language.get_default_space().address(offset.wrapping_add(self.get_program_base_address_fixup()))
    }

    /// `getDataAddress(long)`.
    pub fn get_data_address(&self, offset: i64) -> Address {
        self.language.get_default_space().address(offset.wrapping_add(self.get_program_base_address_fixup()))
    }

    /// `isZeroDataAddress(Address)`.
    pub fn is_zero_data_address(&self, addr: &Address) -> bool {
        self.get_data_address(0) == *addr
    }

    /// `isAddr0Tombstone()`.
    pub fn is_addr0_tombstone(&self) -> bool {
        self.addr0_is_tombstone.load(Ordering::Relaxed)
    }

    /// `stackGrowsNegative()`.
    pub fn stack_grows_negative(&self) -> bool {
        self.stack_grows_negative
    }

    /// `getDefaultIntSize()`: the program's default pointer size.
    pub fn get_default_int_size(&self) -> i32 {
        self.default_int_size
    }

    /// `getEntryName(DIEAggregate)`: the `DW_AT_name`, falling back to the linkage name.
    pub fn get_entry_name(&self, diea: &DIEAggregate<'_>) -> Option<String> {
        diea.get_string(DWARFAttributeId::DwAtName).or_else(|| {
            diea.get_string(DWARFAttributeId::DwAtLinkageName)
                .or_else(|| diea.get_string(DWARFAttributeId::DwAtMipsLinkageName))
        })
    }

    /// `getName(DIEAggregate)`: the naming information for an aggregate, never absent.
    pub fn get_name(&self, diea: &DIEAggregate<'_>) -> Arc<DWARFName> {
        if let Some(dni) = self.lookup_dni_by_offset(diea.get_offset()) {
            return dni;
        }
        let dni = self.get_dwarf_name(diea, &self.uncat_data_type_root);
        self.cache_dni_by_offset(diea.get_offset(), Arc::clone(&dni));
        dni
    }

    fn lookup_dni_by_offset(&self, offset: u64) -> Option<Arc<DWARFName>> {
        self.dni_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&offset).cloned()
    }

    fn cache_dni_by_offset(&self, offset: u64, dni: Arc<DWARFName>) {
        self.dni_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(offset, dni);
    }

    fn is_anon_dwarf_name(name: Option<&str>) -> bool {
        name.is_none_or(|n| n.starts_with("._") || n.starts_with("<anonymous"))
    }

    /// `getDWARFName(DIEAggregate, DWARFName)`: the name of a DWARF entry, always present for the
    /// entry passed in, but only meaningful for [named types](DWARFTag::is_named_type).
    fn get_dwarf_name(&self, diea: &DIEAggregate<'_>, local_root_dni: &Arc<DWARFName>) -> Arc<DWARFName> {
        let mut parent_dni = Arc::clone(local_root_dni);

        let decl_parent = diea.get_decl_parent();
        if let Some(decl_parent) = &decl_parent {
            if decl_parent.get_tag() != Some(DWARFTag::DwTagCompileUnit) {
                parent_dni = match self.lookup_dni_by_offset(decl_parent.get_offset()) {
                    Some(dni) => dni,
                    None => {
                        let dni = self.get_dwarf_name(decl_parent, local_root_dni);
                        self.cache_dni_by_offset(decl_parent.get_offset(), Arc::clone(&dni));
                        dni
                    }
                };
            }
        }

        let tag = diea.get_tag().unwrap_or(DWARFTag::DwTagUnknown);
        let mut name = self.get_entry_name(diea);

        // Mangled names can occur in linkage attributes or in the regular name attribute.
        if let Some(n) = &name {
            // compiler generated "_GLOBAL_" names tend to conflict with existing names, so they
            // are not demangled
            if n.contains("_Z") && !n.starts_with("_GLOBAL_") {
                let mut nestings = Self::ensure_safe_name_lengths(dwarf_util::parse_mangled_nestings(n));
                if !nestings.is_empty() {
                    name = nestings.pop();
                    if Arc::ptr_eq(&parent_dni, local_root_dni) && !nestings.is_empty() {
                        parent_dni = DWARFName::from_list(local_root_dni, &nestings);
                    }
                }
            }
        }

        // If namespace info got squashed due to compiler/linker flags, try to dig it up from the
        // mangled linkage info that might be present in our children.
        if **local_root_dni == *parent_dni {
            let mut nestings = dwarf_util::find_linkage_name_in_children(diea.get_head_fragment());
            if !nestings.is_empty() {
                nestings.pop();
                parent_dni = DWARFName::from_list(local_root_dni, &nestings);
            }
        }

        if name.is_none() {
            // check to see if there is a single inbound typedef that we can steal its name.
            let referers = self.die_container.get_type_referers(diea, DWARFTag::DwTagTypedef);
            if referers.len() == 1 {
                return self.get_dwarf_name(&referers[0], local_root_dni);
            }
        }

        if name.is_none() && tag.is_structure_type() {
            let fingerprint = dwarf_util::get_struct_layout_fingerprint(diea);

            // check to see if there are struct member defs that ref this anon type and build a
            // name using the field names
            let referring_members = self.die_container.get_type_referers(diea, DWARFTag::DwTagMember);
            let mut referring_member_names = self.get_referring_member_field_names(&referring_members);
            if !referring_member_names.is_empty() {
                // this re-homes this anon struct def from the root of the compunit to the
                // structure that is using this anon struct def.
                if let Some(member_parent) = referring_members[0].get_parent() {
                    parent_dni = self.get_name(&member_parent);
                }
                referring_member_names = format!("_for_{referring_member_names}");
            }
            let anon_name = format!("anon_{}_{}{}", tag.get_container_type_name(), fingerprint, referring_member_names);
            return parent_dni.create_child(None, &anon_name, tag.get_symbol_type());
        }

        let mut is_anon = false;
        if name.is_none() {
            match tag {
                DWARFTag::DwTagBaseType => {
                    name = Some(self.get_anon_base_type_name(diea));
                    is_anon = true;
                }
                DWARFTag::DwTagEnumerationType => {
                    name = Some(Self::get_anon_enum_name(diea));
                    is_anon = true;
                }
                DWARFTag::DwTagSubroutineType => {
                    // unnamed subroutines (C func ptrs)
                    name = Some("anon_subr".to_string());
                    is_anon = true;
                }
                DWARFTag::DwTagLexicalBlock => {
                    name = Some(format!("lexical_block{}", self.get_lexical_block_name_worker(diea.get_head_fragment())));
                }
                DWARFTag::DwTagFormalParameter => {
                    let position = DIEContainerApi::get_position_in_parent(
                        self.die_container.as_ref(),
                        diea.get_head_fragment(),
                        &|t| t == Some(DWARFTag::DwTagFormalParameter),
                    );
                    name = Some(format!("param_{position}"));
                    is_anon = true;
                }
                DWARFTag::DwTagSubprogram | DWARFTag::DwTagInlinedSubroutine => {
                    let artificial_member = decl_parent.as_ref().is_some_and(|p| {
                        p.get_tag().is_some_and(|t| t.is_structure_type())
                    }) && diea.get_bool(DWARFAttributeId::DwAtArtificial, false);
                    if artificial_member {
                        name = Some(parent_dni.get_name());
                    } else {
                        name = Some("anon_func".to_string());
                        is_anon = true;
                    }
                }
                _ => {
                    if decl_parent.as_ref().is_some_and(|p| p.get_tag().is_some_and(|t| t.is_name_space_container())) {
                        name = dwarf_util::get_anon_name_for_me_from_parent_context2(diea);
                    }
                }
            }
        }

        // Name was not found
        if Self::is_anon_dwarf_name(name.as_deref()) {
            name = Some(Self::create_anon_name(&format!("anon_{}", tag.get_container_type_name()), diea));
            is_anon = true;
        }
        let name = name.unwrap_or_default();

        let orig_name = (!is_anon).then(|| name.clone());
        let mut working_name = Self::ensure_safe_name_length(&name);
        working_name = GoSymbolName::fix_golang_special_symbolname_chars(&working_name);

        if diea.get_compilation_unit().get_language() == DWARFSourceLanguage::Rust.value() as i32
            && working_name.starts_with("{impl#")
        {
            // if matches a Rust {impl#NN} name, skip it and re-use the parent name
            return parent_dni;
        }

        parent_dni.create_child(orig_name.as_deref(), &working_name, tag.get_symbol_type())
    }

    fn get_anon_base_type_name(&self, diea: &DIEAggregate<'_>) -> String {
        match diea.parse_int(DWARFAttributeId::DwAtByteSize, 0) {
            Ok(dwarf_size) => {
                let dwarf_encoding = diea.get_unsigned_long(DWARFAttributeId::DwAtEncoding, -1);
                format!("anon_basetype_{}_{dwarf_size}", DWARFEncoding::get_type_name(dwarf_encoding as u32))
            }
            Err(_) => Self::create_anon_name("anon_basetype_unknown", diea),
        }
    }

    fn get_anon_enum_name(diea: &DIEAggregate<'_>) -> String {
        let enum_size = diea.get_unsigned_long(DWARFAttributeId::DwAtByteSize, 1).max(1);
        format!("anon_enum_{}", enum_size * 8)
    }

    fn create_anon_name(base_name: &str, diea: &DIEAggregate<'_>) -> String {
        format!("{base_name}.dwarf_{:x}", diea.get_offset())
    }

    fn get_lexical_block_name_worker(&self, die: &crate::format::dwarf::debug_info_entry::DebugInfoEntry) -> String {
        let is_lexical_block_tag = |t: Option<DWARFTag>| {
            matches!(t, Some(DWARFTag::DwTagLexicalBlock) | Some(DWARFTag::DwTagInlinedSubroutine))
        };
        if is_lexical_block_tag(die.get_tag()) {
            let parent = die.get_parent();
            let parent_part = parent.map(|p| self.get_lexical_block_name_worker(p)).unwrap_or_default();
            let position = DIEContainerApi::get_position_in_parent(self.die_container.as_ref(), die, &is_lexical_block_tag);
            return format!("{parent_part}_{position}");
        }
        String::new()
    }

    fn get_referring_member_field_names(&self, referring_members: &[DIEAggregate<'_>]) -> String {
        if referring_members.is_empty() {
            return String::new();
        }
        let common_parent = referring_members[0].get_parent();
        let mut result = String::new();
        for referring_member in referring_members {
            let parent = referring_member.get_parent();
            if common_parent.as_ref().map(|p| p.get_offset()) != parent.as_ref().map(|p| p.get_offset()) {
                // if there is an inbound referring link that isn't from the same parent, abort
                return String::new();
            }
            let member_name = match referring_member.get_name() {
                Some(name) => name,
                None => {
                    let position_in_parent = DIEContainerApi::get_position_in_parent(
                        self.die_container.as_ref(),
                        referring_member.get_head_fragment(),
                        &|_| true,
                    );
                    if position_in_parent == -1 {
                        continue;
                    }
                    let parent_dni = common_parent.as_ref().map(|p| self.get_name(p));
                    format!("{}_{}", parent_dni.map(|d| d.get_name()).unwrap_or_default(), position_in_parent)
                }
            };
            if !result.is_empty() {
                result.push('_');
            }
            result.push_str(&member_name);
        }
        result
    }

    /// Transforms a name with a C++ template-like syntax into a hopefully shorter version that
    /// uses a fixed-length hash of the original: `blah<foo, bar>` becomes `blah<$12345678$>`.
    fn abbrev_template_name(s: &str) -> String {
        let start_bracket = s.find('<');
        let end_bracket = s.rfind('>');
        if let (Some(start), Some(end)) = (start_bracket, end_bracket) {
            if start + NAME_HASH_REPLACEMENT_SIZE < end {
                let template_params = &s[start..end];
                return format!(
                    "{}${:x}${}",
                    &s[..start + 1],
                    java_string_hash(template_params) as u32,
                    &s[end..]
                );
            }
        }
        s.to_string()
    }

    fn ensure_safe_name_length(s: &str) -> String {
        if s.chars().count() <= MAX_SYMBOL_NAME_LENGTH {
            return s.to_string();
        }
        let s = Self::abbrev_template_name(s);
        if s.chars().count() <= MAX_SYMBOL_NAME_LENGTH {
            return s;
        }
        let prefix_keep_length = MAX_SYMBOL_NAME_LENGTH - ELLIPSES_STR.len() - NAME_HASH_REPLACEMENT_SIZE;
        let prefix: String = s.chars().take(prefix_keep_length).collect();
        format!("{prefix}{ELLIPSES_STR}${:x}$", java_string_hash(&s) as u32)
    }

    fn ensure_safe_name_lengths(strs: Vec<String>) -> Vec<String> {
        strs.iter().map(|s| Self::ensure_safe_name_length(s)).collect()
    }

    /// `logWarningAt(Address, String, String)`: a warning bookmark when the options say to use
    /// bookmarks, otherwise a log message.
    pub fn log_warning_at(&self, program: &ProgramDB, addr: &Address, addr_name: &str, msg: &str) {
        use crate::util::msg::Msg;
        if self.import_options.use_bookmarks {
            let bookmarks = program.get_bookmark_store();
            let mut bookmarks = bookmarks.write().unwrap_or_else(|p| p.into_inner());
            let existing_txt =
                bookmarks.get_bookmark(addr, "Warning", DWARF_BOOKMARK_CAT).map(|b| b.comment().to_string()).unwrap_or_default();
            if existing_txt.contains(msg) {
                return;
            }
            let msg = if existing_txt.is_empty() { msg.to_string() } else { format!("{existing_txt}; {msg}") };
            bookmarks.set_bookmark(addr, "Warning", DWARF_BOOKMARK_CAT, &msg);
        } else {
            Msg::warn("DWARFProgram", &format!("{DWARF_BOOKMARK_CAT}: {msg} at {addr_name}@{addr}"));
        }
    }
}

impl DWARFProgramApi for DWARFProgram {
    fn is_addr0_tombstone(&self) -> bool {
        DWARFProgram::is_addr0_tombstone(self)
    }

    fn get_import_summary(&self) -> &DWARFImportSummary {
        &self.import_summary
    }

    fn get_register_mappings(&self) -> Option<Arc<DWARFRegisterMappings>> {
        self.register_mappings.clone()
    }

    fn get_language(&self) -> Option<Arc<dyn Language>> {
        Some(Arc::clone(&self.language))
    }

    fn get_stack_space(&self) -> Option<Arc<AddressSpace>> {
        Some(Arc::clone(&self.stack_space))
    }

    fn get_data_address(&self, offset: i64) -> Option<Address> {
        Some(DWARFProgram::get_data_address(self, offset))
    }

    fn is_little_endian(&self) -> bool {
        self.little_endian
    }

    fn get_default_int_size(&self) -> i32 {
        self.default_int_size
    }
}
