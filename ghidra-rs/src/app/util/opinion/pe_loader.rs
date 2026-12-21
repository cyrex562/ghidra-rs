//! Port of `ghidra.app.util.opinion.PeLoader`.
//!
//! A [`Loader`](crate::app::util::opinion::loader::Loader)-shaped loader for Microsoft Portable
//! Executable (PE) files: it maps the headers and sections into memory blocks, lays the PE
//! structures down as data, and turns the import, export, delay-import, relocation, TLS,
//! exception (`.pdata`) and entry-point information into symbols, references and functions.
//!
//! # Departures from the Java class
//!
//! * `PeLoader extends AbstractPeDebugLoader` (in turn `AbstractOrdinalSupportLoader`,
//!   `AbstractLibrarySupportLoader` and `AbstractProgramLoader`), whose program creation,
//!   transaction management and library handling are not ported. Like
//!   [`ElfLoader`](crate::app::util::opinion::elf_loader::ElfLoader) this port models the overridden
//!   surface as inherent methods on a standalone struct. `AbstractProgramLoader.createProgram`'s
//!   share of the work -- the image base, the executable format, the compiler -- is done at the
//!   start and end of [`load`](PeLoader::load) instead.
//! * `QueryOpinionService.query(String, String, String)` and
//!   `LanguageCompilerSpecPair.getLanguageDescription()` resolve process-wide singletons that were
//!   dropped when those classes were ported, so
//!   [`find_supported_load_specs`](PeLoader::find_supported_load_specs) takes explicit
//!   `&dyn Application`/`&dyn LanguageService` parameters (as the ELF loader does).
//! * [`load`](PeLoader::load) takes the log as a shared `Arc<MessageLog>` and the program as the
//!   `Arc<dyn Program>` the other loaders take. Functions, external locations and references are
//!   created through the [`ProgramDB`](crate::program::database::program_db::ProgramDB) the
//!   program is, as `ElfProgramBuilder` does; for a program that is not one, the steps that need
//!   its stores do nothing.
//! * `sectionToAddress` is keyed by section index rather than by `SectionHeader` object.
//! * `MemoryBlockUtils.createFileBytes` and `createInitializedBlock` are the ported
//!   [`memory_block_utils`] functions; `adjustFragment` is a no-op there (no program tree).
//!
//! # Not ported
//!
//! * `AbstractPeDebugLoader`'s debug-directory processing (CodeView, misc, fixup and COFF debug
//!   blocks: PDB info serialization, demangling, line-number and source-file comments). The comment
//!   maps (`setComment`/`processComments`) are [`PeComments`]: the import and export comments are
//!   recorded; the COFF auxiliary-symbol comments are not. The COFF symbol table of the file header *is* applied (`processSymbols`).
//! * `processProperties`: `ProgramDB` has no program options to store `SectionAlignment` and the
//!   `Relocatable` flag in, and the Golang build id/info markup needs a listing that can define
//!   those structures.
//! * The relocation table entries of `processRelocations` are recorded when the program has a
//!   relocation table (`ProgramDB` has none yet); Java records them with status `SKIPPED` only.

use std::collections::HashMap;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use crate::app::seam_stubs::{new_boolean, LoadSpec, Option as LoaderOption, QueryResult};
use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::StructConverter;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::memory_block_utils;
use crate::app::util::opinion::abstract_program_loader::value_class;
use crate::app::util::opinion::query_opinion_service;
use crate::format::golang::go_build_id::GoBuildId;
use crate::format::golang::go_build_info::GoBuildInfo;
use crate::format::pe::data_directory::DataDirectory;
use crate::format::pe::debug::debug_coff_symbol::DebugCOFFSymbol;
use crate::format::pe::file_header::IMAGE_FILE_DLL;
use crate::format::pe::file_header::IMAGE_SIZEOF_FILE_HEADER;
use crate::format::pe::image_cor20_header::ImageCor20Flags;
use crate::format::pe::nt_header::NTHeader;
use crate::format::pe::optional_header::{
    IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, IMAGE_DIRECTORY_ENTRY_EXPORT,
    IMAGE_DIRECTORY_ENTRY_IMPORT,
};
use crate::format::pe::pe_subsystem::PeSubsystem;
use crate::format::pe::portable_executable::{PortableExecutable, SectionLayout};
use crate::format::pe::section_flags::SectionFlags;
use crate::format::pe::pe_utils::align_up;
use crate::format::pe::section_header::IMAGE_SIZEOF_SECTION_HEADER;
use crate::framework::application::Application;
use crate::program::database::external::external_store::ExternalStore;
use crate::program::database::mem::file_bytes::FileBytes;
use crate::program::model::address::{Address, AddressSet};
use crate::program::model::lang::language_service::LanguageService;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::reloc::relocation_table::RelocationTable;
use crate::program::model::symbol::{RefType, SourceType, SymbolTable};
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// `PeLoader.PE_NAME`: the name of the PE loader.
pub const PE_NAME: &str = "Portable Executable (PE)";

/// `PeLoader.HEADERS`: the name of the PE headers memory block.
pub const HEADERS: &str = "Headers";

/// `PeLoader.MIN_BYTE_LENGTH`: the minimum length a file has to be for it to qualify as a PE.
const MIN_BYTE_LENGTH: u64 = 4;

/// `PeLoader.PARSE_CLI_HEADERS_OPTION_NAME`: PE loader option to control parsing CLI headers.
pub const PARSE_CLI_HEADERS_OPTION_NAME: &str = "Parse CLI headers (if present)";

/// `PeLoader.PARSE_CLI_HEADERS_OPTION_DEFAULT`.
const PARSE_CLI_HEADERS_OPTION_DEFAULT: bool = true;

/// `AbstractPeDebugLoader`'s comment maps (`setComment`) and `processComments`: the comments the
/// loader derives are collected per address and kind (a second comment at one place is appended on
/// a new line) and set on the listing together, once the data directories were processed.
#[derive(Default)]
struct PeComments {
    comments: HashMap<(Address, CommentType), String>,
}

impl PeComments {
    /// `AbstractPeDebugLoader.setComment`.
    fn set(&mut self, comment_type: CommentType, address: &Address, comment: &str) {
        let buffer = self.comments.entry((address.clone(), comment_type)).or_default();
        if !buffer.is_empty() {
            buffer.push('\n');
        }
        buffer.push_str(comment);
    }

    /// `AbstractPeDebugLoader.processComments`: plate, pre, post, then EOL comments, each kind by
    /// ascending address.
    fn apply(self, program: &dyn Program, monitor: &dyn TaskMonitor) {
        let Some(db) = program.as_program_db() else { return };
        let mut entries: Vec<_> = self.comments.into_iter().collect();
        let rank = |t: CommentType| match t {
            CommentType::Plate => 0,
            CommentType::Pre => 1,
            CommentType::Post => 2,
            _ => 3,
        };
        entries.sort_by(|((a, at), _), ((b, bt), _)| rank(*at).cmp(&rank(*bt)).then_with(|| a.cmp(b)));
        for ((address, comment_type), text) in entries {
            if monitor.is_cancelled() {
                return;
            }
            db.set_comment(&address, comment_type, Some(&text));
        }
    }
}

/// `SymbolUtilities.ORDINAL_PREFIX`.
const ORDINAL_PREFIX: &str = "Ordinal_";

/// Loader for Microsoft Portable Executable (PE) files. Port of
/// `ghidra.app.util.opinion.PeLoader`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PeLoader;

impl PeLoader {
    /// `PeLoader.PE_NAME`.
    pub const PE_NAME: &'static str = PE_NAME;

    /// `PeLoader.HEADERS`.
    pub const HEADERS: &'static str = HEADERS;

    /// A PE loader.
    pub fn new() -> Self {
        PeLoader
    }

    /// `PeLoader.getName()`.
    pub fn get_name(&self) -> &'static str {
        PE_NAME
    }

    /// `PeLoader.getSectionLayout()`: how the sections of the PE are laid out in the provider.
    pub fn get_section_layout(&self) -> SectionLayout {
        SectionLayout::File
    }

    /// `PeLoader.getDefaultOptions(ByteProvider, LoadSpec, DomainObject, boolean, boolean)`:
    /// `base_options` (what `super.getDefaultOptions` returns) plus the CLI-header option, which is
    /// not offered when loading into an existing program.
    pub fn get_default_options(
        &self,
        base_options: Vec<Box<dyn LoaderOption>>,
        load_into_program: bool,
    ) -> Vec<Box<dyn LoaderOption>> {
        let mut list = base_options;
        if !load_into_program {
            list.push(
                new_boolean(PARSE_CLI_HEADERS_OPTION_NAME)
                    .value(Box::new(PARSE_CLI_HEADERS_OPTION_DEFAULT))
                    .command_line_argument("-parseCliHeaders".to_string())
                    .build(),
            );
        }
        list
    }

    /// `PeLoader.validateOptions(ByteProvider, LoadSpec, List<Option>, Program)`: the CLI-header
    /// option must be a boolean. `None` is valid (Java's `null`); `super.validateOptions` (the
    /// processor-label options) is
    /// [`AbstractProgramLoader::validate_options`](crate::app::util::opinion::abstract_program_loader::AbstractProgramLoader::validate_options)'s.
    pub fn validate_options(&self, options: &[Box<dyn LoaderOption>]) -> std::option::Option<String> {
        for option in options {
            let name = option.get_name();
            if name == PARSE_CLI_HEADERS_OPTION_NAME && !option.get_value().is::<bool>() {
                return Some(format!("Invalid type for option: {name} - {}", value_class(option.as_ref())));
            }
        }
        None
    }

    /// `PeLoader.getLibraryNameComparator()`: library names compare by their file name,
    /// case-insensitively. The names are compared as `FilenameUtils.getName` yields them (the text
    /// after the last `/` or `\`).
    pub fn compare_library_names(&self, s1: &str, s2: &str) -> std::cmp::Ordering {
        fn file_name(s: &str) -> &str {
            s.rsplit(['/', '\\']).next().unwrap_or(s)
        }
        let (a, b) = (file_name(s1), file_name(s2));
        // String.CASE_INSENSITIVE_ORDER compares char by char after upper- then lower-casing
        a.chars()
            .map(|c| c.to_uppercase().next().unwrap_or(c))
            .map(|c| c.to_lowercase().next().unwrap_or(c))
            .cmp(
                b.chars()
                    .map(|c| c.to_uppercase().next().unwrap_or(c))
                    .map(|c| c.to_lowercase().next().unwrap_or(c)),
            )
    }

    /// `PeLoader.findSupportedLoadSpecs(ByteProvider)`. See the module docs for why
    /// `app`/`language_service` are explicit parameters.
    ///
    /// # Errors
    /// Java's `IOException` out of parsing the headers or reading the compiler-opinion bytes, or
    /// a query result whose language cannot be resolved.
    pub fn find_supported_load_specs(
        &self,
        provider: Rc<dyn ByteProvider>,
        app: &dyn Application,
        language_service: &dyn LanguageService,
    ) -> io::Result<Vec<LoadSpec>> {
        let mut load_specs = Vec::new();
        if provider.length() < MIN_BYTE_LENGTH {
            return Ok(load_specs);
        }
        let pe = PortableExecutable::with_options(Rc::clone(&provider), self.get_section_layout(), false, false)?;
        let Some(nt) = pe.get_nt_header() else { return Ok(load_specs) };
        let image_base = nt.get_optional_header().get_image_base();
        let machine_name = nt.get_file_header().get_machine_name();
        let family = CompilerOpinion::get_opinion(&pe, &provider)?.family();
        let results: Vec<QueryResult> =
            query_opinion_service::query(app, language_service, PE_NAME, &machine_name, family);
        for result in &results {
            load_specs.push(LoadSpec::from_query_result(image_base, result));
        }
        if load_specs.is_empty() {
            load_specs.push(LoadSpec::without_language_compiler_spec(image_base, true));
        }
        Ok(load_specs)
    }

    /// `PeLoader.load(Program, ImporterSettings)`: the individual `ImporterSettings` fields Java
    /// reads are explicit parameters. See the module docs for what is and is not done.
    ///
    /// # Errors
    /// Java's `IOException` (which also carries its `AddressOverflowException`,
    /// `DuplicateNameException`, `CodeUnitInsertionException` and `MemoryAccessException`).
    pub fn load(
        &self,
        provider: Rc<dyn ByteProvider>,
        program: &Arc<dyn Program>,
        options: &[Box<dyn LoaderOption>],
        log: &Arc<MessageLog>,
        monitor: &dyn TaskMonitor,
    ) -> io::Result<()> {
        if monitor.is_cancelled() {
            return Ok(());
        }
        let program: &dyn Program = program.as_ref();
        let mut pe = PortableExecutable::with_options(
            Rc::clone(&provider),
            self.get_section_layout(),
            false,
            should_parse_cli_headers(options),
        )?;
        if pe.get_nt_header().is_none() {
            return Ok(());
        }

        // AbstractProgramLoader.createProgram: the image base the load spec asked for
        let image_base = pe.get_nt_header().map_or(0, |nt| nt.get_optional_header().get_image_base());
        if let Some(space) = program.get_address_factory().and_then(|f| f.get_default_address_space()) {
            let base = Address::new(space, image_base);
            if program.get_image_base().as_ref() != Some(&base) {
                program.set_image_base(base, true)?;
            }
        }
        if let Some(db) = program.as_program_db() {
            db.set_executable_format(PE_NAME);
        }

        monitor.set_message("Completing PE header parsing...");
        let file_bytes = self.create_file_bytes(provider.as_ref(), program, monitor)?;
        let section_to_address = {
            let nt = pe.get_nt_header().expect("checked above");
            self.process_memory_blocks(nt, program, &file_bytes, monitor, log)?
        };

        monitor.set_cancel_enabled(false);
        {
            let mut reader = BinaryReader::new(Rc::clone(&provider), true);
            let nt = pe.get_nt_header_mut().expect("checked above");
            nt.process_data_directories(&mut reader, log, monitor);
        }
        monitor.set_cancel_enabled(true);
        pe.get_nt_header_mut().expect("checked above").get_optional_header_mut().validate_data_directories(program);

        let nt = pe.get_nt_header().expect("checked above");
        self.layout_headers(program, &pe, nt, log);
        for directory in nt.get_optional_header().get_data_directories().iter().flatten() {
            if !directory.has_parsed_correctly() {
                continue;
            }
            directory
                .markup(program, false, monitor, log, nt)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }

        let mut comments = PeComments::default();
        self.process_exports(nt, program, monitor, log, &mut comments);
        self.process_imports(nt, program, monitor, log, &mut comments);
        self.process_delay_imports(nt, program, monitor, log);
        self.process_relocations(nt, program, monitor);
        comments.apply(program, monitor);
        self.process_symbols(nt, &section_to_address, program, monitor, log);

        self.process_entry_points(nt, program, monitor, log);
        let compiler = CompilerOpinion::get_opinion(&pe, &provider)?;
        if let Some(db) = program.as_program_db() {
            db.set_compiler(compiler.label().unwrap_or("unknown"));
        }
        self.report_anomalies(nt, log);
        monitor.set_message(&format!("[{}]: done!", Program::get_name(program)));
        Ok(())
    }

    /// `PeLoader.createFileBytes(ByteProvider, Program, TaskMonitor)`.
    fn create_file_bytes(
        &self,
        provider: &dyn ByteProvider,
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
    ) -> io::Result<Arc<dyn FileBytes>> {
        memory_block_utils::create_file_bytes(program, provider, monitor).map_err(|e| io::Error::other(e.to_string()))
    }

    /// `PeLoader.layoutHeaders(...)`: the DOS header, Rich header, NT headers and section headers
    /// as data. As in the release, a structure that cannot be laid down is noted in `log` and the
    /// layout goes on with the next one.
    fn layout_headers(&self, program: &dyn Program, pe: &PortableExecutable, nt: &NTHeader, log: &MessageLog) {
        let Some(image_base) = program.get_image_base() else { return };
        let create = |start: &Address, data_type: Box<dyn crate::program::model::data::data_type::DataType>| {
            program.create_data(start, Arc::from(data_type)).map_err(|e| e.to_string())
        };
        match pe.get_dos_header().to_data_type() {
            Ok(dos) => {
                if let Err(e) = create(&image_base, dos) {
                    log.append_msg(format!("Error laying down DOS header: {e}"));
                }
            }
            Err(e) => log.append_msg(format!("Error laying down DOS header: {e}")),
        }
        if let Some(rich) = pe.get_rich_header() {
            if let Ok(data_type) = rich.to_data_type() {
                let start = image_base.add_wrap(i64::from(rich.get_offset()));
                if let Err(e) = create(&start, data_type) {
                    log.append_msg(format!("Error laying down Rich header: {e}"));
                }
            }
        }
        let start = image_base.add_wrap(i64::from(pe.get_dos_header().e_lfanew()));
        match nt.to_data_type() {
            Ok(nt_type) => {
                if let Err(e) = create(&start, nt_type) {
                    log.append_msg(format!("Error laying down NT header: {e}"));
                }
            }
            Err(e) => log.append_msg(format!("Error laying down NT header: {e}")),
        }
        let file_header = nt.get_file_header();
        let mut start =
            image_base.add_wrap(i64::from(file_header.get_pointer_to_sections(nt.get_optional_header().is64bit())));
        for section in file_header.get_section_headers() {
            match section.to_data_type() {
                Ok(data_type) => {
                    if let Err(e) = create(&start, data_type) {
                        log.append_msg(format!("Error laying down Section header: {e}"));
                    }
                }
                Err(e) => log.append_msg(format!("Error laying down Section header: {e}")),
            }
            start = start.add_wrap(i64::from(IMAGE_SIZEOF_SECTION_HEADER));
        }
    }

    /// `PeLoader.processMemoryBlocks(...)`: the headers block and one block per section; the
    /// address each section's data was placed at, by section index.
    ///
    /// The release lays each section out by its *aligned* values (`SectionHeader::get_aligned_*`):
    /// the initialized part is the aligned raw size read from the file, and the rest of the
    /// aligned virtual size is zero padding joined to it.
    ///
    /// # Errors
    /// Java's `AddressOverflowException`, the `IOException` a section block that cannot be created
    /// raises, and the cancellation of the monitor.
    fn process_memory_blocks(
        &self,
        nt: &NTHeader,
        program: &dyn Program,
        file_bytes: &Arc<dyn FileBytes>,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
    ) -> io::Result<HashMap<usize, Address>> {
        let mut section_to_address = HashMap::new();
        let space = program
            .get_address_factory()
            .and_then(|f| f.get_default_address_space())
            .ok_or_else(|| io::Error::other("program has no default address space"))?;
        let optional_header = nt.get_optional_header();
        let sections = nt.get_file_header().get_section_headers();

        // Header block
        let header_size = i64::from(self.get_header_size(nt)).min(file_bytes.get_size());
        let image_base = Address::new(space.clone(), optional_header.get_image_base());
        let created = memory_block_utils::create_initialized_block(
            program,
            false,
            HEADERS,
            &image_base,
            file_bytes,
            0,
            header_size,
            Some(""),
            Some(""),
            true,
            false,
            false,
            log,
        );
        if let Err(e) = created {
            return Err(io::Error::other(e.to_string()));
        }

        // Section blocks
        monitor.set_message(&format!("[{}]: processing sections...", Program::get_name(program)));
        if sections.is_empty() {
            log.append_msg("No sections found");
        }
        for (i, section) in sections.iter().enumerate() {
            if monitor.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            let mut address = Address::new(
                space.clone(),
                image_base.offset().wrapping_add(i64::from(section.get_aligned_virtual_address(optional_header))),
            );

            let section_name = section.get_readable_name();
            let aligned_raw_size = section.get_aligned_size_of_raw_data(optional_header, log);
            let aligned_raw_ptr = section.get_aligned_pointer_to_raw_data(log);
            let mut aligned_virtual_size = section.get_aligned_virtual_size(optional_header, log);
            let mut block = None;
            let characteristics = section.get_characteristics() as u32;
            let r = characteristics & SectionFlags::MemRead.mask() != 0;
            let w = characteristics & SectionFlags::MemWrite.mask() != 0;
            let x = characteristics & SectionFlags::MemExecute.mask() != 0;

            if section.get_virtual_size() == 0 {
                log.append_msg(format!("NOTE: Section '{section_name}' has size zero"));
            }

            // If PointerToRawData and SizeOfRawData are set, make an initialized block from the
            // FileBytes (check the original PointerToRawData value, not the aligned version)
            if section.get_pointer_to_raw_data() != 0 && aligned_raw_size != 0 {
                let created = memory_block_utils::create_initialized_block(
                    program,
                    false,
                    &section_name,
                    &address,
                    file_bytes,
                    i64::from(aligned_raw_ptr),
                    i64::from(aligned_raw_size),
                    Some(""),
                    Some(""),
                    r,
                    w,
                    x,
                    log,
                );
                match created {
                    Ok(handle) => block = handle,
                    Err(_) => {
                        return Err(io::Error::other(format!(
                            "Failed to create memory block for section '{section_name}' (offset 0x{aligned_raw_ptr:x}, size 0x{aligned_raw_size:x}, addr {address}"
                        )));
                    }
                }
                section_to_address.insert(i, address.clone());
                aligned_virtual_size = aligned_virtual_size.wrapping_sub(aligned_raw_size);
                address = address.add(i64::from(aligned_raw_size)).map_err(|e| io::Error::other(e.to_string()))?;
            }

            // If there is any virtual size left, map in the padding bytes
            if aligned_virtual_size > 0 {
                match block {
                    Some(block) => {
                        // Put the padding bytes in the same block we created above
                        let padding = memory_block_utils::create_zeroed_initialized_block(
                            program,
                            false,
                            &section_name,
                            &address,
                            i64::from(aligned_virtual_size),
                            Some(""),
                            Some(""),
                            r,
                            w,
                            x,
                            log,
                        );
                        if let Some(padding) = padding {
                            if let Some(mut memory) = program.get_memory_mut() {
                                if let Err(e) = memory.join(&block, &padding) {
                                    log.append_msg(e.to_string());
                                }
                            }
                        }
                    }
                    None => {
                        // We didn't create an initialized block above. Put all the padding in a new
                        // uninitialized block.
                        memory_block_utils::create_uninitialized_block(
                            program,
                            false,
                            &section_name,
                            &address,
                            i64::from(aligned_virtual_size),
                            Some(""),
                            Some(""),
                            r,
                            w,
                            x,
                            log,
                        );
                        section_to_address.entry(i).or_insert(address.clone());
                    }
                }
            }
        }
        Ok(section_to_address)
    }

    /// `PeLoader.getHeaderSize(...)` (the release's replacement of `getVirtualSize`): the size of
    /// the headers block, from the DOS header, NT signature, file header, the optional header (at
    /// least as large as `SizeOfOptionalHeader` says) and the section table, no smaller than
    /// `SizeOfHeaders`, rounded up to the file alignment.
    fn get_header_size(&self, nt: &NTHeader) -> i32 {
        let file_header = nt.get_file_header();
        let optional_header = nt.get_optional_header();

        // The SizeOfOptionalHeader field can be defined to be much larger than the actual size of
        // the structure, but we must respect it
        let optional_header_size = i32::from(file_header.get_size_of_optional_header()).max(
            if optional_header.is64bit() {
                crate::format::pe::constants::IMAGE_SIZEOF_NT_OPTIONAL64_HEADER as i32
            } else {
                crate::format::pe::constants::IMAGE_SIZEOF_NT_OPTIONAL32_HEADER as i32
            },
        );

        let mut size = nt.get_index();
        size = size.wrapping_add(4); // NTHeader.SIZEOF_SIGNATURE
        size = size.wrapping_add(IMAGE_SIZEOF_FILE_HEADER);
        size = size.wrapping_add(optional_header_size);
        size = size.wrapping_add(IMAGE_SIZEOF_SECTION_HEADER.wrapping_mul(file_header.get_number_of_sections()));

        align_up(size.max(optional_header.get_size_of_headers() as i32), optional_header.get_file_alignment())
    }

    /// `PeLoader.reportAnomalies(...)` (the release): notes in `log` alignments that a Windows
    /// loader would not accept.
    fn report_anomalies(&self, nt: &NTHeader, log: &MessageLog) {
        let optional_header = nt.get_optional_header();
        let page_size = nt.get_file_header().get_default_page_size();

        let file_alignment = optional_header.get_file_alignment();
        if file_alignment < 0x200 || file_alignment > 0x10000 || file_alignment % 2 != 0 {
            log.append_msg(format!(
                "NOTE: File alignment is not a power of 2 between 512 and 64k: 0x{file_alignment:x}"
            ));
        }

        let section_alignment = optional_header.get_section_alignment();
        if section_alignment < file_alignment {
            log.append_msg(format!(
                "NOTE: Section alignment (0x{section_alignment:x}) is not greater than or equal to file alignment (0x{file_alignment:x})"
            ));
        }

        if section_alignment < page_size && section_alignment != file_alignment {
            log.append_msg(format!(
                "NOTE: Section alignment (0x{section_alignment:x}) is less than page size (0x{page_size:x}) but doesn't match file alignment (0x{file_alignment:x})"
            ));
        }
    }

    /// `PeLoader.processExports(...)`: each export is an external entry point labelled with its
    /// name and ordinal; each forwarder is a thunk (in the `EXTERNAL` block) of the external
    /// function it names.
    fn process_exports(
        &self,
        nt: &NTHeader,
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        comments: &mut PeComments,
    ) {
        if monitor.is_cancelled() {
            return;
        }
        monitor.set_message(&format!("[{}]: processing exports...", Program::get_name(program)));
        let Some(edd) = data_directory_at(nt, IMAGE_DIRECTORY_ENTRY_EXPORT).and_then(DataDirectory::as_export) else {
            return;
        };
        let Some(space) = program.get_address_factory().and_then(|f| f.get_default_address_space()) else { return };
        let pointer_size = i64::from(program.get_default_pointer_size());

        // If we have any forwarders, set up the EXTERNAL block
        let exports = edd.get_exports();
        let forwarded_count = exports.iter().filter(|e| e.is_forwarded()).count() as i64;
        let mut ext_addr = None;
        if forwarded_count > 0 {
            match memory_block_utils::add_external_block(program, forwarded_count * pointer_size, log) {
                Ok(address) => ext_addr = Some(address),
                Err(e) => log.append_msg(e.to_string()),
            }
        }

        for export in exports {
            if monitor.is_cancelled() {
                return;
            }
            let address = Address::new(space.clone(), export.address() as i64);
            comments.set(CommentType::Pre, &address, export.comment());
            if export.is_forwarded() {
                let forwarder = read_terminated_string(program, &address);
                if crate::format::pe::pe_utils::create_terminated_string(program, &address, log) {
                    // keep the string the data now holds
                }
                if let (Some(ext), Some(string)) = (ext_addr.clone(), forwarder) {
                    let dot = string.find('.').unwrap_or(0);
                    let lib_name = format!("{}.dll", &string[..dot]);
                    let ext_symbol_name = string.get(dot + 1..).unwrap_or("").to_string();
                    if self.add_forwarder(program, export.name(), export.ordinal(), &address, &ext, &lib_name, &ext_symbol_name, log) {
                        comments.set(CommentType::Plate, &ext, export.comment());
                    }
                    ext_addr = ext.add(pointer_size).ok();
                }
            } else {
                add_external_entry_point(program, &address);
                if let Some(mut symbols) = program.get_symbol_table() {
                    // an invalid name leaves no symbol, as Java's `catch (InvalidInputException)`
                    if symbols.create_label(&address, export.name(), SourceType::Imported).is_ok() {
                        let _ = symbols.create_label(
                            &address,
                            &format!("{ORDINAL_PREFIX}{}", export.ordinal()),
                            SourceType::Imported,
                        );
                    }
                }
            }
        }
    }

    /// The body of `processExports`' forwarder branch.
    #[allow(clippy::too_many_arguments)]
    fn add_forwarder(
        &self,
        program: &dyn Program,
        name: &str,
        ordinal: u32,
        address: &Address,
        ext_addr: &Address,
        lib_name: &str,
        ext_symbol_name: &str,
        log: &MessageLog,
    ) -> bool {
        let Some(db) = program.as_program_db() else { return false };
        add_external_entry_point(program, ext_addr);
        let body = AddressSet::from_address(ext_addr.clone());
        let function = match db.create_function(name, ext_addr, &body, SourceType::Imported) {
            Ok(function) => function,
            Err(e) => {
                log.append_msg(format!("External location not created: {e}"));
                return false;
            }
        };
        let thunked = match db.add_ext_function(Some(&lib_name.to_uppercase()), ext_symbol_name, SourceType::Imported) {
            Ok((_, external)) => external,
            Err(e) => {
                log.append_msg(format!("External location not created: {e}"));
                return false;
            }
        };
        let linked = db
            .get_function_store()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_thunked_function(function, Some(thunked));
        if let Err(e) = linked {
            log.append_msg(format!("External location not created: {e}"));
            return false;
        }
        if let Some(mut symbols) = program.get_symbol_table() {
            if let Err(e) = symbols.create_label(ext_addr, &format!("{ORDINAL_PREFIX}{ordinal}"), SourceType::Imported) {
                log.append_msg(format!("External location not created: {e}"));
                return false;
            }
        }
        let references = db.get_reference_store();
        let _ = references
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .add_memory_reference(address.clone(), ext_addr.clone(), RefType::Data, SourceType::Imported, 0);
        true
    }

    /// `PeLoader.processImports(...)`: every import whose IAT slot is pointer data gets an
    /// external reference, in place of the memory reference creating the pointer made, to the
    /// external location of the import in its (upper-cased) DLL.
    fn process_imports(
        &self,
        nt: &NTHeader,
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        comments: &mut PeComments,
    ) {
        if monitor.is_cancelled() {
            return;
        }
        monitor.set_message(&format!("[{}]: processing imports...", Program::get_name(program)));
        let Some(idd) = data_directory_at(nt, IMAGE_DIRECTORY_ENTRY_IMPORT).and_then(DataDirectory::as_import) else {
            return;
        };
        let Some(space) = program.get_address_factory().and_then(|f| f.get_default_address_space()) else { return };
        let optional_header = nt.get_optional_header();

        for import_info in idd.get_imports() {
            if monitor.is_cancelled() {
                return;
            }
            let mut addr = i64::from(import_info.address()).wrapping_add(optional_header.get_image_base());
            // If not 64bit make sure address is not larger than 32bit. On WindowsCE some sections
            // are declared to roll over.
            if !optional_header.is64bit() {
                addr &= 0x0000_0000_ffff_ffff;
            }
            let address = Address::new(space.clone(), addr);
            comments.set(CommentType::Pre, &address, import_info.comment());
            self.add_external_reference(program, &address, import_info.dll(), import_info.name(), log);
        }
    }

    /// `PeLoader.addExternalReference(Data, ImportInfo, MessageLog)`, for the pointer data (if any)
    /// at `pointer_address`.
    fn add_external_reference(
        &self,
        program: &dyn Program,
        pointer_address: &Address,
        dll: &str,
        name: &str,
        log: &MessageLog,
    ) {
        let Some(db) = program.as_program_db() else { return };
        let Some(data) = db.defined_data_at(pointer_address) else { return };
        if !data.is_pointer() {
            return;
        }
        let Some(memory) = program.get_memory() else { return };
        let big_endian = program.get_language().is_some_and(|l| l.is_big_endian());
        let Some(ext_addr) = data.pointer_value(memory.as_ref(), big_endian) else { return };

        // remove the existing mem reference that was created when making a pointer
        db.get_reference_store()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove_reference(pointer_address, &ext_addr, 0);

        let location = {
            let factory = db.get_language().get_address_factory();
            let store = db.get_external_store();
            let mut externals = store.write().unwrap_or_else(std::sync::PoisonError::into_inner);
            externals.add_location(Some(&dll.to_uppercase()), Some(name), Some(&ext_addr), SourceType::Imported, &*factory)
        };
        match location {
            Ok((location, _)) => {
                let external_address = {
                    let externals = db.get_external_store();
                    let externals = externals.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    externals.location(location).map(|l| ExternalStore::external_address(l.ext_addr()))
                };
                if let Some(external_address) = external_address {
                    let _ = db
                        .get_reference_store()
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .add_memory_reference(
                            pointer_address.clone(),
                            external_address,
                            RefType::Data,
                            SourceType::Imported,
                            0,
                        );
                }
            }
            Err(e) => log.append_msg(format!("External location not created: {e}")),
        }
    }

    /// `PeLoader.processDelayImports(...)`: each delay-load IAT slot that is pointer data gets an
    /// external reference to its import (no memory address), and the proxy function it points at
    /// is created as `DelayLoad_<name>`.
    fn process_delay_imports(
        &self,
        nt: &NTHeader,
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
    ) {
        if monitor.is_cancelled() {
            return;
        }
        monitor.set_message(&format!("[{}]: processing delay imports...", Program::get_name(program)));
        let Some(didd) =
            data_directory_at(nt, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT).and_then(DataDirectory::as_delay_import)
        else {
            return;
        };
        let Some(space) = program.get_address_factory().and_then(|f| f.get_default_address_space()) else { return };
        let Some(db) = program.as_program_db() else { return };
        let image_base = nt.get_optional_header().get_image_base();
        let Some(memory) = program.get_memory() else { return };
        let big_endian = program.get_language().is_some_and(|l| l.is_big_endian());

        for descriptor in didd.get_delay_import_descriptors() {
            if monitor.is_cancelled() {
                return;
            }
            // Get address of the first entry in the import address table
            let iat_base = Address::new(
                space.clone(),
                if descriptor.is_using_rva() {
                    descriptor.get_address_of_iat().wrapping_add(image_base)
                } else {
                    descriptor.get_address_of_iat()
                },
            );
            for import_info in descriptor.get_import_list() {
                // Get the offset from the import list. -1 is the default (no offset)
                let offset = i64::from(import_info.address() as i32);
                if offset < 0 {
                    break;
                }
                // Get address of current position in the import address table
                let iat_addr = iat_base.add_wrap(offset);
                let Some(data) = db.defined_data_at(&iat_addr) else { continue };
                let Some(proxy_func_addr) = data.pointer_value(memory.as_ref(), big_endian) else { continue };

                // Create external reference
                let location = {
                    let factory = db.get_language().get_address_factory();
                    let store = db.get_external_store();
                    let mut externals = store.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                    externals.add_location(Some(import_info.dll()), Some(import_info.name()), None, SourceType::Imported, &*factory)
                };
                match location {
                    Ok((location, _)) => {
                        let external_address = db
                            .get_external_store()
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .location(location)
                            .map(|l| ExternalStore::external_address(l.ext_addr()));
                        if let Some(external_address) = external_address {
                            let _ = db
                                .get_reference_store()
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .add_memory_reference(
                                    iat_addr.clone(),
                                    external_address,
                                    RefType::Data,
                                    SourceType::Imported,
                                    0,
                                );
                        }
                    }
                    Err(_) => {
                        log.append_msg(format!("Failed to create Delay Load external function at: {iat_addr}"));
                    }
                }

                // Create delay load proxy function
                let exists = db
                    .get_function_store()
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .function_at(&proxy_func_addr)
                    .is_some();
                if !exists {
                    let body = AddressSet::from_address(proxy_func_addr.clone());
                    let name = format!("DelayLoad_{}", import_info.name());
                    if db.create_function(&name, &proxy_func_addr, &body, SourceType::Imported).is_err() {
                        log.append_msg(format!("Failed to create Delay Load proxy function at: {proxy_func_addr}"));
                    }
                }
            }
        }
    }

    /// `PeLoader.processRelocations(...)`: the base relocations are not applied (the image loads
    /// at its preferred base) but are added to the relocation table, as skipped.
    fn process_relocations(&self, nt: &NTHeader, program: &dyn Program, monitor: &dyn TaskMonitor) {
        monitor.set_message(&format!("[{}]: processing relocation tables...", Program::get_name(program)));
        let Some(brdd) =
            data_directory_at(nt, IMAGE_DIRECTORY_ENTRY_BASERELOC).and_then(DataDirectory::as_base_relocation)
        else {
            return;
        };
        let Some(space) = program.get_address_factory().and_then(|f| f.get_default_address_space()) else { return };
        let Some(mut table) = program.get_relocation_table() else { return };
        let image_base = nt.get_optional_header().get_image_base();
        for reloc in brdd.get_base_relocations() {
            if monitor.is_cancelled() {
                return;
            }
            let base_addr = i64::from(reloc.get_virtual_address());
            for i in 0..reloc.get_count() {
                let addr = image_base.wrapping_add(base_addr).wrapping_add(i64::from(reloc.get_offset(i)));
                table.add(
                    Address::new(space.clone(), addr),
                    crate::program::model::reloc::RelocationStatus::Skipped,
                    reloc.get_type(i),
                    Vec::new(),
                    None,
                    None,
                );
            }
        }
    }

    /// `PeLoader.processSymbols(...)`: the COFF symbol table of the file header.
    fn process_symbols(
        &self,
        nt: &NTHeader,
        section_to_address: &HashMap<usize, Address>,
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
    ) {
        let mut error_count = 0;
        for symbol in nt.get_file_header().get_symbols() {
            if !self.process_debug_coff_symbol(symbol, nt, section_to_address, program, monitor) {
                error_count += 1;
            }
        }
        if error_count != 0 {
            log.append_msg(format!("Failed to apply {error_count} symbols contained within unknown sections."));
        }
    }

    /// `AbstractPeDebugLoader.processDebugCoffSymbol(...)`, without the demangled-signature and
    /// auxiliary-symbol comments (see the module docs): a label at the symbol's section address
    /// plus its value, primary unless it names a section. `false` when the symbol's section is
    /// unknown.
    fn process_debug_coff_symbol(
        &self,
        symbol: &DebugCOFFSymbol,
        nt: &NTHeader,
        section_to_address: &HashMap<usize, Address>,
        program: &dyn Program,
        _monitor: &dyn TaskMonitor,
    ) -> bool {
        let section_number = i32::from(symbol.get_section_number());
        if section_number == 0 {
            return true;
        }
        let Some(name) = symbol.get_name().filter(|n| !n.is_empty()) else { return true };
        let value = symbol.get_value();
        if value == 0 {
            return true;
        }
        if section_number == i32::from(DebugCOFFSymbol::IMAGE_SYM_ABSOLUTE)
            || section_number == i32::from(DebugCOFFSymbol::IMAGE_SYM_DEBUG)
        {
            return true;
        }

        let Some(section) = nt.get_file_header().get_section_header(section_number - 1) else { return false };
        let address = if PeSubsystem::parse(nt.get_optional_header().get_subsystem() as u32)
            .is_ok_and(|s| s == PeSubsystem::Native)
        {
            // We've observed that drivers add symbol values to the image base rather than the
            // start of their reported section.
            program.get_image_base()
        } else {
            section_to_address.get(&((section_number - 1) as usize)).cloned()
        };
        let Some(address) = address else { return false };
        let address = address.add_wrap(i64::from(value as u32));

        if let Some(mut symbols) = program.get_symbol_table() {
            match symbols.create_label(&address, name, SourceType::Imported) {
                Ok(new_symbol) => {
                    // Force non-section symbols to be primary. We never want section symbols
                    // (.text, .text$func_name) to be primary because we don't want to use them for
                    // function names or demangling.
                    let section_name = section.get_name();
                    if name != section_name && !name.starts_with(&format!("{section_name}$")) {
                        let _ = symbols.set_primary_symbol(new_symbol.get_id());
                    }
                }
                Err(e) => {
                    Msg::error("PeLoader", &format!("Error creating label named {name} at address {address}: {e}"));
                }
            }
        }
        true
    }

    /// `PeLoader.processEntryPoints(...)`: the `entry` label (and external entry point) at the
    /// address of entry point, or at the IL entry point of a .NET image, whose native stub
    /// (`__x86_CIL_`) is kept as an entry point of its own.
    fn process_entry_points(
        &self,
        nt: &NTHeader,
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
    ) {
        if monitor.is_cancelled() {
            return;
        }
        monitor.set_message(&format!("[{}]: processing entry points...", Program::get_name(program)));
        let optional_header = nt.get_optional_header();
        let Some(space) = program.get_address_factory().and_then(|f| f.get_default_address_space()) else { return };

        let mut entry = optional_header.get_address_of_entry_point();
        let ptr = nt.rva_to_pointer(entry as i32);
        if ptr < 0
            && (entry != 0 || (i32::from(nt.get_file_header().get_characteristics()) & i32::from(IMAGE_FILE_DLL)) == 0)
        {
            log.append_msg(format!("NOTE: Virtual entry point at 0x{entry:x}"));
        }
        let image_base = optional_header.get_image_base();
        let mut entry_addr = Address::new(space, entry).add_wrap(image_base);
        entry = entry.wrapping_add(image_base);

        // get IL entry if it has one
        if let Some(il_entry_point_va) = self.get_il_entry_point(nt) {
            // The OptionalHeader can specify a single-instruction native code entry point even in
            // IL-only binaries for backwards compatibility
            if entry > 0 {
                if let Some(mut symbols) = program.get_symbol_table() {
                    if symbols.create_label(&entry_addr, "__x86_CIL_", SourceType::Imported).is_ok() {
                        drop(symbols);
                        mark_as_code(program, &entry_addr);
                        add_external_entry_point(program, &entry_addr);
                    } else {
                        log.append_msg("Backwards compatible native entry point in the CIL binary couldn't be processed");
                    }
                }
            }
            // Replace native entry point address with IL entry point
            entry_addr = il_entry_point_va;
        }

        // mark up entry (either Native or IL)
        let labelled = program
            .get_symbol_table()
            .is_some_and(|mut symbols| symbols.create_label(&entry_addr, "entry", SourceType::Imported).is_ok());
        if labelled {
            mark_as_code(program, &entry_addr);
        }
        add_external_entry_point(program, &entry_addr);
    }

    /// `PeLoader.getILEntryPoint(OptionalHeader)`: the managed entry point of a .NET image that has
    /// no native entry point, or `None` for a native binary.
    fn get_il_entry_point(&self, nt: &NTHeader) -> std::option::Option<Address> {
        for directory in nt.get_optional_header().get_data_directories().iter().flatten() {
            let Some(com) = directory.as_com_descriptor() else { continue };
            let Some(header) = com.get_header() else { continue };
            if header.get_flags() & ImageCor20Flags::COMIMAGE_FLAGS_NATIVE_ENTRYPOINT
                != ImageCor20Flags::COMIMAGE_FLAGS_NATIVE_ENTRYPOINT
            {
                continue;
            }
            // Check the flag to see if there's a native code entry point, and if not this binary
            // has an IL entry that we should label
            return header.get_entry_point_va().cloned();
        }
        None
    }
}

/// `PeLoader.shouldParseCliHeaders(List<Option>)`.
fn should_parse_cli_headers(options: &[Box<dyn LoaderOption>]) -> bool {
    options
        .iter()
        .find(|o| o.get_name() == PARSE_CLI_HEADERS_OPTION_NAME)
        .and_then(|o| o.get_value().downcast_ref::<bool>().copied())
        .unwrap_or(PARSE_CLI_HEADERS_OPTION_DEFAULT)
}

/// `dataDirectories[index]`, or `None` when the optional header has fewer directories or that one
/// did not parse.
fn data_directory_at(nt: &NTHeader, index: usize) -> std::option::Option<&DataDirectory> {
    nt.get_optional_header().get_data_directories().get(index).and_then(Option::as_ref)
}

/// `program.getSymbolTable().addExternalEntryPoint(addr)`.
fn add_external_entry_point(program: &dyn Program, address: &Address) {
    if let Some(mut symbols) = program.get_symbol_table() {
        let _ = symbols.add_external_entry_point(address);
    }
}

/// `PeLoader.markAsCode(Program, Address)`: records the address in the `CodeMap` property, which
/// the analyzers disassemble from.
fn mark_as_code(program: &dyn Program, address: &Address) {
    if let Some(db) = program.as_program_db() {
        db.add_to_address_set_property(crate::program::model::listing::CODE_MAP_NAME, address);
    }
}

/// The NUL-terminated ASCII string in memory at `address`, if the whole string is in memory.
fn read_terminated_string(program: &dyn Program, address: &Address) -> std::option::Option<String> {
    let memory = program.get_memory()?;
    let mut bytes = Vec::new();
    let mut cursor = address.clone();
    loop {
        match memory.get_byte(&cursor).ok()? {
            0 => break,
            byte => bytes.push(byte),
        }
        cursor = cursor.add(1).ok()?;
    }
    Some(bytes.iter().map(|&b| char::from(b)).collect())
}

/// `PeLoader.CompilerOpinion.CompilerEnum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompilerEnum {
    /// `VisualStudio("visualstudio:unknown", "visualstudio")`.
    VisualStudio,
    /// `GCC("gcc:unknown", "gcc")`.
    Gcc,
    /// `Clang("clang:unknown", "clang")`.
    Clang,
    /// `BorlandPascal("borland:pascal", "borlanddelphi")`.
    BorlandPascal,
    /// `BorlandCpp("borland:c++", "borlandcpp")`.
    BorlandCpp,
    /// `BorlandUnk("borland:unknown", "borlandcpp")`.
    BorlandUnk,
    /// `CLI("cli", "cli")`.
    Cli,
    /// `GOLANG("golang", "golang")`.
    Golang,
    /// `Unknown("unknown", "unknown")`.
    Unknown,
    /// The ambiguous indicator "GCC | VS": never returned by [`CompilerOpinion::get_opinion`].
    GccVs,
    /// The ambiguous indicator "GCC | VS | CLANG": never returned by
    /// [`CompilerOpinion::get_opinion`].
    GccVsClang,
}

impl CompilerEnum {
    /// `CompilerEnum.label`: the value stored as the program's compiler property (`None` for the
    /// two ambiguous indicators, whose Java label is `null`).
    pub fn label(self) -> std::option::Option<&'static str> {
        match self {
            CompilerEnum::VisualStudio => Some("visualstudio:unknown"),
            CompilerEnum::Gcc => Some("gcc:unknown"),
            CompilerEnum::Clang => Some("clang:unknown"),
            CompilerEnum::BorlandPascal => Some("borland:pascal"),
            CompilerEnum::BorlandCpp => Some("borland:c++"),
            CompilerEnum::BorlandUnk => Some("borland:unknown"),
            CompilerEnum::Cli => Some("cli"),
            CompilerEnum::Golang => Some("golang"),
            CompilerEnum::Unknown => Some("unknown"),
            CompilerEnum::GccVs | CompilerEnum::GccVsClang => None,
        }
    }

    /// `CompilerEnum.family`: the secondary query parameter of the opinion lookup.
    pub fn family(self) -> &'static str {
        match self {
            CompilerEnum::VisualStudio => "visualstudio",
            CompilerEnum::Gcc => "gcc",
            CompilerEnum::Clang => "clang",
            CompilerEnum::BorlandPascal => "borlanddelphi",
            CompilerEnum::BorlandCpp | CompilerEnum::BorlandUnk => "borlandcpp",
            CompilerEnum::Cli => "cli",
            CompilerEnum::Golang => "golang",
            CompilerEnum::Unknown => "unknown",
            // Java's null; no query is made with it
            CompilerEnum::GccVs | CompilerEnum::GccVsClang => "",
        }
    }
}

impl std::fmt::Display for CompilerEnum {
    /// `CompilerEnum.toString()`: the label.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label().unwrap_or("null"))
    }
}

/// `PeLoader.CompilerOpinion`: guesses the compiler that built a PE.
pub struct CompilerOpinion;

const ERR_STRING_BORLAND: &[u8] = b"This program must be run under Win32\r\n$";
const ERR_STRING_GCC_VS: &[u8] = b"This program cannot be run in DOS mode.\r\r\n$";
const ERR_STRING_CLANG: &[u8] = b"This program cannot be run in DOS mode.$";
const ASM16_BORLAND: [u8; 16] =
    [0xBA, 0x10, 0x00, 0x0E, 0x1F, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21, 0x90, 0x90];
const ASM16_GCC_VS_CLANG: [u8; 14] = [0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21];
const THIS_BYTES: &[u8] = b"This";

impl CompilerOpinion {
    /// `CompilerOpinion.compareBytesToChars(byte[], int, char[])`: whether `chars` appears in full
    /// starting at `start` in `bytes`.
    fn compare_bytes_to_chars(bytes: &[u8], start: usize, chars: &[u8]) -> bool {
        if start + chars.len() < bytes.len() {
            chars.iter().zip(&bytes[start..]).all(|(c, b)| c == b)
        } else {
            // Java's loop never runs, leaving `i == 0`, which matches only an empty pattern
            chars.is_empty()
        }
    }

    /// `CompilerOpinion.getOpinion(PortableExecutable, ByteProvider, Program, TaskMonitor,
    /// MessageLog)`; the `Program`, monitor and log Java accepts are unused there as well.
    ///
    /// # Errors
    /// Java's `IOException`: the DOS stub bytes or the DanS words cannot be read.
    pub fn get_opinion(pe: &PortableExecutable, provider: &Rc<dyn ByteProvider>) -> io::Result<CompilerEnum> {
        let mut offset_choice = CompilerEnum::Unknown;
        let mut asm_choice;
        let mut err_string_choice = CompilerEnum::Unknown;
        let br = BinaryReader::new(Rc::clone(provider), true);

        let dh = pe.get_dos_header();
        let Some(nt) = pe.get_nt_header() else { return Ok(CompilerEnum::Unknown) };

        // Check for managed code (.NET)
        let mut cli_reader = BinaryReader::new(Rc::clone(provider), true);
        if nt.get_optional_header().is_cli(nt, &mut cli_reader)? {
            return Ok(CompilerEnum::Cli);
        }

        // Determine based on PE Header offset
        let e_lfanew = dh.e_lfanew();
        if e_lfanew == 0x80 {
            offset_choice = CompilerEnum::GccVs;
        } else if e_lfanew == 0x78 {
            offset_choice = CompilerEnum::Clang;
        } else if e_lfanew >= 0x80 {
            // Check for "DanS"
            let val1 = br.read_int(0x80)?;
            let val2 = br.read_int(0x80 + 4)?;
            if val1 != 0 && val2 != 0 && (val1 ^ val2) == 0x536e_6144 {
                // Rich Image Header is present
                return Ok(CompilerEnum::VisualStudio);
            }
            if e_lfanew == 0x100 {
                offset_choice = CompilerEnum::BorlandPascal; // Could also be Borland-C
            } else if e_lfanew == 0x200 {
                offset_choice = CompilerEnum::BorlandCpp;
            } else if e_lfanew > 0x300 {
                return Ok(CompilerEnum::Unknown);
            }
        } // End PE header offset check

        let asm = provider.read_bytes(0x40, 256)?;
        asm_choice = CompilerEnum::Unknown;
        if asm[..ASM16_BORLAND.len()] == ASM16_BORLAND {
            asm_choice = CompilerEnum::BorlandUnk;
        } else if asm[..ASM16_GCC_VS_CLANG.len()] == ASM16_GCC_VS_CLANG {
            asm_choice = CompilerEnum::GccVsClang;
        }

        // Check for error message
        match asm.windows(THIS_BYTES.len()).position(|w| w == THIS_BYTES) {
            None => asm_choice = CompilerEnum::Unknown,
            Some(err_string_offset) => {
                if Self::compare_bytes_to_chars(&asm, err_string_offset, ERR_STRING_BORLAND) {
                    if offset_choice == CompilerEnum::BorlandCpp || offset_choice == CompilerEnum::BorlandPascal {
                        return Ok(offset_choice);
                    }
                    err_string_choice = CompilerEnum::BorlandUnk;
                } else if Self::compare_bytes_to_chars(&asm, err_string_offset, ERR_STRING_GCC_VS) {
                    err_string_choice = CompilerEnum::GccVs;
                } else if Self::compare_bytes_to_chars(&asm, err_string_offset, ERR_STRING_CLANG) {
                    err_string_choice = CompilerEnum::Clang;
                } else {
                    err_string_choice = CompilerEnum::Unknown;
                }
            }
        }

        // Check for AddressOfStart and PointerToSymbol
        if err_string_choice == CompilerEnum::GccVs && asm_choice == CompilerEnum::GccVsClang && e_lfanew == 0x80 {
            // Trying to determine if we have gcc or old VS
            if Self::is_golang(pe, provider) {
                return Ok(CompilerEnum::Golang);
            }
            // Now look for PointerToSymbols (0 for VS, non-zero for gcc)
            let ptr_sym_table = br.read_int((e_lfanew + 12) as u64)?;
            if ptr_sym_table != 0 {
                return Ok(CompilerEnum::Gcc);
            }
        } else if (offset_choice == CompilerEnum::Clang || err_string_choice == CompilerEnum::Clang)
            && asm_choice == CompilerEnum::GccVsClang
        {
            return Ok(CompilerEnum::Clang);
        } else if err_string_choice == CompilerEnum::Unknown || asm_choice == CompilerEnum::Unknown {
            return Ok(CompilerEnum::Unknown);
        }

        if err_string_choice == CompilerEnum::BorlandUnk || asm_choice == CompilerEnum::BorlandUnk {
            // Pretty sure it's Borland, but didn't get 0x100 or 0x200
            return Ok(CompilerEnum::BorlandUnk);
        }

        // Reaching this point implies that we did not find "DanS and we didn't see the Borland DOS
        // complaint
        let file_header = nt.get_file_header();
        if file_header.get_section_header_by_name("CODE").is_some() {
            // NOTE: Could be Borland-C
            return Ok(CompilerEnum::BorlandPascal);
        }
        if file_header.get_section_header_by_name(".bss").is_some() {
            return Ok(CompilerEnum::Gcc);
        }
        if file_header.get_section_header_by_name(".idata").is_none() {
            // assume VS if .idata not found
            return Ok(CompilerEnum::VisualStudio);
        }
        if file_header.get_section_header_by_name(".tls").is_some() {
            // assume Borland - prefer cpp since CODE segment didn't occur
            return Ok(CompilerEnum::BorlandCpp);
        }
        Ok(CompilerEnum::Unknown)
    }

    /// `CompilerOpinion.isGolang(PortableExecutable, ByteProvider)`: whether the `.text` section
    /// starts with a Go build id or the `.data` section's first 512 bytes hold a Go build info.
    fn is_golang(pe: &PortableExecutable, provider: &Rc<dyn ByteProvider>) -> bool {
        let Some(nt) = pe.get_nt_header() else { return false };
        let file_header = nt.get_file_header();
        let section_data = |name: &str| -> std::option::Option<Vec<u8>> {
            let section = file_header.get_section_header_by_name(name)?;
            let ptr = u64::from(section.get_pointer_to_raw_data() as u32);
            let size = u64::from(section.get_size_of_raw_data() as u32);
            let available = provider.length().saturating_sub(ptr);
            provider.read_bytes(ptr, size.min(available)).ok()
        };
        let mut build_id_present = false;
        if let Some(bytes) = section_data(".text") {
            let mut reader = BinaryReader::from_bytes(bytes, true);
            build_id_present = GoBuildId::read(&mut reader).is_some();
        }
        let mut build_info_present = false;
        if let Some(bytes) = section_data(".data") {
            let section_provider = ByteArrayProvider::new(bytes);
            build_info_present = GoBuildInfo::find_go_build_info_offset(&section_provider, 512) != -1;
        }
        build_id_present || build_info_present
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::seam_stubs::new_string;
    use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
    use crate::format::pe::pe_utils;
    use crate::pcode::utils::sla_format::{build_decoder, tests::dist_sla};
    use crate::program::database::program_db::ProgramDB;
    use crate::program::model::address::DefaultAddressFactory;
    use crate::program::model::lang::sleigh::SleighLanguage;
    use crate::util::task::DummyMonitor;
    use std::path::Path;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pe").join(name)).unwrap()
    }

    fn provider(bytes: Vec<u8>) -> Rc<dyn ByteProvider> {
        Rc::new(ByteArrayProvider::new(bytes))
    }

    #[test]
    fn constants_match_java() {
        assert_eq!(PE_NAME, "Portable Executable (PE)");
        assert_eq!(PeLoader::PE_NAME, PE_NAME);
        assert_eq!(HEADERS, "Headers");
        assert_eq!(PARSE_CLI_HEADERS_OPTION_NAME, "Parse CLI headers (if present)");
        assert_eq!(PeLoader::new().get_name(), PE_NAME);
        assert_eq!(PeLoader::new().get_section_layout(), SectionLayout::File);
    }

    #[test]
    fn library_names_compare_by_file_name_ignoring_case() {
        use std::cmp::Ordering::{Equal, Less};
        let loader = PeLoader::new();
        assert_eq!(loader.compare_library_names("C:\\Windows\\System32\\KERNEL32.DLL", "kernel32.dll"), Equal);
        assert_eq!(loader.compare_library_names("/usr/lib/a.dll", "B.DLL"), Less);
        assert_eq!(loader.compare_library_names("kernel32.dll", "kernel32.dll.mui"), Less);
    }

    #[test]
    fn the_cli_header_option_is_offered_only_for_a_new_program_and_must_be_a_boolean() {
        let loader = PeLoader::new();
        let options = loader.get_default_options(Vec::new(), false);
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].get_name(), PARSE_CLI_HEADERS_OPTION_NAME);
        assert_eq!(options[0].get_value().downcast_ref::<bool>(), Some(&true));
        assert_eq!(options[0].get_arg(), "-parseCliHeaders");
        assert!(loader.get_default_options(Vec::new(), true).is_empty());
        assert_eq!(loader.validate_options(&options), None);
        assert!(should_parse_cli_headers(&options));

        let bad = vec![new_string(PARSE_CLI_HEADERS_OPTION_NAME).value(Box::new("yes".to_string())).build()];
        assert_eq!(
            loader.validate_options(&bad).as_deref(),
            Some("Invalid type for option: Parse CLI headers (if present) - class java.lang.String")
        );
        let off = vec![new_boolean(PARSE_CLI_HEADERS_OPTION_NAME).value(Box::new(false)).build()];
        assert!(!should_parse_cli_headers(&off));
        assert!(should_parse_cli_headers(&[]));
    }

    #[test]
    fn compiler_enum_labels_and_families_are_javas() {
        let expected = [
            (CompilerEnum::VisualStudio, "visualstudio:unknown", "visualstudio"),
            (CompilerEnum::Gcc, "gcc:unknown", "gcc"),
            (CompilerEnum::Clang, "clang:unknown", "clang"),
            (CompilerEnum::BorlandPascal, "borland:pascal", "borlanddelphi"),
            (CompilerEnum::BorlandCpp, "borland:c++", "borlandcpp"),
            (CompilerEnum::BorlandUnk, "borland:unknown", "borlandcpp"),
            (CompilerEnum::Cli, "cli", "cli"),
            (CompilerEnum::Golang, "golang", "golang"),
            (CompilerEnum::Unknown, "unknown", "unknown"),
        ];
        for (compiler, label, family) in expected {
            assert_eq!((compiler.label(), compiler.family()), (Some(label), family));
            assert_eq!(compiler.to_string(), label);
        }
        assert_eq!(CompilerEnum::GccVs.label(), None);
        assert_eq!(CompilerEnum::GccVsClang.label(), None);
    }

    #[test]
    fn compare_bytes_to_chars_needs_the_whole_pattern_inside_the_buffer() {
        let buffer = b"..This program cannot be run in DOS mode.$....";
        assert!(CompilerOpinion::compare_bytes_to_chars(buffer, 2, ERR_STRING_CLANG));
        assert!(!CompilerOpinion::compare_bytes_to_chars(buffer, 2, ERR_STRING_GCC_VS));
        // a pattern that ends exactly at the end of the buffer does not fit (Java's `<`)
        let exact = b"This program must be run under Win32\r\n$";
        assert!(!CompilerOpinion::compare_bytes_to_chars(exact, 0, ERR_STRING_BORLAND));
    }

    #[test]
    fn the_compiler_opinion_of_the_zig_built_fixtures_is_clang() {
        for name in ["funcs-O0.exe", "funcs-O2.exe"] {
            let provider = provider(fixture(name));
            let pe = PortableExecutable::with_options(Rc::clone(&provider), SectionLayout::File, false, false).unwrap();
            assert_eq!(pe.get_dos_header().e_lfanew(), 0x78, "{name}");
            let compiler = CompilerOpinion::get_opinion(&pe, &provider).unwrap();
            assert_eq!(compiler, CompilerEnum::Clang, "{name}");
        }
    }

    #[test]
    fn a_file_shorter_than_four_bytes_is_not_a_pe_and_has_no_load_specs() {
        struct NoApplication;
        impl crate::framework::seam_stubs::ApplicationLayoutLike for NoApplication {
            fn application_properties(&self) -> &dyn crate::framework::application_properties::ApplicationProperties {
                unimplemented!("a file too short to be a PE never reaches the opinion lookup")
            }
            fn application_installation_dir(&self) -> std::option::Option<&crate::generic::jar::ResourceFile> {
                unimplemented!("a file too short to be a PE never reaches the opinion lookup")
            }
        }
        impl Application for NoApplication {
            fn application_layout(&self) -> Box<dyn crate::framework::seam_stubs::ApplicationLayoutLike> {
                Box::new(NoApplication)
            }
            fn current_platform(&self) -> Box<dyn crate::framework::platform::Platform> {
                unimplemented!("a file too short to be a PE never reaches the opinion lookup")
            }
        }
        let service = crate::program::util::default_language_service::DefaultLanguageService::with_providers(std::iter::empty());
        let specs = PeLoader::new().find_supported_load_specs(provider(vec![b'M', b'Z']), &NoApplication, &service).unwrap();
        assert!(specs.is_empty());
    }

    /// The fixture's `.headers.txt` lines that start with `key`, split into fields.
    fn header_lines(name: &str, key: &str) -> Vec<Vec<String>> {
        let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pe").join(name))
            .unwrap();
        text.lines()
            .filter(|l| l.split(' ').next() == Some(key))
            .map(|l| l.split(' ').map(str::to_string).collect())
            .collect()
    }

    fn hex(field: &str) -> i64 {
        i64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap()
    }

    /// `PeLoader.load` on the zig/MinGW-w64 x86-64 `funcs-O0.exe` into a `ProgramDB` on the local
    /// Ghidra distribution's `x86-64.sla` (skipped when absent): the blocks, the image base, the
    /// import references, the TLS callbacks, the entry point and the `.pdata` functions.
    #[test]
    fn comments_at_one_address_are_joined_by_a_newline() {
        use crate::program::model::address::{AddressSpace, AddressSpaceType};
        let at = AddressSpace::new("ram", 64, 1, AddressSpaceType::Ram, 0).address(0x1000);
        let mut comments = PeComments::default();
        comments.set(CommentType::Pre, &at, "first");
        comments.set(CommentType::Pre, &at, "second");
        comments.set(CommentType::Plate, &at, "plate");
        assert_eq!(comments.comments[&(at.clone(), CommentType::Pre)], "first\nsecond");
        assert_eq!(comments.comments[&(at, CommentType::Plate)], "plate");
    }

    /// A MinGW DLL: its exports are external entry points named and numbered (`Ordinal_<n>`), each
    /// with the loader's `0x<rva>  <ordinal>  <name>` comment before it (which the decompiler prints
    /// above the function), and the DLL's entry is `entry`.
    #[test]
    fn load_shapes_o2_dll_exports_with_labels_and_comments() {
        let Some(sla) = dist_sla("x86", "x86-64.sla") else { return };
        let decoder = build_decoder(&sla, Arc::new(DefaultAddressFactory::new(vec![]))).unwrap();
        let language = Arc::new(SleighLanguage::decode(&decoder, "x86:LE:64:default".to_string()).unwrap());
        let db = Arc::new(ProgramDB::new("shapes-O2.dll".into(), language).unwrap());
        let program: Arc<dyn Program> = db.clone();
        let log = Arc::new(MessageLog::new());
        PeLoader::new().load(provider(fixture("shapes-O2.dll")), &program, &[], &log, &DummyMonitor).unwrap();

        let image_base = 0x1_8000_0000_i64;
        assert_eq!(program.get_image_base().unwrap().offset(), image_base);
        let at = |offset: i64| Address::new(program.get_image_base().unwrap().space().clone(), image_base + offset);
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let names_at = |address: &Address| -> Vec<String> {
            symbols.get_symbols(address).unwrap().iter().map(|s| s.get_name().to_string()).collect()
        };
        // ordinals 1 and 3 of the export directory: `_CRT_INIT` and `atexit`
        for (rva, name, ordinal) in [(0x1d30_i64, "_CRT_INIT", 1), (0x2090, "atexit", 3)] {
            let address = at(rva);
            let names = names_at(&address);
            assert!(names.contains(&name.to_string()), "{names:?}");
            assert!(names.contains(&format!("Ordinal_{ordinal}")), "{names:?}");
            assert_eq!(db.get_comment(CommentType::Pre, &address), Some(format!("0x{rva:x}  {ordinal}  {name}")));
        }
        let entry_points: Vec<i64> = symbols.get_external_entry_point_iterator().map(|a| a.offset()).collect();
        assert!(entry_points.contains(&(image_base + 0x1d30)), "an export is an external entry point");
        assert!(names_at(&at(0x1f20)).contains(&"entry".to_string()), "the DLL's entry point is DllMainCRTStartup");
    }

    #[test]
    fn load_funcs_o0_exe_into_program_db_with_real_language() {
        use crate::program::model::mem::Memory;
        use crate::program::model::symbol::{Reference, Symbol};

        let Some(sla) = dist_sla("x86", "x86-64.sla") else { return };
        let decoder = build_decoder(&sla, Arc::new(DefaultAddressFactory::new(vec![]))).unwrap();
        let language = Arc::new(SleighLanguage::decode(&decoder, "x86:LE:64:default".to_string()).unwrap());
        let db = Arc::new(ProgramDB::new("funcs-O0.exe".into(), language).unwrap());
        let program: Arc<dyn Program> = db.clone();
        let log = Arc::new(MessageLog::new());
        let bytes = fixture("funcs-O0.exe");
        PeLoader::new().load(provider(bytes.clone()), &program, &[], &log, &DummyMonitor).unwrap();

        // the image base and the loader's facts
        let image_base = 0x1_4000_0000_i64;
        assert_eq!(program.get_image_base().unwrap().offset(), image_base);
        assert_eq!(program.get_executable_format(), PE_NAME);
        assert_eq!(program.get_compiler(), "clang:unknown");
        let at = |offset: i64| Address::new(program.get_image_base().unwrap().space().clone(), offset);

        // memory blocks: the headers, then one per section at its aligned virtual address and
        // size (the release lays sections out by their aligned values)
        let pe = PortableExecutable::from_bytes(bytes, SectionLayout::File, false, false).unwrap();
        let nt = pe.get_nt_header().unwrap();
        let memory = program.get_memory().unwrap();
        let blocks = memory.get_block_handles();
        let find = |name: &str| {
            blocks
                .iter()
                .find(|b| b.read().unwrap().get_name() == name)
                .unwrap_or_else(|| panic!("no block {name}"))
                .clone()
        };
        let headers = find(HEADERS);
        assert_eq!(headers.read().unwrap().get_start().offset(), image_base);
        assert_eq!(headers.read().unwrap().get_size(), 0x400u64, "SizeOfHeaders");
        assert!(headers.read().unwrap().is_read() && !headers.read().unwrap().is_write());
        assert_eq!(blocks.len(), 1 + nt.get_file_header().get_section_headers().len());
        for section in nt.get_file_header().get_section_headers() {
            let block = find(&section.get_readable_name());
            let block = block.read().unwrap();
            assert_eq!(
                block.get_start().offset(),
                image_base + i64::from(section.get_aligned_virtual_address(nt.get_optional_header())),
                "{}",
                block.get_name()
            );
            let aligned_size = section.get_aligned_virtual_size(nt.get_optional_header(), &MessageLog::new());
            assert_eq!(block.get_size(), u64::from(aligned_size as u32), "{}", block.get_name());
            assert_eq!(aligned_size % 0x1000, 0, "{} is a whole number of pages", block.get_name());
            let flags = section.get_characteristics() as u32;
            assert_eq!(block.is_execute(), flags & SectionFlags::MemExecute.mask() != 0, "{}", block.get_name());
            assert_eq!(block.is_write(), flags & SectionFlags::MemWrite.mask() != 0, "{}", block.get_name());
        }
        // `.data` has 0x200 bytes in the file and 0x1138 in memory, which the release rounds up to
        // two pages: the padding joins its block
        assert_eq!(find(".data").read().unwrap().get_size(), 0x2000u64);
        // `.text` has 0x28176 bytes of virtual size and 0x28200 in the file: the release makes the
        // block 0x29000 bytes (the development snapshot made it 0x28200)
        assert_eq!(find(".text").read().unwrap().get_size(), 0x29000u64);
        let mut byte = [0u8; 1];
        assert_eq!(memory.get_bytes(&at(image_base + 0x37000 + 0x1137), &mut byte), 1);

        // the header structures
        assert!(program.has_defined_data_at(&at(image_base)), "the DOS header");
        assert!(program.has_defined_data_at(&at(image_base + 0x78)), "the NT headers");
        // the data directories: the import descriptors (0x33508), the base relocation blocks
        // (0x3c000), the TLS directory (0x2a0c8) and the debug directory (0x36000)
        for (directory, rva) in [("import", 0x33508_i64), ("base relocation", 0x3c000), ("TLS", 0x2a0c8), ("debug", 0x36000)] {
            assert!(program.has_defined_data_at(&at(image_base + rva)), "the {directory} directory");
        }

        // the entry point, and the TLS callbacks and index
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let entry = at(image_base + 0x15f0);
        let names_at = |address: &Address| -> Vec<(String, SourceType)> {
            symbols.get_symbols(address).unwrap().iter().map(|s| (s.get_name().to_string(), s.get_source())).collect()
        };
        assert!(names_at(&entry).contains(&("entry".to_string(), SourceType::Imported)), "{:?}", names_at(&entry));
        let entry_points: Vec<i64> = symbols.get_external_entry_point_iterator().map(|a| a.offset()).collect();
        assert!(entry_points.contains(&entry.offset()));
        let tls = header_lines("funcs-O0.exe.headers.txt", "tls").remove(0);
        let callbacks = at(hex(&tls[4]));
        for (i, expected) in [0x1400_01670_i64, 0x1400_01700].into_iter().enumerate() {
            let callback = pe_utils::read_unsigned(program.as_ref(), &callbacks.add_wrap(8 * i as i64), 8).unwrap();
            assert_eq!(callback as i64, expected);
            let label = (format!("tls_callback_{i}"), SourceType::Imported);
            assert!(names_at(&at(expected)).contains(&label), "{:?}", names_at(&at(expected)));
            assert!(entry_points.contains(&expected), "tls_callback_{i} is an external entry point");
            assert!(program.has_defined_data_at(&callbacks.add_wrap(8 * i as i64)), "the callback pointer");
        }
        assert_eq!(pe_utils::read_unsigned(program.as_ref(), &callbacks.add_wrap(16), 8), Some(0), "the list ends");
        assert!(names_at(&at(hex(&tls[3]))).contains(&("_tls_index".to_string(), SourceType::Imported)));
        drop(symbols);

        // every import: an external location in its upper-cased DLL, referenced from its IAT slot
        let imports = header_lines("funcs-O0.exe.headers.txt", "import");
        assert!(imports.len() > 30, "{} imports", imports.len());
        let externals = db.get_external_store();
        let externals = externals.read().unwrap();
        for import in &imports {
            let (dll, name, iat) = (&import[1], &import[2], at(image_base + hex(&import[4])));
            let location = externals
                .locations()
                .find(|l| {
                    l.label() == Some(name.as_str())
                        && externals.library(l.library()).is_some_and(|lib| lib.name() == dll.to_uppercase())
                })
                .unwrap_or_else(|| panic!("no external location {dll}::{name}"));
            let data = db.defined_data_at(&iat).unwrap_or_else(|| panic!("no data at the IAT slot of {name}"));
            assert!(data.is_pointer(), "{name}'s IAT slot is a pointer");
            // `new PointerDataType(null, -1, dtm)`: the unsized `pointer`, not a `pointer64`
            assert_eq!(data.data_type().get_name(), "pointer", "{name}'s IAT slot");
            let references: Vec<_> = db.references_from(&iat);
            assert_eq!(references.len(), 1, "{name}: only the external reference");
            assert!(references[0].to_address().is_external_address());
            assert_eq!(references[0].to_address().offset(), i64::from(location.ext_addr()), "{name}");
        }
        drop(externals);

        // every `.pdata` begin address is a function; the entry point and the TLS callbacks take
        // their labels' names, the rest `FUN_<address>`
        let functions = db.get_function_store();
        let functions = functions.read().unwrap();
        let runtime_functions = header_lines("funcs-O0.exe.headers.txt", "runtime_function");
        assert_eq!(runtime_functions.len(), 502);
        for entry in &runtime_functions {
            let begin = at(image_base + hex(&entry[2]));
            assert!(functions.function_at(&begin).is_some(), "no function at {begin}");
        }
        drop(functions);
        assert_eq!(db.function_name_at(&entry).as_deref(), Some("entry"));
        assert_eq!(db.function_name_at(&at(0x1400_01670)).as_deref(), Some("tls_callback_0"));
        assert_eq!(db.function_name_at(&at(0x1400_01000)).as_deref(), Some("FUN_140001000"));

        // every entry's `UNWIND_INFO` is laid down as `PEx64_UnwindInfo` data as long as its
        // header, unwind codes and handler (4 + 2 * codes bytes, then a 4-byte aligned handler
        // address): 10 bytes for three codes, 28 for the one with a handler
        for entry in &runtime_functions {
            let unwind = db
                .defined_data_at(&at(image_base + hex(&entry[4])))
                .unwrap_or_else(|| panic!("no UNWIND_INFO for {entry:?}"));
            assert_eq!(unwind.data_type().get_name(), "PEx64_UnwindInfo", "{entry:?}");
        }
        let length_at = |address: i64| db.defined_data_at(&at(address)).map(|d| d.length());
        assert_eq!(length_at(0x1_4003_3c30), Some(10));
        assert_eq!(length_at(0x1_4003_3c8c), Some(28));
    }
}
