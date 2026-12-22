//! Port of `ghidra.app.util.opinion.CoffLoader` and its subclass `MSCoffLoader`.
//!
//! A loader for COFF files, in practice the relocatable object files (`.o`, `.obj`) of the
//! Microsoft and GNU toolchains: the sections become memory blocks (sections that are all at
//! address 0 are first "fake linked" one after the other, from `0x2000`), the symbol table
//! becomes labels and functions, the undefined symbols get an `EXTERNAL` block, the relocations
//! are applied by the machine's [`CoffRelocationHandler`], and the headers are laid down as data
//! in a `HEADER` overlay block.
//!
//! `MSCoffLoader` differs from `CoffLoader` in three virtual methods only (the format name, the
//! library name comparison, the section alignment), so both are one struct with a
//! [`CoffLoaderKind`].
//!
//! # Departures from the Java class
//!
//! * As for [`PeLoader`](crate::app::util::opinion::pe_loader::PeLoader), the overridden surface
//!   of `AbstractLibrarySupportLoader` is modelled as inherent methods on a standalone struct and
//!   `AbstractProgramLoader.createProgram`'s image base/executable format work is done at the start
//!   of [`load`](CoffLoader::load); `QueryOpinionService.query` takes explicit `app` and
//!   `language_service` parameters.
//! * `symbolsMap` (`Map<CoffSymbol, Symbol>`) is keyed by the symbol's table index, the identity
//!   `CoffFileHeader.getSymbolAtIndex` resolves a relocation's index to.
//! * An optional (a.out) header is not parsed yet (`AoutHeader` is not ported), so a file that has
//!   one fails to load; object files do not.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use crate::app::seam_stubs::{new_boolean, LoadSpec, Option as LoaderOption, QueryResult};
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::memory_block_utils;
use crate::app::util::opinion::abstract_program_loader::value_class;
use crate::app::util::opinion::query_opinion_service;
use crate::format::coff::big_endian_unit_size_byte_swapper_input_stream::BigEndianUnitSizeByteSwapper;
use crate::format::coff::coff_file_header::{CoffFileHeader, CoffFileHeaderError};
use crate::format::coff::coff_section_header::CoffSectionHeader;
use crate::format::coff::coff_symbol_section_number::{N_ABS, N_DEBUG, N_UNDEF};
use crate::format::coff::coff_symbol_storage_class::{C_EXT, C_FCN, C_STAT};
use crate::format::coff::coff_symbol_type::DT_FCN;
use crate::format::coff::relocation::coff_relocation_context::CoffRelocationContext;
use crate::format::coff::relocation::coff_relocation_handler::{CoffRelocationError, CoffRelocationHandler};
use crate::format::coff::relocation::coff_relocation_handler_factory;
use crate::framework::application::Application;
use crate::program::database::mem::file_bytes::FileBytes;
use crate::program::model::address::{Address, AddressSet, AddressSpace};
use crate::program::model::lang::language_service::LanguageService;
use crate::program::model::listing::{bookmark_type, Program};
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::model::reloc::RelocationStatus;
use crate::program::model::symbol::{SourceType, Symbol, SymbolTable};
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// `CoffLoader.COFF_NAME`.
pub const COFF_NAME: &str = "Common Object File Format (COFF)";

/// `MSCoffLoader.MSCOFF_NAME`.
pub const MSCOFF_NAME: &str = "MS Common Object File Format (COFF)";

/// `CoffLoader.FAKE_LINK_OPTION_NAME`.
pub const FAKE_LINK_OPTION_NAME: &str = "Attempt to link sections located at 0x0";

/// `CoffLoader.FAKE_LINK_OPTION_DEFAULT`.
const FAKE_LINK_OPTION_DEFAULT: bool = true;

/// `CoffLoader.EMPTY_START_OFFSET`: where sections start if they are all at zero. This affects
/// object files, and when it is high enough the scalar operand analyzer works with the external
/// symbols laid down.
const EMPTY_START_OFFSET: i32 = 0x2000;

/// `CoffLoader.DEFAULT_ALIGNMENT`: each group of sections with the same name is aligned to this.
const DEFAULT_ALIGNMENT: i32 = 0x100;

/// `SectionHeader.IMAGE_SCN_ALIGN_MASK`.
const IMAGE_SCN_ALIGN_MASK: i32 = 0x00F0_0000;

/// The name of the overlay block the file's headers are mapped to.
const HEADER_BLOCK_NAME: &str = "HEADER";

/// Which of the two Java loader classes a [`CoffLoader`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoffLoaderKind {
    /// `CoffLoader`: COFF files not made by Visual Studio.
    Coff,
    /// `MSCoffLoader`: the Microsoft variant of COFF.
    MsCoff,
}

/// Loader for COFF object files. Port of `CoffLoader` (and `MSCoffLoader`).
#[derive(Debug, Clone, Copy)]
pub struct CoffLoader {
    kind: CoffLoaderKind,
}

impl CoffLoader {
    /// A `CoffLoader`.
    pub fn new() -> Self {
        Self { kind: CoffLoaderKind::Coff }
    }

    /// An `MSCoffLoader`.
    pub fn new_ms() -> Self {
        Self { kind: CoffLoaderKind::MsCoff }
    }

    /// `isMicrosoftFormat()`: true if this loader assumes the Microsoft variant of the COFF format.
    pub fn is_microsoft_format(&self) -> bool {
        self.kind == CoffLoaderKind::MsCoff
    }

    /// `getName()`.
    pub fn get_name(&self) -> &'static str {
        if self.is_microsoft_format() {
            MSCOFF_NAME
        } else {
            COFF_NAME
        }
    }

    /// `getAssociatedFileExtensions()`.
    pub fn get_associated_file_extensions(&self) -> Vec<&'static str> {
        vec!["o", "obj"]
    }

    /// `getLibraryNameComparator()`: `MSCoffLoader` compares library names case-insensitively.
    pub fn compare_library_names(&self, s1: &str, s2: &str) -> std::cmp::Ordering {
        if self.is_microsoft_format() {
            let fold = |s: &str| -> Vec<char> {
                s.chars().map(|c| c.to_uppercase().next().unwrap_or(c)).map(|c| c.to_lowercase().next().unwrap_or(c)).collect()
            };
            fold(s1).cmp(&fold(s2))
        } else {
            s1.cmp(s2)
        }
    }

    /// `getSectionAlignment(CoffSectionHeader)`: `CoffLoader` assumes no alignment information is
    /// stored in the section header; `MSCoffLoader` reads it from the flags, where it is packed as
    /// a 4-bit integer holding `2^(align_bits - 1)`.
    fn get_section_alignment(&self, section: &CoffSectionHeader) -> i32 {
        if !self.is_microsoft_format() {
            return 1;
        }
        let align_bits = (section.flags() & IMAGE_SCN_ALIGN_MASK) >> 20;
        if align_bits == 0 || align_bits >= 0xF {
            return 1;
        }
        1 << (align_bits - 1)
    }

    /// Whether this COFF was produced by Visual Studio: it has a `.drectve` (linker options) or a
    /// `.debug$S` section.
    fn is_visual_studio(header: &CoffFileHeader) -> bool {
        header.sections().iter().any(|s| s.name().starts_with(".drectve") || s.name().starts_with(".debug$S"))
    }

    /// Whether the COFF is CLI (has a `.cormeta` section).
    fn is_cli(header: &CoffFileHeader) -> bool {
        header.sections().iter().any(|s| s.name().starts_with(".cormeta"))
    }

    /// `findSupportedLoadSpecs(ByteProvider)`. See the module docs for why
    /// `app`/`language_service` are explicit parameters.
    pub fn find_supported_load_specs(
        &self,
        provider: Rc<dyn ByteProvider>,
        app: &dyn Application,
        language_service: &dyn LanguageService,
    ) -> io::Result<Vec<LoadSpec>> {
        let mut load_specs = Vec::new();
        let mut header = match CoffFileHeader::from_byte_provider(provider) {
            Ok(header) => header,
            // that's ok, probably not a COFF
            Err(CoffFileHeaderError::Coff(_)) => return Ok(load_specs),
            Err(CoffFileHeaderError::Io(e)) => return Err(e),
        };
        header.parse_section_headers()?;

        if Self::is_visual_studio(&header) != self.is_microsoft_format() {
            // Only one of the CoffLoader/MSCoffLoader will survive this check
            return Ok(load_specs);
        }
        let secondary =
            if Self::is_cli(&header) { "cli".to_string() } else { (i32::from(header.flags()) & 0xffff).to_string() };
        let results: Vec<QueryResult> =
            query_opinion_service::query(app, language_service, self.get_name(), &header.machine_name(), &secondary);
        for result in &results {
            load_specs.push(LoadSpec::from_query_result(header.image_base(self.is_microsoft_format()), result));
        }
        if load_specs.is_empty() {
            load_specs.push(LoadSpec::without_language_compiler_spec(header.image_base(false), true));
        }
        Ok(load_specs)
    }

    /// `getDefaultOptions(...)`: `base_options` (what `super.getDefaultOptions` returns) plus the
    /// fake-link option, which is not offered when loading into an existing program.
    pub fn get_default_options(
        &self,
        base_options: Vec<Box<dyn LoaderOption>>,
        load_into_program: bool,
    ) -> Vec<Box<dyn LoaderOption>> {
        let mut list = base_options;
        if !load_into_program {
            list.push(new_boolean(FAKE_LINK_OPTION_NAME).value(Box::new(FAKE_LINK_OPTION_DEFAULT)).build());
        }
        list
    }

    /// `validateOptions(...)`: the fake-link option must be a boolean. `None` is valid.
    pub fn validate_options(&self, options: &[Box<dyn LoaderOption>]) -> std::option::Option<String> {
        for option in options {
            let name = option.get_name();
            if name == FAKE_LINK_OPTION_NAME && !option.get_value().is::<bool>() {
                return Some(format!("Invalid type for option: {name} - {}", value_class(option.as_ref())));
            }
        }
        None
    }

    /// `performFakeLinking(List<Option>)`.
    fn perform_fake_linking(options: &[Box<dyn LoaderOption>]) -> bool {
        options
            .iter()
            .filter(|o| o.get_name() == FAKE_LINK_OPTION_NAME)
            .filter_map(|o| o.get_value().downcast_ref::<bool>().copied())
            .last()
            .unwrap_or(FAKE_LINK_OPTION_DEFAULT)
    }

    /// `load(Program, ImporterSettings)`: the individual `ImporterSettings` fields Java reads are
    /// explicit parameters.
    ///
    /// # Errors
    /// Java's `IOException` (which also carries its `CoffException` and
    /// `AddressOverflowException`).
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
        let mut header = CoffFileHeader::from_byte_provider(Rc::clone(&provider)).map_err(io::Error::other)?;
        header.parse(monitor).map_err(io::Error::other)?;

        // AbstractProgramLoader.createProgram: the image base the load spec asked for
        let image_base = header.image_base(self.is_microsoft_format());
        if let Some(space) = program.get_address_factory().and_then(|f| f.get_default_address_space()) {
            let base = Address::new(space, image_base);
            if program.get_image_base().as_ref() != Some(&base) {
                program.set_image_base(base, true)?;
            }
        }
        if let Some(db) = program.as_program_db() {
            db.set_executable_format(self.get_name());
        }

        let file_bytes = memory_block_utils::create_file_bytes(program.as_ref(), provider.as_ref(), monitor)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let sections_map = self.process_section_headers(
            provider.as_ref(),
            &mut header,
            program.as_ref(),
            &file_bytes,
            monitor,
            log,
            Self::perform_fake_linking(options),
        )?;
        let symbols_map = self.process_symbols(&header, program.as_ref(), monitor, log, &sections_map);
        self.process_entry_point(&header, program.as_ref(), log);
        self.process_relocations(&header, program, &sections_map, symbols_map, log, monitor);
        self.markup_headers(&header, program.as_ref(), &file_bytes, log, monitor);
        Ok(())
    }

    /// `processEntryPoint(...)`: the optional header's entry becomes the `entry` label and an
    /// external entry point.
    fn process_entry_point(&self, header: &CoffFileHeader, program: &dyn Program, log: &MessageLog) {
        let Some(optional_header) = header.optional_header() else { return };
        let entry = optional_header.get_entry();
        let Some(language) = program.get_language() else { return };
        let address = CoffSectionHeader::get_address_in_space(&*language, i64::from(entry), &language.get_default_space());
        let created = (|| -> io::Result<()> {
            let mut symbols =
                program.get_symbol_table().ok_or_else(|| io::Error::other("program has no symbol table"))?;
            symbols.add_external_entry_point(&address)?;
            symbols.create_label(&address, "entry", SourceType::Imported)?;
            Ok(())
        })();
        if let Err(e) = created {
            log.append_msg(format!("Unable to create entry point symbol at {entry:x}"));
            log.append_msg(format!("\t{e}"));
        }
    }

    /// `processSymbols(...)`: labels for the symbols (`symbols_map`: symbol-table index to symbol),
    /// an address in a fabricated `EXTERNAL` block for each undefined one.
    fn process_symbols(
        &self,
        header: &CoffFileHeader,
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        sections_map: &[Address],
    ) -> HashMap<i64, Arc<dyn Symbol>> {
        let mut symbols_map: HashMap<i64, Arc<dyn Symbol>> = HashMap::new();
        let Some(mut external_address) = self.find_free_address(program) else {
            log.append_msg("Serious problem, there is no memory at all for symbols!");
            return symbols_map;
        };
        let external_address_start = external_address.clone();
        let Some(language) = program.get_language() else { return symbols_map };

        monitor.set_message("Creating Symbols");

        let mut table_index: i64 = 0;
        for symbol in header.symbols() {
            let index = table_index;
            table_index += 1 + i64::from(symbol.auxiliary_count());
            if monitor.is_cancelled() {
                break;
            }
            if symbol.is_section() {
                continue;
            }
            let outcome = (|| -> io::Result<()> {
                let section_num = symbol.section_number();
                if section_num == N_UNDEF {
                    // external symbols
                    let address = external_address.clone();
                    let name = symbol.name();
                    let sym = Self::global_symbol_or_new(program, name, &address)?;
                    symbols_map.insert(index, sym);
                    external_address = external_address.add(i64::from(Self::pointer_size_aligned(external_address.space())))
                        .map_err(io::Error::other)?;
                } else if section_num < N_DEBUG {
                    log.append_msg(format!("Strange symbol {symbol} : {} - from section {section_num}", symbol.basic_type()));
                } else if section_num == N_DEBUG {
                    // skip debug symbols
                } else {
                    let address;
                    if section_num == N_ABS {
                        // absolute symbols: usually corresponds to IO or memory registers
                        let data_space = language.get_default_data_space();
                        address = CoffSectionHeader::get_address_in_space(
                            &*language,
                            i64::from(symbol.value()),
                            &data_space,
                        );
                    } else {
                        // section symbols
                        let section_index = (i32::from(section_num) - 1) as usize;
                        let Some(section) = header.sections().get(section_index) else {
                            return Err(io::Error::other(format!("no section {section_num}")));
                        };
                        if sections_map.get(section_index).is_none() {
                            log.append_msg(format!(
                                "Unable to process symbol {} : {} - could not locate related section.",
                                symbol.name(),
                                symbol.basic_type()
                            ));
                            return Ok(());
                        }
                        address = CoffSectionHeader::get_address(&*language, i64::from(symbol.value()), Some(section));
                    }

                    // These are .bf, .lf and .ef dummy symbols: skip them because their values
                    // don't translate into anything in Ghidra
                    if i32::from(symbol.storage_class()) == C_FCN {
                        return Ok(());
                    }
                    // (Java also builds a prefixed `symName` for C_BLOCK/C_EOS/C_FILE/C_LINE
                    // symbols, but creates the label with the plain name.)

                    let name = symbol.name();
                    let existing_primary_is_primary = {
                        let symbols =
                            program.get_symbol_table().ok_or_else(|| io::Error::other("program has no symbol table"))?;
                        symbols.get_primary_symbol(&address)?.map(|s| s.is_primary())
                    };
                    let sym = Self::global_symbol_or_new(program, name, &address)?;
                    if existing_primary_is_primary != Some(true) || i32::from(symbol.storage_class()) == C_EXT {
                        let mut symbols =
                            program.get_symbol_table().ok_or_else(|| io::Error::other("program has no symbol table"))?;
                        symbols.set_primary_symbol(sym.get_id())?;
                    }
                    if symbol.derived_type(1) == DT_FCN as i32 && i32::from(symbol.storage_class()) != C_STAT {
                        // ONLY DO THIS IF THE SYMBOL IS A FUNCTION!
                        if let Some(mut symbols) = program.get_symbol_table() {
                            symbols.add_external_entry_point(&address)?;
                        }
                        Self::mark_as_function(program, sym.get_name(), &address);
                    }
                    symbols_map.insert(index, sym);
                }
                Ok(())
            })();
            if outcome.is_err() {
                log.append_msg(format!("Unable to create symbol {} at 0x{:x}", symbol.name(), symbol.value()));
            }
        }

        self.create_external_block(program, log, &external_address, &external_address_start);
        symbols_map
    }

    /// `symbolTable.getGlobalSymbol(name, address)`, else `createLabel(address, name, IMPORTED)`.
    fn global_symbol_or_new(program: &dyn Program, name: &str, address: &Address) -> io::Result<Arc<dyn Symbol>> {
        let mut symbols = program.get_symbol_table().ok_or_else(|| io::Error::other("program has no symbol table"))?;
        match symbols.get_global_symbol(name, address)? {
            Some(sym) => Ok(sym),
            None => symbols.create_label(address, name, SourceType::Imported),
        }
    }

    /// `AbstractProgramLoader.markAsFunction(Program, String, Address)`.
    fn mark_as_function(program: &dyn Program, name: &str, entry: &Address) {
        let Some(db) = program.as_program_db() else { return };
        let exists = program.get_function_manager().is_some_and(|f| f.get_function_at(entry).is_some());
        if exists {
            return;
        }
        let body = AddressSet::from_address(entry.clone());
        // InvalidInputException / OverlappingFunctionException are ignored
        let _ = db.create_function(name, entry, &body, SourceType::Imported);
    }

    /// `createExternalBlock(...)`: an artificial, writable block for the external symbols.
    fn create_external_block(
        &self,
        program: &dyn Program,
        log: &MessageLog,
        external_address: &Address,
        external_address_start: &Address,
    ) {
        if external_address_start == external_address {
            return;
        }
        let size = external_address.subtract(external_address_start);
        let block = memory_block_utils::create_uninitialized_block(
            program,
            false,
            EXTERNAL_BLOCK_NAME,
            external_address_start,
            size,
            None,
            None,
            true,
            true,
            false,
            log,
        );
        // Mark block as an artificial fabrication. (Java also defines undefined data over the
        // block, but only in initialized blocks, which this one is not.)
        match block {
            Some(block) => {
                let mut block = block.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                block.set_write(true);
                block.set_artificial(true);
            }
            None => log.append_msg("Error creating external memory block:  - no block was created"),
        }
    }

    /// `findFreeAddress(Program)`: an address past every block, after a gap of `0x1000` and
    /// pointer-size alignment, where the external symbols are laid down.
    fn find_free_address(&self, program: &dyn Program) -> Option<Address> {
        let space = program.get_address_factory()?.get_default_address_space()?;
        let memory = program.get_memory()?;
        // Don't consider overlay blocks for max addr
        let mut max_addr = memory.get_block_handles().first()?.read().ok()?.get_start().get_physical_address();
        for handle in memory.get_block_handles() {
            // get the physical address in case it is an overlay address
            let block_end = handle.read().ok()?.get_end().get_physical_address();
            if block_end > max_addr {
                max_addr = block_end;
            }
        }
        let aligned = i64::from(Self::pointer_size_aligned(&space));
        let mut new_offset = max_addr.offset() % aligned;
        new_offset = aligned - new_offset;
        new_offset += 0x1000;
        max_addr.get_physical_address().add(new_offset).ok()
    }

    /// `getPointerSizeAligned(AddressSpace)`.
    fn pointer_size_aligned(space: &AddressSpace) -> i32 {
        match space.pointer_size() {
            n if n <= 8 => 8,
            n if n <= 16 => 16,
            n if n <= 32 => 32,
            n if n <= 64 => 64,
            n => n,
        }
    }

    /// `processSectionHeaders(...)`: one block per section; the address each section's data was
    /// placed at, by section index.
    #[allow(clippy::too_many_arguments)]
    fn process_section_headers(
        &self,
        provider: &dyn ByteProvider,
        header: &mut CoffFileHeader,
        program: &dyn Program,
        file_bytes: &Arc<dyn FileBytes>,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        perform_fake_linking: bool,
    ) -> io::Result<Vec<Address>> {
        monitor.set_message("Process sections...");
        let language = program.get_language().ok_or_else(|| io::Error::other("program has no language"))?;

        if perform_fake_linking {
            self.possibly_relocate_sections(program, header);
        }

        let mut map = Vec::new();
        for (index, section) in header.sections().iter().enumerate() {
            let section_number = index + 1;
            if monitor.is_cancelled() {
                break;
            }
            let section_size = section.size_in(&*language);
            let mut section_addr = section.physical_address_in(&*language);
            let comment = format!(
                "PhysAddr:0x{:x} Size:0x{:x} Flags:0x{:x}",
                section.physical_address() as u32,
                section_size as u32,
                section.flags() as u32
            );

            let mut block = None;
            if section_size == 0 || section.flags() == 0 {
                log.append_msg(format!("Empty Section, Created Symbol: {}", section.name()));
                // don't create a block, but record the section to get at the address!
                block = program.get_memory().and_then(|m| m.get_block_handle(&section_addr));
                if let Some(mut symbols) = program.get_symbol_table() {
                    // InvalidInputException is unexpected
                    let _ = symbols.create_label(&section_addr, section.name(), SourceType::Imported);
                }
            } else if !section.is_allocated() {
                block = self.create_initialized_block(
                    provider, program, file_bytes, monitor, log, &*language, section_number, section,
                    section_size, &section_addr, &comment, true,
                )?;
                if block.is_some() {
                    log.append_msg(format!("Created Overlay Block: {section} @ {section_addr}"));
                }
            } else if section.is_uninitialized_data() {
                block = memory_block_utils::create_uninitialized_block(
                    program,
                    false,
                    section.name(),
                    &section_addr,
                    i64::from(section_size),
                    Some(&comment),
                    None,
                    section.is_readable(),
                    section.is_writable(),
                    section.is_executable(),
                    log,
                );
                if block.is_some() {
                    log.append_msg(format!("Created Uninitialized Block: {section} @ {section_addr}"));
                }
            } else {
                block = self.create_initialized_block(
                    provider, program, file_bytes, monitor, log, &*language, section_number, section,
                    section_size, &section_addr, &comment, false,
                )?;
                if block.is_some() {
                    log.append_msg(format!("Created Initialized Block: {section} @ {section_addr}"));
                }
            }

            if let Some(block) = block {
                section_addr = block.read().unwrap_or_else(std::sync::PoisonError::into_inner).get_start();
            }
            map.push(section_addr);
        }
        Ok(map)
    }

    /// `createInitializedBlock(...)`: an initialized block (an overlay one, named with the section
    /// number, for a section that is not allocated) over the section's bytes, byte swapped where
    /// the language needs it. A failure is logged and no block is made.
    #[allow(clippy::too_many_arguments)]
    fn create_initialized_block(
        &self,
        provider: &dyn ByteProvider,
        program: &dyn Program,
        file_bytes: &Arc<dyn FileBytes>,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        language: &dyn crate::program::model::lang::Language,
        section_number: usize,
        section: &CoffSectionHeader,
        section_size: i32,
        section_addr: &Address,
        comment: &str,
        is_overlay: bool,
    ) -> io::Result<std::option::Option<crate::program::model::mem::MemoryBlockHandle>> {
        let mut name = section.name().to_string();
        if is_overlay {
            name = format!("{name}-{section_number}");
        }
        let created = if section.is_processed_bytes(language) {
            let unit_size = language.get_default_space().unit_size().max(1) as usize;
            let stream = provider.get_input_stream(section.pointer_to_raw_data() as u32 as u64)?;
            let mut swapped = BigEndianUnitSizeByteSwapper::new(stream, unit_size);
            memory_block_utils::create_initialized_block_from_stream(
                program,
                is_overlay,
                &name,
                section_addr,
                &mut swapped,
                i64::from(section_size),
                Some(comment),
                None,
                section.is_readable(),
                section.is_writable(),
                section.is_executable(),
                log,
                monitor,
            )
        } else {
            memory_block_utils::create_initialized_block(
                program,
                is_overlay,
                &name,
                section_addr,
                file_bytes,
                i64::from(section.pointer_to_raw_data()),
                i64::from(section_size),
                Some(comment),
                None,
                section.is_readable(),
                section.is_writable(),
                section.is_executable(),
                log,
            )
        };
        match created {
            Ok(block) => Ok(block),
            Err(e) => {
                log.append_msg(format!("Unable to create non-loaded block {section}. No memory block was created."));
                log.append_msg(e.to_string());
                Ok(None)
            }
        }
    }

    /// `possiblyRelocateSections(...)`: sections at address 0 are placed one after the other (the
    /// sections of one name together, aligned to 0x100 and then to their own alignment), after the
    /// highest section that has an address, or from [`EMPTY_START_OFFSET`].
    fn possibly_relocate_sections(&self, program: &dyn Program, header: &mut CoffFileHeader) {
        let Some(language) = program.get_language() else { return };
        let mut non_zero: Vec<(i64, i64)> = Vec::new();
        let mut total_zero_section_size: i32 = 0;
        let mut zero_section_sizes: BTreeMap<String, i32> = BTreeMap::new();
        let mut zero_section_offsets: BTreeMap<String, i32> = BTreeMap::new();

        for section in header.sections() {
            let physical_address = section.physical_address();
            let size = section.size_in(&*language);
            if physical_address == 0 {
                // We don't know the exact offset now, so assume worst-case alignment penalty
                let aligned_size = size.wrapping_add(self.get_section_alignment(section)).wrapping_sub(1);
                let entry = zero_section_sizes.entry(section.name().to_string()).or_insert(0);
                *entry = if *entry == 0 { aligned_size } else { entry.wrapping_add(aligned_size) };
                total_zero_section_size = total_zero_section_size.wrapping_add(aligned_size);
            } else if size > 0 {
                let start = i64::from(physical_address);
                let end = start + i64::from(size) - 1;
                if non_zero.iter().any(|&(s, e)| s <= end && start <= e) {
                    Msg::warn(
                        "CoffLoader",
                        &format!(
                            "Section {} overlaps another non-zero section (hope it's going in an overlay!)",
                            section.name()
                        ),
                    );
                }
                non_zero.push((start, end));
            }
        }

        let max_address = non_zero.iter().map(|&(_, e)| e).max();
        let mut offset: i32 = match max_address {
            None => EMPTY_START_OFFSET - 1,
            Some(max) => (max & 0xffff_ffff) as i32,
        };
        let sum = i64::from(offset) + i64::from(total_zero_section_size);
        if sum <= 0x1_0000_0000 {
            offset = offset.wrapping_add(1);
            // Each group of sections with the same name should be aligned at least at 256 bytes
            for (name, size) in &zero_section_sizes {
                offset = offset.wrapping_add(DEFAULT_ALIGNMENT - 1) / DEFAULT_ALIGNMENT * DEFAULT_ALIGNMENT;
                zero_section_offsets.insert(name.clone(), offset);
                offset = offset.wrapping_add(*size);
            }
            for section_index in 0..header.sections().len() {
                let section_number = section_index as i32 + 1;
                let (name, physical_address, size, alignment) = {
                    let section = &header.sections()[section_index];
                    (
                        section.name().to_string(),
                        section.physical_address(),
                        section.size_in(&*language),
                        self.get_section_alignment(section),
                    )
                };
                if physical_address == 0 {
                    let base = zero_section_offsets[&name];
                    offset = base.wrapping_add(alignment).wrapping_sub(1) / alignment * alignment;
                    Self::relocate_section(header, section_index, section_number, offset);
                    zero_section_offsets.insert(name, offset.wrapping_add(size));
                }
            }
        }
    }

    /// `relocateSection(...)`: moves the section and the symbols defined in it.
    fn relocate_section(header: &mut CoffFileHeader, section_index: usize, section_number: i32, offset: i32) {
        header.sections_mut()[section_index].add_offset(offset);
        for symbol in header.symbols_mut() {
            if !symbol.is_section() && i32::from(symbol.section_number()) == section_number {
                symbol.add_offset(offset);
            }
        }
    }

    /// `processRelocations(...)`: applies each section's relocations with the machine's handler
    /// and records them in the relocation table; a failure is logged and bookmarked.
    fn process_relocations(
        &self,
        header: &CoffFileHeader,
        program: &Arc<dyn Program>,
        sections_map: &[Address],
        symbols_map: HashMap<i64, Arc<dyn Symbol>>,
        log: &MessageLog,
        monitor: &dyn TaskMonitor,
    ) {
        let handler: Option<Box<dyn CoffRelocationHandler>> = coff_relocation_handler_factory::get_handler(header);
        if handler.is_none() {
            let msg = format!("No COFF relocation handler for machine type 0x{:x}", header.machine() as u16);
            log.append_msg(&msg);
            Msg::error("MSCoffLoader", &format!("{}: {msg}", Program::get_name(program.as_ref())));
        }
        let symbol_names: HashMap<i64, String> =
            symbols_map.iter().map(|(index, symbol)| (*index, symbol.get_name().to_string())).collect();
        let mut relocation_context = CoffRelocationContext::new(Arc::clone(program), symbols_map);
        let mut failure_count = 0;

        for (index, section) in header.sections().iter().enumerate() {
            if monitor.is_cancelled() {
                break;
            }
            let Some(section_start_addr) = sections_map.get(index) else {
                let reloc_count = section.relocation_count();
                if reloc_count > 0 {
                    failure_count += reloc_count;
                    let msg = format!(
                        "Unable to process {reloc_count} relocations for section {}. No memory block was created.",
                        section.name()
                    );
                    log.append_msg(&msg);
                    Msg::error("MSCoffLoader", &format!("{}: {msg}", Program::get_name(program.as_ref())));
                }
                continue;
            };

            relocation_context.reset_context(section.clone());

            let mut failed_addr: Option<Address> = None;
            for relocation in section.relocations() {
                if monitor.is_cancelled() {
                    break;
                }
                // Sections are defined with physical address while relocations use virtual
                // address. Must adjust relocation address to physical.
                // NOTE: Relocation address offset assumed to always be a byte-offset
                let address = section_start_addr.add_wrap(relocation.address() - i64::from(section.virtual_address()));
                let relocation_type = relocation.relocation_type();

                let mut status = RelocationStatus::Failure;
                let mut byte_length = 0;

                match handler.as_deref() {
                    None => {
                        failure_count += 1;
                        self.handle_relocation_error(program.as_ref(), &address, relocation_type, "No COFF relocation handler");
                    }
                    Some(handler) => {
                        if failed_addr.as_ref() == Some(&address) {
                            // skip relocation if previous failed relocation was at the same
                            // address since it is likely dependent on the previous failed
                            // relocation result
                            failure_count += 1;
                            status = RelocationStatus::Skipped;
                            let message = format!(
                                "Skipped dependent COFF Relocation type 0x{:x} at {address}",
                                relocation_type as u16
                            );
                            Msg::error("MSCoffLoader", &format!("{}: {message}", Program::get_name(program.as_ref())));
                        } else {
                            match handler.relocate(&address, relocation, &mut relocation_context) {
                                Ok(result) => {
                                    status = result.status();
                                    byte_length = result.byte_length();
                                    if status == RelocationStatus::Unsupported {
                                        failure_count += 1;
                                        failed_addr = Some(address.clone());
                                        self.handle_relocation_error(program.as_ref(), &address, relocation_type, "unsupported type");
                                    } else if status == RelocationStatus::Failure {
                                        failure_count += 1;
                                        failed_addr = Some(address.clone());
                                        self.handle_relocation_error(program.as_ref(), &address, relocation_type, "unknown reason");
                                    }
                                }
                                Err(error) => {
                                    failure_count += 1;
                                    failed_addr = Some(address.clone());
                                    let message = match &error {
                                        CoffRelocationError::Memory(_) => "error accessing memory".to_string(),
                                        CoffRelocationError::Relocation(e) => e.message().to_string(),
                                    };
                                    self.handle_relocation_error(program.as_ref(), &address, relocation_type, &message);
                                }
                            }
                        }
                    }
                }

                // The relocation symbol may be null when either not required by a relocation or
                // not found with symbol index
                let symbol_name = symbol_names.get(&relocation.symbol_index()).cloned();
                if let Some(mut table) = program.get_relocation_table() {
                    table.add_with_byte_length(
                        address,
                        status,
                        i32::from(relocation.relocation_type()),
                        vec![relocation.symbol_index()],
                        byte_length,
                        Some(symbol_name.unwrap_or_else(|| "<null>".to_string())),
                    );
                }
            }
        }

        if failure_count != 0 {
            let msg = format!(
                "Failed to process a total of {failure_count} relocations.  See log and error bookmarks for details."
            );
            log.append_msg(&msg);
            Msg::error("MSCoffLoader", &format!("{}: {msg}", Program::get_name(program.as_ref())));
        }
    }

    /// `handleRelocationError(...)`: an error bookmark at `address` and a log entry.
    fn handle_relocation_error(&self, program: &dyn Program, address: &Address, relocation_type: i16, message: &str) {
        let bookmark_message =
            format!("Failed to apply COFF Relocation type 0x{:x}: {message}", relocation_type as u16);
        if let Some(db) = program.as_program_db() {
            db.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                address,
                bookmark_type::ERROR,
                "Relocations",
                &bookmark_message,
            );
        }
        let log_message =
            format!("Failed to apply COFF Relocation type 0x{:x} at {address}: {message}", relocation_type as u16);
        Msg::error("MSCoffLoader", &format!("{}: {log_message}", Program::get_name(program)));
    }

    /// `markupHeaders(...)`: the file header, the optional header and the section headers, as data
    /// in an overlay block (`HEADER`) in the OTHER space.
    fn markup_headers(
        &self,
        header: &CoffFileHeader,
        program: &dyn Program,
        file_bytes: &Arc<dyn FileBytes>,
        log: &MessageLog,
        monitor: &dyn TaskMonitor,
    ) {
        use crate::app::util::bin::struct_converter::StructConverter;
        monitor.set_message("Marking up headers...");
        let result = (|| -> Result<(), String> {
            let mut data_types: BTreeMap<i64, Arc<dyn crate::program::model::data::data_type::DataType>> =
                BTreeMap::new();
            let mut block_size: i64 = 0;

            // Header
            data_types.insert(block_size, Arc::from(header.to_data_type().map_err(|e| e.to_string())?));
            block_size += i64::from(header.sizeof());

            // Optional Header
            if let Some(optional_header) = header.optional_header() {
                data_types.insert(
                    block_size,
                    Arc::from(optional_header.to_data_type().map_err(|e| e.to_string())?),
                );
                block_size += i64::from(header.optional_header_size());
            }

            // Sections
            for section in header.sections() {
                let data_type: Arc<dyn crate::program::model::data::data_type::DataType> =
                    Arc::from(section.to_data_type().map_err(|e| e.to_string())?);
                block_size += i64::from(data_type.get_length());
                data_types.insert(block_size - i64::from(data_type.get_length()), data_type);
            }

            // Create memory block
            let header_space_addr = AddressSpace::other_space().address(0);
            let header_block = memory_block_utils::create_initialized_block(
                program,
                true,
                HEADER_BLOCK_NAME,
                &header_space_addr,
                file_bytes,
                0,
                block_size,
                Some(""),
                Some(""),
                false,
                false,
                false,
                log,
            )
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no header block".to_string())?;
            let addr = header_block.read().unwrap_or_else(std::sync::PoisonError::into_inner).get_start();

            // Create data
            for (offset, data_type) in data_types {
                let at = addr.add(offset).map_err(|e| e.to_string())?;
                program.create_data(&at, data_type).map_err(|e| e.to_string())?;
            }
            Ok(())
        })();
        if result.is_err() {
            log.append_msg("Failed to markup headers");
        }
    }
}

impl Default for CoffLoader {
    fn default() -> Self {
        Self::new()
    }
}

/// Which loader of the two Java classes handles `header`: `MSCoffLoader` for a Visual Studio COFF
/// (one with a `.drectve` or `.debug$S` section), `CoffLoader` for any other (the choice
/// `findSupportedLoadSpecs` of each makes by returning no spec for the other kind).
pub fn loader_for(header: &CoffFileHeader) -> CoffLoader {
    if CoffLoader::is_visual_studio(header) {
        CoffLoader::new_ms()
    } else {
        CoffLoader::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
    use std::rc::Rc;

    fn fixture(name: &str) -> CoffFileHeader {
        let path = format!("{}/tests/fixtures/pe/{name}", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(path).unwrap();
        let mut header = CoffFileHeader::from_byte_provider(Rc::new(ByteArrayProvider::new(bytes))).unwrap();
        header.parse(&crate::util::task::DummyMonitor).unwrap();
        header
    }

    #[test]
    fn microsoft_objects_pick_the_ms_loader() {
        // zig's MinGW-ABI objects carry `.debug$S`, so stock selects "MS Common Object File Format (COFF)"
        for name in ["shapes-O2.obj", "shapes-x86-O2.obj"] {
            let header = fixture(name);
            let loader = loader_for(&header);
            assert!(loader.is_microsoft_format(), "{name}");
            assert_eq!(loader.get_name(), MSCOFF_NAME);
            assert_eq!(loader.get_associated_file_extensions(), ["o", "obj"]);
        }
        assert_eq!(CoffLoader::new().get_name(), COFF_NAME);
    }

    #[test]
    fn ms_alignment_is_packed_in_the_section_flags() {
        let header = fixture("shapes-O2.obj");
        let ms = CoffLoader::new_ms();
        let plain = CoffLoader::new();
        let text = header.sections().iter().find(|s| s.name() == ".text").unwrap();
        // IMAGE_SCN_ALIGN_16BYTES is 5 << 20: 1 << (5 - 1)
        assert_eq!((text.flags() & IMAGE_SCN_ALIGN_MASK) >> 20, 5);
        assert_eq!(ms.get_section_alignment(text), 16);
        assert_eq!(plain.get_section_alignment(text), 1);
    }

    #[test]
    fn library_names_compare_case_insensitively_only_for_ms() {
        use std::cmp::Ordering;
        assert_eq!(CoffLoader::new_ms().compare_library_names("Kernel32", "KERNEL32"), Ordering::Equal);
        assert_ne!(CoffLoader::new().compare_library_names("Kernel32", "KERNEL32"), Ordering::Equal);
    }

    #[test]
    fn fake_link_option_is_offered_only_for_a_new_program_and_must_be_boolean() {
        let loader = CoffLoader::new_ms();
        let options = loader.get_default_options(Vec::new(), false);
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].get_name(), FAKE_LINK_OPTION_NAME);
        assert!(CoffLoader::perform_fake_linking(&options));
        assert!(loader.validate_options(&options).is_none());
        assert!(loader.get_default_options(Vec::new(), true).is_empty());
        let bad = vec![new_boolean(FAKE_LINK_OPTION_NAME).value(Box::new(7i32)).build()];
        assert!(loader.validate_options(&bad).is_some());
    }

    #[test]
    fn section_headers_and_relocations_of_the_object_are_read() {
        let header = fixture("shapes-O2.obj");
        assert_eq!(header.sections().len(), 9);
        let text = header.sections().iter().find(|s| s.name() == ".text").unwrap();
        assert!(!text.relocations().is_empty());
        assert!(header.symbols().iter().any(|s| s.name() == "point_dist2"));
    }
}
