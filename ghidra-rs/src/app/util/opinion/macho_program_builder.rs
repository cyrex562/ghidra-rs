//! Port of `ghidra.app.util.opinion.MachoProgramBuilder`: builds up a Mach-O [`Program`] by
//! parsing the Mach-O headers.
//!
//! # Departures from the Java class
//!
//! * **Memory blocks.** Java creates one block per segment and then splits it as it creates the
//!   blocks of the segment's sections (`Memory.split` + renaming the pieces). The ported
//!   `Memory` has neither `split` nor `MemoryBlock.setName`, so the same partition is computed up
//!   front -- [`BlockPieces`] applies Java's `createMemoryBlock` algorithm (split the outer
//!   block(s) around the new range, then retag everything the range covers) to a list of pending
//!   blocks -- and each piece becomes one block afterwards. The resulting blocks (ranges, names,
//!   permissions, source names, comments, file-bytes backing) are the ones Java's splits leave,
//!   including that a section's block runs on to the next section (see [`BlockPieces::create`]).
//! * **Overlay segments** (a segment with a file range but no VM size, seen in `.dSYM` files)
//!   and `Memory`-backed program-tree fixups are not produced: `ProgramDB` has no program tree
//!   for them yet. The `HEADER` overlay block in the `OTHER` space for a header that lives in no
//!   segment (object files) is created.
//! * **Relocation records and bookmarks.** Every performed relocation is recorded in the
//!   program's relocation table (status, type, the five relocation-info values, the number of
//!   original bytes it changed, the target's description) and a failed or unsupported one puts an
//!   `Error` bookmark of category `Relocations` at its address, as Java does.
//! * **Markup.** The load commands mark up their own data (`LoadCommand.markup`: dyld info
//!   opcodes, the symbol and string tables, function starts, data-in-code entries, the code
//!   signature, ...) through the program database (`markup_support`), the lazy-pointer
//!   section's targets get labels in a namespace per block (`processLazyPointerSection`), and the
//!   Mach-O header, load commands and sections, the pointer / string / float literal sections and
//!   the chained-fixup pointers are marked up. Not done: the `__program_vars` structure
//!   (`markupProgramVars`), thumb pointer fix-ups (`fixupThumbPointers`/`markAsThumb`) and the Go
//!   build-info markup, which need the ARM `TMode` context or Go support the program database
//!   lacks.
//! * `Program.getOptions(PROGRAM_INFO)` strings go to [`ProgramDB::set_program_info`].

use std::io;
use std::rc::Rc;
use std::sync::Arc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::bin::memory_byte_provider::MemoryByteProvider;
use crate::app::util::bin::struct_converter::StructConverter;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::memory_block_utils;
use crate::format::macho::commands::chained::dyld_chained_fixups::{
    fixup_chained_pointers, get_chained_fixups, process_pointer_chain,
};
use crate::format::macho::commands::chained::dyld_chained_fixups_command::DyldChainedFixupsCommand;
use crate::format::macho::commands::chained::dyld_chained_imports::DyldChainedImports;
use crate::format::macho::commands::corrupt_load_command::CorruptLoadCommand;
use crate::format::macho::commands::dyld::binding_table::BindingTable;
use crate::format::macho::commands::dyld::classic_bind_processor::ClassicBindProcessor;
use crate::format::macho::commands::dyld::classic_lazy_bind_processor::ClassicLazyBindProcessor;
use crate::format::macho::commands::dyld_exports_trie_command::DyldExportsTrieCommand;
use crate::format::macho::commands::dyld_info_command::DyldInfoCommand;
use crate::format::macho::commands::dyld_info_command_constants::{
    BIND_SPECIAL_DYLIB_FLAT_LOOKUP, BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE, BIND_SPECIAL_DYLIB_SELF,
    BIND_SPECIAL_DYLIB_WEAK_LOOKUP,
};
use crate::format::macho::commands::dynamic_symbol_table_command::DynamicSymbolTableCommand;
use crate::format::macho::commands::encrypted_information_command::EncryptedInformationCommand;
use crate::format::macho::commands::entry_point_command::EntryPointCommand;
use crate::format::macho::commands::export_trie::ExportEntry;
use crate::format::macho::commands::load_command::LoadCommand;
use crate::format::macho::commands::load_command_kind::LoadCommandKind;
use crate::format::macho::commands::load_command_types::{get_load_command_name, LC_ID_DYLIB, LC_UNIXTHREAD};
use crate::format::macho::commands::segment_names;
use crate::format::macho::commands::sub_framework_command::SubFrameworkCommand;
use crate::format::macho::commands::sub_umbrella_command::SubUmbrellaCommand;
use crate::format::macho::commands::symbol_table_command::SymbolTableCommand;
use crate::format::macho::commands::unsupported_load_command::UnsupportedLoadCommand;
use crate::format::macho::dyld::dyld_chained_ptr::DyldChainType;
use crate::format::macho::dyld::dyld_chained_starts_offsets::DyldChainedStartsOffsets;
use crate::format::macho::dyld::dyld_fixup::DyldFixup;
use crate::format::macho::mach_header::MachHeader;
use crate::format::macho::mach_header_file_types::{self, get_file_type_description, get_file_type_name};
use crate::format::macho::mach_header_flags;
use crate::format::macho::relocation::macho_relocation::MachoRelocation;
use crate::format::macho::relocation::macho_relocation_handler_factory;
use crate::format::macho::relocation_info::RelocationInfo;
use crate::format::macho::section::Section;
use crate::format::macho::section_names;
use crate::format::macho::section_types::{
    S_4BYTE_LITERALS, S_8BYTE_LITERALS, S_CSTRING_LITERALS, S_LAZY_SYMBOL_POINTERS, S_LITERAL_POINTERS,
    S_NON_LAZY_SYMBOL_POINTERS, S_SYMBOL_STUBS, S_ZEROFILL,
};
use crate::format::seam_stubs::MachoProgramBuilder as MachoProgramBuilderSeam;
use crate::program::database::mem::file_bytes::FileBytes;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSpace};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::double_data_type::DoubleDataType;
use crate::program::model::data::float_data_type::FloatDataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::string_data_type::StringDataType;
use crate::program::model::data::terminated_string_data_type::TerminatedStringDataType;
use crate::program::model::listing::library::UNKNOWN as UNKNOWN_LIBRARY;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::mem::MemoryBlockHandle;
use crate::program::model::listing::bookmark_type;
use crate::program::model::reloc::{RelocationResult, RelocationStatus};
use crate::program::database::symbol::namespace_ref::global_namespace;
use crate::program::model::symbol::{DefaultSymbolUtilities, Namespace, Reference, SourceType, SymbolUtilities};
use crate::util::task::TaskMonitor;

/// `MachoProgramBuilder.HEADER_SYMBOL`: the label of the Mach-O header in memory.
pub const HEADER_SYMBOL: &str = "MACH_HEADER";

/// The spacing between symbols that get created in the `EXTERNAL` block
/// (`MachoProgramBuilder.UNDEFINED_SYMBOL_SPACING`). This allows some room for the recreation of
/// external method thunks as they are discovered during analysis.
pub const UNDEFINED_SYMBOL_SPACING: i64 = 0x100;

/// The name `Program.PROGRAM_INFO` gives the relocatable flag (`RelocationTable.RELOCATABLE_PROP_NAME`).
pub const RELOCATABLE_PROP_NAME: &str = "Relocatable";

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// What a pending block's bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PieceData {
    /// The original file bytes, from this file offset.
    File(i64),
    /// Uninitialized (zero-fill) memory.
    Uninitialized,
}

/// One block the program will get: the unit Java's segment blocks are split into.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Piece {
    start: i64,
    length: i64,
    data: PieceData,
    name: String,
    comment: String,
    source: String,
    r: bool,
    w: bool,
    x: bool,
}

impl Piece {
    fn end(&self) -> i64 {
        self.start + self.length - 1
    }
}

/// The blocks of a Mach-O in the making: Java's `createMemoryBlock` -- "the block we wish to
/// create may reside inside an already-created block; if so, split the outer block(s) that
/// encompass it" -- over a list instead of a live `Memory`.
#[derive(Debug, Default)]
struct BlockPieces {
    pieces: Vec<Piece>,
}

impl BlockPieces {
    /// Adds the block `[start, start + length)` the way `MachoProgramBuilder.createMemoryBlock`
    /// does: with no block in its range it is a new block (initialized from the file at
    /// `data_offset`, or uninitialized for `zero_fill`); otherwise the first and last blocks it
    /// intersects are split at its edges and every block in its range takes its attributes (the
    /// bytes stay what they were). Returns whether a block exists at `start` afterwards.
    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        name: &str,
        start: i64,
        data_offset: i64,
        length: i64,
        comment: &str,
        source: &str,
        (r, w, x): (bool, bool, bool),
        zero_fill: bool,
    ) -> bool {
        if length <= 0 {
            return false;
        }
        let end = start + length - 1;
        let intersecting: Vec<usize> =
            (0..self.pieces.len()).filter(|&i| self.pieces[i].start <= end && start <= self.pieces[i].end()).collect();
        if intersecting.is_empty() {
            let data = if zero_fill { PieceData::Uninitialized } else { PieceData::File(data_offset) };
            self.pieces.push(Piece {
                start,
                length,
                data,
                name: name.to_owned(),
                comment: comment.to_owned(),
                source: source.to_owned(),
                r,
                w,
                x,
            });
            self.pieces.sort_by_key(|p| p.start);
            return true;
        }

        // Split the ending block (if necessary), then the starting block. The pieces keep the
        // name, source and comment of the block they were split from.
        //
        // Java splits the starting block first, and then compares the new block's end with the
        // end of the *ending block object* it fetched before splitting. When that is the same
        // block as the starting one, the split has already truncated it to end just before
        // `start`, so the ending split is skipped and the new block keeps everything from
        // `start` to the end of the block it was cut from (a section's block runs on over the
        // alignment padding up to the next section, or to the end of its segment).
        let first = intersecting[0];
        let last = *intersecting.last().expect("not empty");
        let end_block_truncated_by_start_split = last == first && start > self.pieces[first].start;
        if !end_block_truncated_by_start_split && end < self.pieces[last].end() {
            self.split(last, end + 1);
        }
        if start > self.pieces[first].start {
            self.split(first, start);
        }
        for piece in &mut self.pieces {
            if start <= piece.end() && piece.start <= end {
                piece.name = name.to_owned();
                piece.r = r;
                piece.w = w;
                piece.x = x;
                piece.source = source.to_owned();
                piece.comment = comment.to_owned();
            }
        }
        self.pieces.iter().any(|p| p.start == start)
    }

    /// Splits piece `index` at address `at` (which lies inside it, past its start).
    fn split(&mut self, index: usize, at: i64) {
        let piece = &mut self.pieces[index];
        let head = at - piece.start;
        let mut tail = piece.clone();
        tail.start = at;
        tail.length = piece.length - head;
        if let PieceData::File(offset) = piece.data {
            tail.data = PieceData::File(offset + head);
        }
        piece.length = head;
        self.pieces.insert(index + 1, tail);
    }
}

/// Builds up a Mach-O [`Program`] by parsing the Mach-O headers.
pub struct MachoProgramBuilder<'a> {
    program: &'a dyn Program,
    db: &'a ProgramDB,
    provider: Rc<dyn ByteProvider>,
    file_bytes: Arc<dyn FileBytes>,
    log: &'a MessageLog,
    monitor: &'a dyn TaskMonitor,
    header: MachHeader,
    space: Arc<AddressSpace>,
    reader: BinaryReader,
}

impl<'a> MachoProgramBuilder<'a> {
    /// Creates a new builder.
    ///
    /// Java: the protected constructor `MachoProgramBuilder(Program, ByteProvider, FileBytes,
    /// MessageLog, TaskMonitor)`.
    ///
    /// # Errors
    /// If the program is not a [`ProgramDB`] (the builder needs its stores), has no default
    /// address space, or the provider holds no parsable Mach-O header.
    pub fn new(
        program: &'a dyn Program,
        provider: Rc<dyn ByteProvider>,
        file_bytes: Arc<dyn FileBytes>,
        log: &'a MessageLog,
        monitor: &'a dyn TaskMonitor,
    ) -> io::Result<Self> {
        let db = program.as_program_db().ok_or_else(|| io_err("a Mach-O can only be built into a ProgramDB"))?;
        let space = program
            .get_address_factory()
            .and_then(|f| f.get_default_address_space())
            .ok_or_else(|| io_err("program has no default address space"))?;
        let big_endian = program.get_memory().is_some_and(|m| m.is_big_endian());
        let reader = BinaryReader::new(Rc::clone(&provider), !big_endian);
        let header = MachHeader::new(Rc::clone(&provider)).map_err(io_err)?;
        Ok(Self { program, db, provider, file_bytes, log, monitor, header, space, reader })
    }

    /// Builds up a Mach-O [`Program`].
    ///
    /// Java: `MachoProgramBuilder.buildProgram(Program, ByteProvider, FileBytes, MessageLog,
    /// TaskMonitor)`.
    ///
    /// # Errors
    /// Java's `Exception`: a header that does not parse, or a failure the builder does not log
    /// and carry on from.
    pub fn build_program(
        program: &'a dyn Program,
        provider: Rc<dyn ByteProvider>,
        file_bytes: Arc<dyn FileBytes>,
        log: &'a MessageLog,
        monitor: &'a dyn TaskMonitor,
    ) -> io::Result<()> {
        let mut builder = Self::new(program, provider, file_bytes, log, monitor)?;
        builder.build()
    }

    fn build(&mut self) -> io::Result<()> {
        self.monitor.set_message("Completing Mach-O header parsing...");
        self.monitor.set_cancel_enabled(false);
        self.header.parse().map_err(io_err)?;
        self.monitor.set_cancel_enabled(true);

        // Setup memory
        self.set_program_image_base()?;
        let source = self.provider.get_name().unwrap_or_default();
        self.process_memory_blocks(&source, true, true)?;

        // Process load commands
        self.process_entry_point(&source);
        let exports_found = self.process_exports();
        self.process_symbol_tables(!exports_found);
        self.process_stubs();
        self.process_undefined_symbols();
        self.process_absolute_symbols();
        let library_paths = self.process_libraries();
        let chained_fixups = self.process_chained_fixups(&library_paths)?;
        self.process_dyld_info(false, &library_paths);
        self.process_section_relocations();
        self.process_external_relocations();
        self.process_local_relocations();
        self.process_encryption();
        self.process_unsupported_load_commands();
        self.process_corrupt_load_commands();

        // Markup structures
        if let Some(header_addr) = self.setup_header_addr(&source) {
            self.markup_headers(&header_addr);
        }
        self.markup_sections();
        self.markup_load_command_data(&source);
        self.markup_chained_fixups(&chained_fixups);

        // Set program info
        self.set_relocatable_property();
        self.set_program_description();
        Ok(())
    }

    /// `MachoProgramBuilder.setProgramImageBase()`.
    fn set_program_image_base(&self) -> io::Result<()> {
        self.program.set_image_base(self.get_macho_base_address(), true)
    }

    /// The base address of this Mach-O: the address of the start of the Mach-O, not necessarily
    /// the program image base.
    ///
    /// Java: `getMachoBaseAddress()`.
    pub fn get_macho_base_address(&self) -> Address {
        let lowest = self
            .header
            .get_all_segments()
            .into_iter()
            .filter(|segment| segment.get_file_size() > 0)
            .map(|segment| segment.get_vm_address())
            .reduce(|a, b| if (b as u64) < (a as u64) { b } else { a });
        self.space.address(lowest.unwrap_or(0))
    }

    /// Creates memory blocks for the segments and sections of the header.
    ///
    /// `source` names where the blocks came from. `process_sections` splits segments into their
    /// sections; `allow_zero_addr` allows blocks at address 0.
    ///
    /// Java: `processMemoryBlocks(MachHeader, String, boolean, boolean)`.
    fn process_memory_blocks(&self, source: &str, process_sections: bool, allow_zero_addr: bool) -> io::Result<()> {
        if self.header.get_file_type() == mach_header_file_types::MH_DYLIB_STUB as i32 {
            return Ok(());
        }
        let mut pieces = BlockPieces::default();

        // Create memory blocks for segments.
        let segments = self.header.get_all_segments();
        self.monitor.initialize(segments.len() as i64);
        self.monitor.set_message(&format!("Processing segments for {source}..."));
        for segment in &segments {
            self.monitor.increment_progress(1);
            if segment.get_segment_name() == segment_names::PAGEZERO {
                continue;
            }
            let name = segment.get_segment_name();
            let perms = (segment.is_read(), segment.is_write(), segment.is_execute());
            if segment.get_vm_size() > 0 && (allow_zero_addr || segment.get_vm_address() != 0) {
                if segment.get_file_size() > 0
                    && !pieces.create(
                        name,
                        segment.get_vm_address(),
                        segment.get_file_offset(),
                        segment.get_file_size(),
                        name,
                        source,
                        perms,
                        false,
                    )
                {
                    self.log.append_msg(format!(
                        "Failed to create block: {name} 0x{:x} 0x{:x}",
                        segment.get_vm_address(),
                        segment.get_vm_size()
                    ));
                }
                if segment.get_vm_size() > segment.get_file_size() {
                    // Pad the remaining address range with uninitialized data
                    if !pieces.create(
                        name,
                        segment.get_vm_address() + segment.get_file_size(),
                        0,
                        segment.get_vm_size() - segment.get_file_size(),
                        name,
                        source,
                        perms,
                        true,
                    ) {
                        self.log.append_msg(format!(
                            "Failed to create block: {name} 0x{:x} 0x{:x}",
                            segment.get_vm_address(),
                            segment.get_vm_size()
                        ));
                    }
                }
            } else if segment.get_vm_address() != 0 && segment.get_vm_size() == 0 && segment.get_file_size() > 0 {
                self.log.append_msg(format!(
                    "Failed to create overlay block: {name} 0x{:x} 0x{:x}",
                    segment.get_vm_address(),
                    segment.get_vm_size()
                ));
            }
        }

        // Create memory blocks for sections. They will be in the segments we just created, so the
        // segment blocks will be split and possibly replaced.
        if process_sections {
            let sections = self.header.get_all_sections();
            self.monitor.initialize(sections.len() as i64);
            self.monitor.set_message(&format!("Processing sections for {source}..."));
            for section in &sections {
                self.monitor.increment_progress(1);
                if section.get_size() > 0
                    && (section.get_offset() > 0 || section.get_type() as u32 == S_ZEROFILL)
                    && (allow_zero_addr || section.get_address() != 0)
                    && !pieces.create(
                        section.get_section_name(),
                        section.get_address(),
                        i64::from(section.get_offset() as u32),
                        section.get_size(),
                        section.get_segment_name(),
                        source,
                        (section.is_read(), section.is_write(), section.is_execute()),
                        section.get_type() as u32 == S_ZEROFILL,
                    )
                {
                    self.log.append_msg(format!(
                        "Failed to create block: {}.{} 0x{:x} 0x{:x} {source}",
                        section.get_segment_name(),
                        section.get_section_name(),
                        section.get_address(),
                        section.get_size()
                    ));
                }
            }
        }

        for piece in &pieces.pieces {
            self.create_block(piece)?;
        }
        Ok(())
    }

    /// Creates the block of one [`Piece`].
    fn create_block(&self, piece: &Piece) -> io::Result<Option<MemoryBlockHandle>> {
        let start = self.space.address(piece.start);
        let created = match piece.data {
            PieceData::File(offset) => memory_block_utils::create_initialized_block(
                self.program,
                false,
                &piece.name,
                &start,
                &self.file_bytes,
                offset,
                piece.length,
                Some(&piece.comment),
                Some(&piece.source),
                piece.r,
                piece.w,
                piece.x,
                self.log,
            )
            .map_err(io_err)?,
            // Treat zero-fill blocks as uninitialized to save space
            PieceData::Uninitialized => memory_block_utils::create_uninitialized_block(
                self.program,
                false,
                &piece.name,
                &start,
                piece.length,
                Some(&piece.comment),
                Some(&piece.source),
                piece.r,
                piece.w,
                piece.x,
                self.log,
            ),
        };
        if created.is_none() {
            self.log.append_msg(format!(
                "Failed to create block: {} 0x{:x} 0x{:x}",
                piece.name, piece.start, piece.length
            ));
        }
        Ok(created)
    }

    /// Attempts to discover and set the entry point.
    ///
    /// A program may declare multiple entry points to, for example, confuse static analysis
    /// tools. The discovered entry points are sorted by the priority assigned to each type of
    /// load command, and only the one with the highest priority is used.
    ///
    /// Java: `processEntryPoint(String)`.
    fn process_entry_point(&self, source: &str) {
        self.monitor.set_message("Processing entry point...");

        const LC_MAIN_PRIORITY: i32 = 1;
        const LC_UNIX_THREAD_PRIORITY: i32 = 2;
        const LC_THREAD_PRIORITY: i32 = 3;
        let mut priority_map: std::collections::BTreeMap<i32, Vec<Address>> = std::collections::BTreeMap::new();

        for cmd in self.header.get_load_commands_of::<EntryPointCommand>() {
            let offset = cmd.get_entry_offset();
            if offset > 0 {
                if let Some(segment) = self.header.get_segment("__TEXT") {
                    priority_map
                        .entry(LC_MAIN_PRIORITY)
                        .or_default()
                        .push(self.space.address(segment.get_vm_address()).add_wrap(offset));
                }
            }
        }

        for thread_command in self
            .header
            .get_load_commands_of::<crate::format::macho::threadcommand::thread_command::ThreadCommand>()
        {
            let priority = if thread_command.get_command_type() as u32 == LC_UNIXTHREAD {
                LC_UNIX_THREAD_PRIORITY
            } else {
                LC_THREAD_PRIORITY
            };
            let pointer = thread_command.get_initial_instruction_pointer();
            if pointer != -1 {
                priority_map.entry(priority).or_default().push(self.space.address(pointer));
            }
        }

        let mut real_entry_found = false;
        for addr in priority_map.values().flatten() {
            if !real_entry_found {
                self.create_label(addr, "entry");
                self.add_external_entry_point(addr);
                Self::create_one_byte_function(self.program, Some("entry"), addr);
                real_entry_found = true;
            } else {
                self.log.append_msg(format!("Ignoring entry point at {addr} in {source}"));
            }
        }
    }

    /// Creates the exported symbols of the export tries; whether any export was found.
    ///
    /// Java: `processExports(MachHeader)`.
    fn process_exports(&self) -> bool {
        let mut exports: Vec<ExportEntry> = Vec::new();

        // Old way - export tree in DyldInfoCommand
        for command in self.header.get_load_commands_of::<DyldInfoCommand>() {
            exports.extend(command.export_trie().exports_matching(|e| !e.is_re_export()));
        }

        // New way - export tree in DyldExportsTrieCommand
        for command in self.header.get_load_commands_of::<DyldExportsTrieCommand>() {
            exports.extend(command.get_export_trie().exports_matching(|e| !e.is_re_export()));
        }

        if exports.is_empty() {
            return false;
        }

        let Some(text_segment) = self.header.get_segment(segment_names::TEXT) else {
            self.log.append_msg("Cannot process exports, __TEXT segment not found!");
            return false;
        };

        let base_addr = self.space.address(text_segment.get_vm_address());
        self.monitor.initialize(exports.len() as i64);
        self.monitor.set_message("Processing exports...");
        for export in &exports {
            self.monitor.increment_progress(1);
            let name = DefaultSymbolUtilities.replace_invalid_chars(Some(export.name()), true).unwrap_or_default();
            match base_addr.add(export.address() as i64) {
                Ok(export_addr) => self.process_new_export(&export_addr, &name),
                Err(e) => self.log.append_msg(format!("Failed to process export '{}': {e}", export.name())),
            }
        }
        true
    }

    /// Java: `processNewExport(Address, ExportEntry, String)`.
    fn process_new_export(&self, export_addr: &Address, name: &str) {
        self.add_external_entry_point(export_addr);
        if let Err(e) = self.try_create_label(export_addr, name) {
            self.log.append_msg(format!("Unable to create symbol: {e}"));
        }
    }

    /// Creates the labels of the symbol tables' defined symbols.
    ///
    /// Java: `processSymbolTables(MachHeader, boolean)`.
    fn process_symbol_tables(&self, process_exports: bool) {
        for command in self.header.get_load_commands_of::<SymbolTableCommand>() {
            let symbols = command.get_symbols();
            self.monitor.initialize(symbols.len() as i64);
            self.monitor.set_message("Processing symbol tables...");
            for symbol in symbols {
                self.monitor.increment_progress(1);

                if symbol.is_type_prebound_undefined() {
                    continue;
                }
                if symbol.is_lazy_bind() {
                    continue;
                }

                let addr = self.space.address(symbol.get_value());

                if symbol.is_symbolic_debugging() {
                    continue;
                }
                if symbol.is_type_absolute() {
                    continue;
                }
                if symbol.is_type_undefined() {
                    continue;
                }

                // is a re-exported symbol, will be added as an external later
                if symbol.is_indirect() {
                    continue;
                }

                if process_exports && symbol.is_external() {
                    self.add_external_entry_point(&addr);
                }

                let string = symbol.get_string();
                if string.is_empty() {
                    continue;
                }
                let string = DefaultSymbolUtilities.replace_invalid_chars(Some(string), true).unwrap_or_default();

                let exists = self
                    .program
                    .get_symbol_table()
                    .is_some_and(|t| t.get_global_symbol(&string, &addr).ok().flatten().is_some());
                if exists {
                    continue;
                }
                if !symbol.is_external() || process_exports {
                    let primary =
                        self.program.get_symbol_table().and_then(|t| t.get_primary_symbol(&addr).ok().flatten());
                    match self.try_create_label(&addr, &string) {
                        Ok(new_symbol) => {
                            if primary.is_some_and(|p| p.get_name() == "<redacted>") {
                                if let Some(mut table) = self.program.get_symbol_table() {
                                    let _ = table.set_primary_symbol(new_symbol.get_id());
                                }
                            }
                            if symbol.is_external() {
                                self.add_external_entry_point(&addr);
                            }
                        }
                        Err(e) => self.log.append_msg(format!("Unable to create symbol: {e}")),
                    }
                }
            }
        }
    }

    /// Creates a function and thunk to the external function of each symbol stub.
    ///
    /// Java: `processStubs()`.
    fn process_stubs(&self) {
        let Some(symbol_table_command) = self.header.get_first_load_command::<SymbolTableCommand>() else {
            return;
        };
        let Some(dynamic_command) = self.header.get_first_load_command::<DynamicSymbolTableCommand>() else {
            return;
        };
        let indirect_symbols = dynamic_command.get_indirect_symbols();
        if indirect_symbols.is_empty() {
            return;
        }

        for section in self.header.get_all_sections() {
            if self.monitor.is_cancelled() {
                return;
            }
            if section.get_size() == 0 || section.get_type() as u32 != S_SYMBOL_STUBS {
                continue;
            }

            let indirect_symbol_table_index = section.get_reserved1().max(0) as usize;
            let symbol_size = i64::from(section.get_reserved2());
            if symbol_size <= 0 {
                continue;
            }
            let n_symbols = (section.get_size() / symbol_size) as usize;

            let mut start_addr = self.space.address(section.get_address());
            self.monitor.initialize(n_symbols as i64);
            self.monitor.set_message("Processing stubs...");
            for i in indirect_symbol_table_index..indirect_symbol_table_index + n_symbols {
                self.monitor.increment_progress(1);
                let Some(&symbol_index) = indirect_symbols.get(i) else { break };
                let symbol = symbol_table_command.get_symbol_at(symbol_index);
                let name = symbol
                    .filter(|s| !s.get_string().trim().is_empty())
                    .and_then(|s| DefaultSymbolUtilities.replace_invalid_chars(Some(s.get_string()), true));
                let stub_created = Self::create_one_byte_function(self.program, name.as_deref(), &start_addr);
                if let (true, Some(name)) = (stub_created, name.as_deref()) {
                    // addExtLocation(Library.UNKNOWN, name, null, IMPORTED).createFunction() as the
                    // thunked function
                    if let Err(e) = self.db.thunk_function_to_external(&start_addr, None, name, SourceType::Imported) {
                        self.log.append_msg(format!("Unable to thunk stub '{name}': {e}"));
                    }
                }
                start_addr = start_addr.add_wrap(symbol_size);
            }
        }
    }

    /// Creates the `EXTERNAL`-block labels and external locations of the undefined symbols.
    ///
    /// Java: `processUndefinedSymbols()`.
    fn process_undefined_symbols(&self) {
        let mut undefined_symbols: Vec<&str> = Vec::new();
        for command in self.header.get_load_commands_of::<SymbolTableCommand>() {
            if self.monitor.is_cancelled() {
                return;
            }
            let symbols = command.get_symbols();
            self.monitor.initialize(symbols.len() as i64);
            self.monitor.set_message("Collecting undefined symbols...");
            for symbol in symbols {
                self.monitor.increment_progress(1);
                if symbol.is_symbolic_debugging() {
                    continue;
                }
                if symbol.is_type_undefined() {
                    let name = symbol.get_string();
                    let existing = self
                        .program
                        .get_symbol_table()
                        .and_then(|t| t.get_label_or_function_symbols(name).ok())
                        .unwrap_or_default();
                    if existing.is_empty() {
                        // IF IT DOES NOT ALREADY EXIST...
                        undefined_symbols.push(name);
                    }
                }
            }
        }
        if undefined_symbols.is_empty() {
            return;
        }
        let block_size = undefined_symbols.len() as i64 * UNDEFINED_SYMBOL_SPACING;
        match memory_block_utils::add_external_block(self.program, block_size, self.log) {
            Ok(mut addr) => {
                self.monitor.initialize(undefined_symbols.len() as i64);
                self.monitor.set_message("Processing undefined symbols...");
                for symbol in undefined_symbols {
                    self.monitor.increment_progress(1);
                    let name = DefaultSymbolUtilities.replace_invalid_chars(Some(symbol), true).unwrap_or_default();
                    if !name.is_empty() {
                        let created = self.try_create_label(&addr, &name).map(|_| ()).and_then(|()| {
                            self.add_ext_location(None, &name).map_err(io_err)
                        });
                        if let Err(e) = created {
                            self.log.append_msg(format!("Unable to create undefined symbol: {e}"));
                        }
                    }
                    addr = addr.add_wrap(UNDEFINED_SYMBOL_SPACING);
                }
            }
            Err(e) => self.log.append_msg(format!("Unable to create undefined memory block: {e}")),
        }
    }

    /// Creates the `ABSOLUTE` block and the labels of the absolute symbols.
    ///
    /// Java: `processAbsoluteSymbols()`.
    fn process_absolute_symbols(&self) {
        let mut absolute_symbols: Vec<&str> = Vec::new();
        for command in self.header.get_load_commands_of::<SymbolTableCommand>() {
            if self.monitor.is_cancelled() {
                return;
            }
            let symbols = command.get_symbols();
            self.monitor.initialize(symbols.len() as i64);
            self.monitor.set_message("Collecting absolute symbols...");
            for symbol in symbols {
                self.monitor.increment_progress(1);
                if symbol.is_symbolic_debugging() {
                    continue;
                }
                if symbol.is_type_absolute() {
                    absolute_symbols.push(symbol.get_string());
                }
            }
        }
        if absolute_symbols.is_empty() {
            return;
        }
        let address_size = i64::from(self.header.get_address_size());
        let result: io::Result<()> = (|| {
            let mut start = memory_block_utils::get_next_available_address(self.program)?;
            {
                let mut memory = self.program.get_memory_mut().ok_or_else(|| io_err("program has no memory"))?;
                memory
                    .create_uninitialized_block("ABSOLUTE", &start, absolute_symbols.len() as i64 * address_size, false)
                    .map_err(io_err)?;
            }
            self.monitor.initialize(absolute_symbols.len() as i64);
            self.monitor.set_message("Processing absolute symbols...");
            for symbol in &absolute_symbols {
                self.monitor.increment_progress(1);
                let name = DefaultSymbolUtilities.replace_invalid_chars(Some(symbol), true).unwrap_or_default();
                if !name.is_empty() {
                    if let Err(e) = self.try_create_label(&start, &name) {
                        self.log.append_msg(format!("Unable to create absolute symbol: {e}"));
                    }
                }
                start = start.add_wrap(address_size);
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.log.append_msg(format!("Unable to create absolute memory block: {e}"));
        }
    }

    /// Chained fixups, from the chained-fixups load commands or else from the sections with
    /// fixup information; returns the addresses that were fixed up.
    ///
    /// Java: `processChainedFixups(List<String>)`.
    ///
    /// # Errors
    /// If cancelled, or the memory image cannot be read.
    pub fn process_chained_fixups(&mut self, library_paths: &[String]) -> io::Result<Vec<Address>> {
        self.monitor.set_message("Fixing up chained pointers...");

        let imagebase = self.get_macho_base_address();
        let mut fixups: Vec<DyldFixup> = Vec::new();

        let memory = self.program.get_memory().ok_or_else(|| io_err("program has no memory"))?;
        let little_endian = !memory.is_big_endian();

        // First look for a DyldChainedFixupsCommand
        let commands = self.header.get_load_commands_of::<DyldChainedFixupsCommand>();
        if !commands.is_empty() {
            let mem_provider: Rc<dyn ByteProvider> =
                Rc::new(MemoryByteProvider::from_address(Arc::clone(&memory), imagebase.clone()));
            let mem_reader = BinaryReader::new(mem_provider, little_endian);
            for command in commands {
                self.monitor.check_cancelled().map_err(io_err)?;
                let table = self.program.get_symbol_table();
                fixups.extend(
                    command
                        .get_chained_fixups(&mem_reader, imagebase.offset(), table.as_deref(), self.log, self.monitor)
                        .map_err(io_err)?,
                );
            }
        } else {
            // Didn't find a DyldChainedFixupsCommand, so look for the sections with fixup info
            let chain_starts_section = self.header.get_section(segment_names::TEXT, section_names::CHAIN_STARTS);
            let thread_starts_section = self.header.get_section(segment_names::TEXT, section_names::THREAD_STARTS);

            if let Some(section) =
                chain_starts_section.filter(|s| s.get_address() != 0 && s.get_size() != 0)
            {
                self.reader.set_pointer_index(i64::from(section.get_offset() as u32) as u64);
                let chained_starts_offsets = DyldChainedStartsOffsets::new(&mut self.reader)?;
                for &offset in chained_starts_offsets.get_chain_start_offsets() {
                    self.monitor.check_cancelled().map_err(io_err)?;
                    let table = self.program.get_symbol_table();
                    fixups.extend(
                        get_chained_fixups(
                            &self.reader,
                            None,
                            chained_starts_offsets.get_pointer_format(),
                            i64::from(offset),
                            0,
                            0,
                            imagebase.offset(),
                            table.as_deref(),
                            self.log,
                            self.monitor,
                        )
                        .map_err(io_err)?,
                    );
                }
            } else if let Some(section) =
                thread_starts_section.filter(|s| s.get_address() != 0 && s.get_size() != 0)
            {
                let section_start = self.space.address(section.get_address());
                let section_end = section_start.add_wrap(section.get_size() - 1);
                let read_int = |addr: &Address| -> Option<i32> {
                    let mut bytes = [0u8; 4];
                    (memory.get_bytes(addr, &mut bytes) == 4).then(|| {
                        if little_endian { i32::from_le_bytes(bytes) } else { i32::from_be_bytes(bytes) }
                    })
                };
                let next_off_size = i64::from(read_int(&section_start).unwrap_or(0) & 1) * 4 + 4;
                let mut chain_head = section_start.add_wrap(4);
                while chain_head < section_end && !self.monitor.is_cancelled() {
                    let head_start_offset = read_int(&chain_head).unwrap_or(0);
                    if head_start_offset == -1 || head_start_offset == 0 {
                        break;
                    }
                    let chain_start = i64::from(head_start_offset as u32);
                    fixups.extend(
                        process_pointer_chain(
                            &self.reader,
                            chain_start,
                            next_off_size,
                            imagebase.offset(),
                            self.log,
                            self.monitor,
                        )
                        .map_err(io_err)?,
                    );
                    chain_head = chain_head.add_wrap(4);
                }
            }
        }

        fixup_chained_pointers(
            &fixups,
            self.program,
            &imagebase,
            library_paths,
            self.log,
            self.monitor,
            &MachoProgramBuilderStatics,
        )
        .map_err(io_err)
    }

    /// Processes the dyld info (rebases and bindings), and the classic bind information when
    /// `do_classic` and there is no dyld info.
    ///
    /// Java: `processDyldInfo(boolean, List<String>)`.
    fn process_dyld_info(&self, do_classic: bool, library_paths: &[String]) {
        let commands = self.header.get_load_commands_of::<DyldInfoCommand>();
        let command_count = commands.len();
        for command in commands {
            // processRebases: if we ever support rebasing a Mach-O at load time, this should get
            // implemented
            self.process_bindings(command.binding_table(), library_paths);
            self.process_bindings(command.lazy_binding_table(), library_paths);
            self.process_bindings(command.weak_binding_table(), library_paths);
        }

        if command_count == 0 && do_classic {
            let classic_bind = ClassicBindProcessor::new(&self.header, self.program);
            if let Err(e) = classic_bind.process(self.monitor) {
                self.log.append_msg(e.to_string());
            }
            let classic_lazy_bind = ClassicLazyBindProcessor::new(&self.header, self.program);
            if let Err(e) = classic_lazy_bind.process(self.monitor) {
                self.log.append_msg(e.to_string());
            }
        }
    }

    /// Java: `processBindings(BindingTable, List<String>)`.
    fn process_bindings(&self, binding_table: &BindingTable, library_paths: &[String]) {
        let big_endian = self.program.get_memory().is_some_and(|m| m.is_big_endian());
        let imagebase = self.get_macho_base_address();

        let bindings = binding_table.get_bindings();
        let threaded_bindings = binding_table.get_threaded_bindings();
        let segments = self.header.get_all_segments();

        if let Some(threaded_bindings) = threaded_bindings {
            let chained_imports = DyldChainedImports::from_bindings(bindings);
            self.monitor.initialize(threaded_bindings.len() as i64);
            self.monitor.set_message("Processing threaded bindings...");
            for threaded_binding in threaded_bindings {
                self.monitor.increment_progress(1);
                let Some(segment) = segments.get(threaded_binding.get_segment_index() as usize) else {
                    self.log.append_msg(format!(
                        "Threaded binding refers to missing segment {}",
                        threaded_binding.get_segment_index()
                    ));
                    continue;
                };
                let table = self.program.get_symbol_table();
                let fixups = get_chained_fixups(
                    &self.reader,
                    Some(&chained_imports),
                    DyldChainType::Arm64e,
                    segment.get_file_offset(),
                    threaded_binding.get_segment_offset(),
                    0,
                    imagebase.offset(),
                    table.as_deref(),
                    self.log,
                    self.monitor,
                );
                drop(table);
                match fixups {
                    Ok(fixups) => {
                        if let Err(e) = fixup_chained_pointers(
                            &fixups,
                            self.program,
                            &imagebase,
                            library_paths,
                            self.log,
                            self.monitor,
                            &MachoProgramBuilderStatics,
                        ) {
                            self.log.append_exception(&e, &[]);
                        }
                    }
                    Err(e) => self.log.append_exception(&e, &[]),
                }
            }
        } else {
            self.monitor.initialize(bindings.len() as i64);
            self.monitor.set_message("Processing bindings...");
            for binding in bindings {
                self.monitor.increment_progress(1);
                if let Some(opcode) = binding.get_unknown_opcode() {
                    self.log.append_msg(format!("Unknown bind opcode: 0x{opcode:x}"));
                    continue;
                }

                let Some(symbol_name) = binding.get_symbol_name() else { continue };
                let symbols = self
                    .program
                    .get_symbol_table()
                    .and_then(|t| t.get_global_symbols(symbol_name).ok())
                    .unwrap_or_default();
                let Some(symbol) = symbols.first() else { continue };
                let offset = symbol.get_address().offset();
                let bytes: Vec<u8> = match (self.program.get_default_pointer_size() == 8, big_endian) {
                    (true, false) => offset.to_le_bytes().to_vec(),
                    (true, true) => offset.to_be_bytes().to_vec(),
                    (false, false) => (offset as i32).to_le_bytes().to_vec(),
                    (false, true) => (offset as i32).to_be_bytes().to_vec(),
                };
                let Some(segment) = segments.get(binding.get_segment_index() as usize) else {
                    self.log.append_msg(format!("Binding refers to missing segment {}", binding.get_segment_index()));
                    continue;
                };
                let addr = self.space.address(segment.get_vm_address() + binding.get_segment_offset());

                if let Err(e) =
                    Self::fixup_external_library(self.program, library_paths, binding.get_library_ordinal(), symbol.get_name())
                {
                    self.log.append_msg(format!("WARNING: Problem fixing up symbol '{}' - {e}", symbol.get_name()));
                }

                let written = self.program.get_memory_mut().map(|mut m| m.set_bytes(&addr, &bytes));
                let success = matches!(written, Some(Ok(())));
                if !success {
                    self.handle_relocation_error(
                        &addr,
                        &format!("Relocation failure at address {addr}: error accessing memory."),
                    );
                }
                // Java's `finally`: the binding is recorded in the relocation table either way
                if let Some(mut table) = self.program.get_relocation_table() {
                    table.add_with_byte_length(
                        addr,
                        if success { RelocationStatus::Applied } else { RelocationStatus::Failure },
                        binding.get_type(),
                        Vec::new(),
                        bytes.len() as i32,
                        Some(binding.get_symbol_name().unwrap_or_default().to_owned()),
                    );
                }
            }
        }
    }

    /// Lays down the Mach-O header and its load commands as data.
    ///
    /// Java: `markupHeaders(MachHeader, Address)`.
    fn markup_headers(&self, header_addr: &Address) {
        let create = |addr: &Address, data_type: Box<dyn DataType>| -> bool {
            self.db.create_data(addr, Arc::from(data_type)).is_ok()
        };
        let create_string = |addr: Address, length: i32| -> bool {
            self.db.create_data_with_length(&addr, Arc::new(StringDataType::new(None)), length).is_ok()
        };
        let result: Result<(), String> = (|| {
            let header_type = self.header.to_data_type().map_err(|e| e.to_string())?;
            if !create(header_addr, header_type) {
                return Err("the header".into());
            }
            self.try_create_label(header_addr, HEADER_SYMBOL).map_err(|e| e.to_string())?;

            let load_commands = self.header.get_load_commands();
            self.monitor.initialize(load_commands.len() as i64);
            self.monitor.set_message("Marking up header...");
            for kind in load_commands {
                self.monitor.increment_progress(1);
                let load_command = kind.as_load_command();
                let load_command_addr = header_addr
                    .add_wrap(load_command.get_start_index() as i64 - self.header.get_start_index_in_provider() as i64);
                let load_command_data_type = load_command.to_data_type().map_err(|e| e.to_string())?;
                let load_command_length = load_command_data_type.get_length();
                if !create(&load_command_addr, load_command_data_type) {
                    return Err(format!("the {} load command", load_command.get_command_name()));
                }
                self.db.set_comment(
                    &load_command_addr,
                    CommentType::Pre,
                    Some(&get_load_command_name(load_command.get_command_type() as u32)),
                );

                let command_size = load_command.get_command_size();
                match kind {
                    LoadCommandKind::Segment(segment_command) => {
                        self.db.set_comment(
                            &load_command_addr,
                            CommentType::Eol,
                            Some(segment_command.get_segment_name()),
                        );
                        let mut section_offset = i64::from(load_command_length);
                        for section in segment_command.get_sections() {
                            let section_data_type = section.to_data_type().map_err(|e| e.to_string())?;
                            let section_length = i64::from(section_data_type.get_length());
                            let section_addr = load_command_addr.add_wrap(section_offset);
                            if !create(&section_addr, section_data_type) {
                                return Err(format!("section {}", section.get_section_name()));
                            }
                            self.db.set_comment(
                                &section_addr,
                                CommentType::Eol,
                                Some(&format!("{}.{}", section.get_segment_name(), section.get_section_name())),
                            );
                            section_offset += section_length;
                        }
                    }
                    LoadCommandKind::DynamicLinker(c) => {
                        let name = c.get_load_command_string();
                        create_string(
                            load_command_addr.add_wrap(i64::from(name.get_offset())),
                            command_size - name.get_offset(),
                        );
                    }
                    LoadCommandKind::DynamicLibrary(c) => {
                        let name = c.get_dynamic_library().get_name();
                        create_string(
                            load_command_addr.add_wrap(i64::from(name.get_offset())),
                            command_size - name.get_offset(),
                        );
                    }
                    LoadCommandKind::RunPath(c) => {
                        let path = c.get_path();
                        create_string(
                            load_command_addr.add_wrap(i64::from(path.get_offset())),
                            command_size - path.get_offset(),
                        );
                    }
                    LoadCommandKind::SubFramework(c) => {
                        let name = c.get_umbrella_framework_name();
                        create_string(
                            load_command_addr.add_wrap(i64::from(name.get_offset())),
                            command_size - name.get_offset(),
                        );
                    }
                    LoadCommandKind::SubClient(c) => {
                        let name = c.get_client_name();
                        create_string(
                            load_command_addr.add_wrap(i64::from(name.get_offset())),
                            command_size - name.get_offset(),
                        );
                    }
                    LoadCommandKind::SubLibrary(c) => {
                        let name = c.get_sub_library_name();
                        create_string(
                            load_command_addr.add_wrap(i64::from(name.get_offset())),
                            command_size - name.get_offset(),
                        );
                    }
                    LoadCommandKind::SubUmbrella(c) => {
                        let name = c.get_sub_umbrella_framework_name();
                        create_string(
                            load_command_addr.add_wrap(i64::from(name.get_offset())),
                            command_size - name.get_offset(),
                        );
                    }
                    LoadCommandKind::FileSetEntry(c) => {
                        let name = c.get_file_set_entry_id();
                        create_string(
                            load_command_addr.add_wrap(i64::from(name.get_offset())),
                            command_size - name.get_offset(),
                        );
                    }
                    LoadCommandKind::LinkerOption(c) => {
                        let options = c.get_linker_options();
                        let mut offset = i64::from(load_command_length);
                        for (i, option) in options.iter().enumerate() {
                            let addr = load_command_addr.add_wrap(offset);
                            let mut len = option.len() as i64 + 1;
                            if i == options.len() - 1 {
                                // the last option is padded to a 4-byte multiple
                                let end = addr.offset().wrapping_add(len);
                                len = ((end + 3) & !3) - addr.offset();
                            }
                            create_string(addr, len as i32);
                            offset += len;
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.log.append_msg(format!("Error laying down header structures {e}"));
        }
    }

    /// The address of the Mach-O header in memory: the start of the segment that holds file
    /// offset 0. A header outside every segment (object files) gets a `HEADER` overlay block in the
    /// `OTHER` space, backed by the file bytes up to the lowest segment file offset.
    ///
    /// Java: `setupHeaderAddr(Collection<SegmentCommand>, String)`.
    fn setup_header_addr(&self, source: &str) -> Option<Address> {
        let mut lowest_file_offset = i64::MAX;
        // Check to see if the header resides in an existing segment. If it does, we know its address and we are
        // done. Keep track of the lowest file offset for later use.
        for segment in self.header.get_all_segments() {
            if segment.get_file_offset() == 0 && segment.get_file_size() == 0 {
                // Don't consider empty segments (seen in .dSYM/DWARF files)
                continue;
            }
            if segment.get_file_offset() == 0 {
                return Some(self.space.address(segment.get_vm_address()));
            }
            lowest_file_offset = lowest_file_offset.min(segment.get_file_offset());
        }

        // The header did not live in a defined segment. Create a memory region in the OTHER space and copy the
        // header there.
        let header_addr = AddressSpace::other_space().min_address();
        let block = memory_block_utils::create_initialized_block(
            self.program,
            true,
            "HEADER",
            &header_addr,
            &self.file_bytes,
            0,
            lowest_file_offset,
            Some("Header"),
            Some(source),
            false,
            false,
            false,
            self.log,
        )
        .ok()??;
        let start = block.read().unwrap().get_start();
        Some(start)
    }

    /// Marks up the data of the sections by type.
    ///
    /// Java: `markupSections()`.
    fn markup_sections(&self) {
        if self.header.get_file_type() == mach_header_file_types::MH_DYLIB_STUB as i32 {
            return;
        }
        for segment in self.header.get_all_segments() {
            if self.monitor.is_cancelled() {
                return;
            }

            // do not markup sections that are encrypted
            if segment.is_apple_protected() {
                self.log.append_msg(format!(
                    "Warning:  {} contains encrypted segment: {}",
                    Program::get_name(self.program),
                    segment.get_segment_name()
                ));
                continue;
            }

            let sections = segment.get_sections();
            self.monitor.initialize(sections.len() as i64);
            self.monitor.set_message("Marking up sections...");
            for section in sections {
                self.monitor.increment_progress(1);
                if section.get_size() == 0 {
                    continue;
                }
                let Some((start, end)) = self.get_memory_block(section) else { continue };

                let section_type = section.get_type() as u32;
                if section.get_section_name() == section_names::CHAIN_STARTS {
                    let mut reader = BinaryReader::new(Rc::clone(&self.provider), self.reader.is_little_endian());
                    reader.set_pointer_index(i64::from(section.get_offset() as u32) as u64);
                    if let Ok(chained_starts_offsets) = DyldChainedStartsOffsets::new(&mut reader) {
                        if let Ok(data_type) = chained_starts_offsets.to_data_type() {
                            let _ = self.db.create_data(&start, Arc::from(data_type));
                        }
                    }
                } else if section_type == S_CSTRING_LITERALS {
                    self.markup_block(&start, &end, &|| Arc::new(TerminatedStringDataType::new(None)), true);
                } else if section_type == S_4BYTE_LITERALS {
                    self.markup_block(&start, &end, &|| Arc::new(FloatDataType::new(None)), false);
                } else if section_type == S_8BYTE_LITERALS {
                    self.markup_block(&start, &end, &|| Arc::new(DoubleDataType::new(None)), false);
                } else if section_type == S_LITERAL_POINTERS
                    || section_type == S_NON_LAZY_SYMBOL_POINTERS
                    || section_type == S_LAZY_SYMBOL_POINTERS
                {
                    self.markup_block(&start, &end, &PointerDataType::data_type, false);
                }

                if section_type == S_LAZY_SYMBOL_POINTERS {
                    self.process_lazy_pointer_section(&start, &end);
                }
            }
        }
    }

    /// Marks up the data of the load commands (dyld info opcodes, symbol tables, function starts,
    /// code signature, ...).
    ///
    /// Java: `markupLoadCommandData(MachHeader, String)`.
    fn markup_load_command_data(&self, source: &str) {
        let load_commands = self.header.get_load_commands();
        self.monitor.initialize(load_commands.len() as i64);
        self.monitor.set_message("Marking up load command data...");
        for kind in load_commands {
            self.monitor.increment_progress(1);
            if kind.as_load_command().markup(self.program, &self.header, Some(source), self.monitor, self.log).is_err() {
                // Java's `CancelledException` out of `LoadCommand.markup` ends the markup.
                return;
            }
        }
    }

    /// Performs the relocations of every section.
    ///
    /// Java: `processSectionRelocations()`.
    fn process_section_relocations(&self) {
        let mut relocation_map: Vec<(RelocationInfo, Address)> = Vec::new();
        for section in self.header.get_all_sections() {
            if self.monitor.is_cancelled() {
                return;
            }
            let Some((block_start, _)) = self.get_memory_block(section) else {
                if section.get_number_of_relocations() > 0 {
                    self.log.append_msg(format!(
                        "Unable to process relocations for {}. No memory block was created.",
                        section.get_section_name()
                    ));
                }
                continue;
            };
            let relocations = section.get_relocations();
            self.monitor.initialize(relocations.len() as i64);
            self.monitor.set_message("Processing section relocations...");
            for relocation_info in relocations {
                self.monitor.increment_progress(1);
                relocation_map.push((*relocation_info, block_start.add_wrap(i64::from(relocation_info.get_address()))));
            }
        }
        self.perform_relocations(relocation_map);
    }

    /// Performs the external relocations of every dynamic symbol table command.
    ///
    /// Java: `processExternalRelocations()`.
    fn process_external_relocations(&self) {
        let mut relocation_map: Vec<(RelocationInfo, Address)> = Vec::new();
        for command in self.header.get_load_commands_of::<DynamicSymbolTableCommand>() {
            if self.monitor.is_cancelled() {
                return;
            }
            let relocations = command.get_external_relocations();
            self.monitor.initialize(relocations.len() as i64);
            self.monitor.set_message("Processing external relocations...");
            for relocation_info in relocations {
                self.monitor.increment_progress(1);
                relocation_map
                    .push((*relocation_info, self.space.address(i64::from(relocation_info.get_address() as u32))));
            }
        }
        self.perform_relocations(relocation_map);
    }

    /// Performs the local relocations of every dynamic symbol table command.
    ///
    /// Java: `processLocalRelocations()`.
    fn process_local_relocations(&self) {
        self.monitor.set_message("Processing local relocations...");
        let mut relocation_map: Vec<(RelocationInfo, Address)> = Vec::new();
        for command in self.header.get_load_commands_of::<DynamicSymbolTableCommand>() {
            if self.monitor.is_cancelled() {
                return;
            }
            let relocations = command.get_local_relocations();
            self.monitor.initialize(relocations.len() as i64);
            self.monitor.set_message("Processing local relocations...");
            for relocation_info in relocations {
                self.monitor.increment_progress(1);
                relocation_map
                    .push((*relocation_info, self.space.address(i64::from(relocation_info.get_address() as u32))));
            }
        }
        self.perform_relocations(relocation_map);
    }

    /// Records the required libraries (external library names and the program's
    /// `Required Library [n]` properties); returns their paths.
    ///
    /// Java: `processLibraries()`.
    fn process_libraries(&self) -> Vec<String> {
        let mut library_index = 0;
        let mut library_paths = Vec::new();
        let load_commands = self.header.get_load_commands();
        self.monitor.initialize(load_commands.len() as i64);
        self.monitor.set_message("Processing libraries...");
        for kind in load_commands {
            self.monitor.increment_progress(1);

            let library_path: Option<String> = match kind {
                LoadCommandKind::DynamicLibrary(dylib_command)
                    if dylib_command.get_command_type() as u32 != LC_ID_DYLIB =>
                {
                    Some(dylib_command.get_dynamic_library().get_name().get_string().to_owned())
                }
                LoadCommandKind::SubLibrary(sublib_command) => {
                    Some(sublib_command.get_sub_library_name().get_string().to_owned())
                }
                LoadCommandKind::PreboundDynamicLibrary(pbdl_command) => {
                    Some(pbdl_command.get_library_name().to_owned())
                }
                _ => None,
            };

            if let Some(library_path) = library_path {
                let library_name = library_path.rsplit_once('/').map_or(library_path.as_str(), |(_, name)| name);
                if library_name != Program::get_name(self.program) {
                    self.add_library(&library_path);
                    self.db.set_program_info(&Self::get_required_library_property(library_index), &library_path);
                    library_index += 1;
                    library_paths.push(library_path);
                }
            }
        }

        let externals = self.db.get_external_store();
        let mut externals = externals.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if externals.library_named(UNKNOWN_LIBRARY).is_none() {
            let _ = externals.add_library(UNKNOWN_LIBRARY, SourceType::Imported);
        }
        library_paths
    }

    /// The program property naming the `library_index`th required library
    /// (`AbstractLibrarySupportLoader.getRequiredLibraryProperty`).
    pub fn get_required_library_property(library_index: usize) -> String {
        format!("Required Library [{library_index:>4}]")
    }

    /// Logs encrypted block ranges.
    ///
    /// Java: `processEncryption()`.
    fn process_encryption(&self) {
        let commands = self.header.get_load_commands_of::<EncryptedInformationCommand>();
        self.monitor.initialize(commands.len() as i64);
        self.monitor.set_message("Processing encryption...");
        for command in commands {
            self.monitor.increment_progress(1);
            if command.get_crypt_id() != 0 {
                self.log.append_msg(format!(
                    "ENCRYPTION DETECTED: (file offset 0x{:x}, size 0x{:x})",
                    command.get_crypt_offset(),
                    command.get_crypt_size()
                ));
            }
        }
    }

    /// Logs the load commands that have not been implemented.
    ///
    /// Java: `processUnsupportedLoadCommands()`.
    fn process_unsupported_load_commands(&self) {
        let commands = self.header.get_load_commands_of::<UnsupportedLoadCommand>();
        self.monitor.initialize(commands.len() as i64);
        self.monitor.set_message("Processing unsupported load commands...");
        for command in commands {
            self.monitor.increment_progress(1);
            self.log.append_msg(format!(
                "Skipping unsupported load command: {}",
                get_load_command_name(command.get_command_type() as u32)
            ));
        }
    }

    /// Logs the load commands that appear to be corrupt.
    ///
    /// Java: `processCorruptLoadCommands()`.
    fn process_corrupt_load_commands(&self) {
        let commands = self.header.get_load_commands_of::<CorruptLoadCommand>();
        self.monitor.initialize(commands.len() as i64);
        self.monitor.set_message("Processing corrupt load commands...");
        for command in commands {
            self.monitor.increment_progress(1);
            self.log.append_msg(format!(
                "Skipping corrupt load command: {} ({})",
                get_load_command_name(command.get_command_type() as u32),
                command.get_problem()
            ));
        }
    }

    /// Performs the given relocations, in their supplied order.
    ///
    /// Java: `performRelocations(LinkedHashMap<RelocationInfo, Address>)`.
    fn perform_relocations(&self, relocation_map: Vec<(RelocationInfo, Address)>) {
        if relocation_map.is_empty() {
            return;
        }

        let handler = macho_relocation_handler_factory::get_handler(&self.header);
        if handler.is_none() {
            self.log.append_msg(format!("No relocation handler for machine type 0x{:x}", self.header.get_cpu_type()));
        }

        let mut iter = relocation_map.into_iter();
        while let Some((relocation_info, address)) = iter.next() {
            let mut result = RelocationResult::FAILURE;
            let mut target_description = None;
            if let Some(handler) = handler.as_ref() {
                let relocation = if handler.is_paired_relocation(&relocation_info) {
                    match iter.next() {
                        Some((extra, _)) => MachoRelocation::new_paired(
                            self.program,
                            &self.header,
                            address.clone(),
                            relocation_info,
                            extra,
                        ),
                        None => {
                            self.handle_relocation_error(
                                &address,
                                &format!(
                                    "Relocation failure at address {address}: missing the second part of a paired relocation"
                                ),
                            );
                            continue;
                        }
                    }
                } else {
                    MachoRelocation::new(self.program, &self.header, address.clone(), relocation_info)
                };
                match handler.relocate(&relocation) {
                    Ok(handled) => {
                        result = handled;
                        if result.status() == RelocationStatus::Unsupported {
                            self.handle_relocation_error(
                                &address,
                                &format!(
                                    "Relocation type 0x{:x} at address {address} is not supported",
                                    relocation_info.get_type()
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        self.handle_relocation_error(&address, &format!("Relocation failure at address {address}: {e}"));
                    }
                }
                target_description = Some(relocation.get_target_description());
            }
            if let Some(mut table) = self.program.get_relocation_table() {
                table.add_with_byte_length(
                    address,
                    result.status(),
                    relocation_info.get_type(),
                    vec![
                        i64::from(relocation_info.get_value()),
                        i64::from(relocation_info.get_length()),
                        i64::from(relocation_info.is_pc_relocated()),
                        i64::from(relocation_info.is_external()),
                        i64::from(relocation_info.is_scattered()),
                    ],
                    result.byte_length(),
                    target_description,
                );
            }
        }
    }

    /// Handles a relocation error by placing a bookmark and writing to the log.
    ///
    /// Java: `handleRelocationError(Address, String)`.
    fn handle_relocation_error(&self, address: &Address, message: &str) {
        self.db.get_bookmark_store().write().unwrap_or_else(std::sync::PoisonError::into_inner).set_bookmark(
            address,
            bookmark_type::ERROR,
            "Relocations",
            message,
        );
        self.log.append_msg(message);
    }

    /// Java: private `addLibrary(String)`.
    fn add_library(&self, library: &str) {
        let library = DefaultSymbolUtilities.replace_invalid_chars(Some(library), true).unwrap_or_default();
        let externals = self.db.get_external_store();
        let mut externals = externals.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(e) = externals.add_library(&library, SourceType::Imported) {
            self.log.append_msg(format!("Unable to add external library name: {e}"));
        }
    }

    /// The `[start, end]` of the memory block holding `section`'s start address.
    ///
    /// Java: private `getMemoryBlock(Section)`.
    fn get_memory_block(&self, section: &Section) -> Option<(Address, Address)> {
        let memory = self.program.get_memory()?;
        let block = memory.get_block(&self.space.address(section.get_address()))?;
        Some((block.get_start(), block.get_end()))
    }

    /// Creates one `data_type()` data after another from `start` to `end`.
    ///
    /// Java: private `markupBlock(MemoryBlock, DataType)`. `string` says the type is a string
    /// (Java's `TerminatedStringDataType`), whose failure is logged differently.
    fn markup_block(&self, start: &Address, end: &Address, data_type: &dyn Fn() -> Arc<dyn DataType>, string: bool) {
        let mut address = start.clone();
        while !self.monitor.is_cancelled() {
            if address > *end {
                break;
            }
            match self.db.create_data(&address, data_type()) {
                Ok(data) => address = address.add_wrap(data.length() as i64),
                Err(e) => {
                    if string {
                        // Sometimes there are huge strings, like JSON blobs
                        self.log.append_msg(format!("Skipping markup for large string at: {address}"));
                    } else {
                        // May have already been created, by relocation, or chain pointers
                        self.log.append_msg(format!("Skipping markup for existing pointer at: {address}"));
                    }
                    let _ = e;
                    return;
                }
            }
        }
    }

    /// Markup the given chained fixups by creating pointers at their locations, if possible.
    ///
    /// Java: `markupChainedFixups(MachHeader, List<Address>)`.
    fn markup_chained_fixups(&self, chained_fixups: &[Address]) {
        self.monitor.initialize(chained_fixups.len() as i64);
        self.monitor.set_message("Marking up chained fixups...");
        for addr in chained_fixups {
            self.monitor.increment_progress(1);
            // No worries if it fails: something presumably more important was there already
            let _ = self.db.create_data(addr, PointerDataType::data_type());
        }
    }

    /// Java: `setRelocatableProperty()`.
    fn set_relocatable_property(&self) {
        let relocatable = self.header.get_file_type() != mach_header_file_types::MH_EXECUTE as i32;
        self.db.set_program_info(RELOCATABLE_PROP_NAME, &relocatable.to_string());
    }

    /// Java: `setProgramDescription()`.
    fn set_program_description(&self) {
        let file_type = self.header.get_file_type() as u32;
        self.db.set_program_info("Mach-O File Type", &get_file_type_name(file_type));
        self.db.set_program_info("Mach-O File Type Description", &get_file_type_description(file_type));
        for (i, flag) in mach_header_flags::get_flags(self.header.get_flags() as u32).iter().enumerate() {
            self.db.set_program_info(&format!("Mach-O Flag {i}"), flag);
        }
        for (i, umbrella) in self.header.get_load_commands_of::<SubUmbrellaCommand>().iter().enumerate() {
            self.db.set_program_info(
                &format!("Mach-O Sub-umbrella {i}"),
                umbrella.get_sub_umbrella_framework_name().get_string(),
            );
        }
        for (i, framework) in self.header.get_load_commands_of::<SubFrameworkCommand>().iter().enumerate() {
            self.db.set_program_info(
                &format!("Mach-O Sub-framework {i}"),
                framework.get_umbrella_framework_name().get_string(),
            );
        }
    }

    /// Names what the lazy pointers of the section `[start, end]` point to after the pointer's own
    /// symbol: each reference from a data unit in the section gets a label at its destination, in
    /// a namespace named for the memory block it points into. Failures (a pointer with no
    /// symbol, a destination in no block, a duplicate) are ignored, as in Java.
    ///
    /// Java: private `processLazyPointerSection(AddressSetView)`.
    fn process_lazy_pointer_section(&self, start: &Address, end: &Address) {
        for data in self.db.data_summaries(start, end) {
            if self.monitor.is_cancelled() {
                break;
            }
            for reference in self.db.references_from(&data.address) {
                if self.monitor.is_cancelled() {
                    break;
                }
                let _ = self.create_lazy_pointer_label(&reference.from_address(), &reference.to_address());
            }
        }
    }

    /// The body of the `try` in `processLazyPointerSection`: the label at `to`, named for the
    /// primary symbol at `from`, in the namespace named for the block holding `to`.
    fn create_lazy_pointer_label(&self, from: &Address, to: &Address) -> Result<(), String> {
        // the primary symbol of the pointer, a dynamic `PTR_...` data label included
        let from_symbol = self
            .program
            .get_symbol_table()
            .ok_or("program has no symbol table")?
            .get_primary_symbol(from)
            .map_err(|e| e.to_string())?
            .ok_or("no symbol at the pointer")?;
        let block_name = self
            .program
            .get_memory()
            .and_then(|memory| memory.get_block(to))
            .map(|block| block.get_name().to_string())
            .ok_or("no block at the destination")?;
        let namespace = self.create_namespace(&block_name);
        let mut table = self.program.get_symbol_table().ok_or("program has no symbol table")?;
        table
            .create_label_in_namespace(to, from_symbol.get_name(), namespace, SourceType::Imported)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// The namespace named `name` in the global namespace, created if it does not exist; the
    /// global namespace itself (after logging why) if it cannot be.
    ///
    /// Java: protected `createNamespace(String)`.
    fn create_namespace(&self, name: &str) -> Arc<dyn Namespace> {
        let global = self.program.get_global_namespace().unwrap_or_else(global_namespace);
        let created = match self.program.get_symbol_table() {
            Some(mut table) => table
                .get_or_create_name_space(Arc::clone(&global), name, SourceType::Imported)
                .map_err(|e| e.to_string()),
            None => Err("program has no symbol table".to_string()),
        };
        match created {
            Ok(namespace) => namespace,
            Err(e) => {
                self.log.append_msg(format!("Unable to create namespace: {name}"));
                self.log.append_msg(e);
                global
            }
        }
    }

    /// Creates a label, mapping a failure to its message.
    fn try_create_label(&self, addr: &Address, name: &str) -> io::Result<Arc<dyn crate::program::model::symbol::Symbol>> {
        let mut table = self.program.get_symbol_table().ok_or_else(|| io_err("program has no symbol table"))?;
        table.create_label(addr, name, SourceType::Imported)
    }

    /// `createLabel(addr, name, IMPORTED)` where a failure aborts the whole step in Java; logged
    /// here.
    fn create_label(&self, addr: &Address, name: &str) {
        if let Err(e) = self.try_create_label(addr, name) {
            self.log.append_msg(format!("Unable to create symbol: {e}"));
        }
    }

    fn add_external_entry_point(&self, addr: &Address) {
        if let Some(mut table) = self.program.get_symbol_table() {
            let _ = table.add_external_entry_point(addr);
        }
    }

    /// `ExternalManager.addExtLocation(library, name, null, IMPORTED)`: the location (no function)
    /// called `name` in `library` (`None` is `Library.UNKNOWN`), reused when it exists.
    fn add_ext_location(
        &self,
        library: Option<&str>,
        name: &str,
    ) -> Result<(), crate::program::database::external::ExternalError> {
        let factory = self.db.get_language().get_address_factory();
        let externals = self.db.get_external_store();
        let mut externals = externals.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        externals.add_location(library, Some(name), None, SourceType::Imported, &*factory).map(|_| ())
    }

    /// Creates a one-byte function, so that when the code is analyzed, it will be disassembled,
    /// and the function created with the correct body.
    ///
    /// `name` is the function's name (`None` for the default one). Returns whether a function
    /// starts at `address` afterwards: it already did, or it was created. `false` means there was
    /// a problem creating it (Java returns `null`).
    ///
    /// Java: `createOneByteFunction(Program, String, Address)`.
    pub fn create_one_byte_function(program: &dyn Program, name: Option<&str>, address: &Address) -> bool {
        let name = name.filter(|n| !n.is_empty());
        matches!(program.create_one_byte_function(name, address, SourceType::Imported), Some(Ok(())))
    }

    /// Associates the given symbol with the correct external library (fixing the `<EXTERNAL>`
    /// association).
    ///
    /// Java: `fixupExternalLibrary(Program, List<String>, int, String)`.
    ///
    /// # Errors
    /// A library ordinal outside the expected range, a library not in the external program list,
    /// or a symbol that cannot be moved into the library.
    pub fn fixup_external_library(
        program: &dyn Program,
        library_paths: &[String],
        library_ordinal: i32,
        symbol: &str,
    ) -> io::Result<()> {
        match library_ordinal {
            BIND_SPECIAL_DYLIB_SELF
            | BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE
            | BIND_SPECIAL_DYLIB_FLAT_LOOKUP
            | BIND_SPECIAL_DYLIB_WEAK_LOOKUP => return Ok(()),
            _ => {}
        }

        let db = program.as_program_db().ok_or_else(|| io_err("program has no external manager"))?;
        let library_index = library_ordinal - 1;
        if library_index < 0 || library_index as usize >= library_paths.len() {
            return Err(io_err(format!("Library ordinal '{library_ordinal}' outside of expected range")));
        }
        let library_name = DefaultSymbolUtilities
            .replace_invalid_chars(Some(&library_paths[library_index as usize]), true)
            .unwrap_or_default();
        let externals = db.get_external_store();
        let mut externals = externals.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if externals.library_named(&library_name).is_none() {
            return Err(io_err(format!("Library '{library_name}' not found in external program list")));
        }
        let location = externals.unique_location(Some(UNKNOWN_LIBRARY), symbol).map(|l| l.id());
        if let Some(location) = location {
            externals
                .set_location_library(location, &library_name, symbol, SourceType::Imported)
                .map_err(io_err)?;
        }
        Ok(())
    }
}

/// The static helpers of [`MachoProgramBuilder`], as the chained-fixup code sees them (the seam
/// [`crate::format::seam_stubs::MachoProgramBuilder`] stands for Java's static calls).
pub struct MachoProgramBuilderStatics;

impl MachoProgramBuilderSeam for MachoProgramBuilderStatics {
    fn create_one_byte_function(
        &self,
        program: &dyn Program,
        name: &str,
        address: &Address,
    ) -> bool {
        MachoProgramBuilder::create_one_byte_function(program, Some(name), address)
    }

    fn fixup_external_library(
        &self,
        program: &dyn Program,
        library_paths: &[String],
        library_ordinal: i32,
        symbol: &str,
    ) -> io::Result<()> {
        MachoProgramBuilder::fixup_external_library(program, library_paths, library_ordinal, symbol)
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod fixture_tests;
