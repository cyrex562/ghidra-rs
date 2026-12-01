//! Port of `ghidra.app.util.bin.format.elf.info.StandardElfInfoProducer`.
//!
//! Handles marking up and program info for the standard Elf binary sections:
//!
//! * [`NoteAbiTag`], [`NoteGnuBuildId`], [`NoteGnuProperty`]
//! * [`ElfComment`] (not a note)
//! * every `PT_NOTE` segment's notes that no section markup already defined
//!
//! Runs after other `ElfInfoProducer`s that have a normal priority.
//!
//! # Shape
//!
//! Java instantiates producers through the `ClassSearcher` and `init`s them with the
//! `ElfLoadHelper` they keep; the ported [`ElfInfoProducer`](super::elf_info_producer::ElfInfoProducer)
//! trait cannot keep a borrowed helper, and extension-point discovery is a seam in this crate, so
//! [`StandardElfInfoProducer::markup_elf_info`] takes the helper as an argument and
//! `ElfProgramBuilder` calls it directly. As the producer of lowest priority, it is the last
//! thing the loader does.
//!
//! # Not yet ported
//!
//! The `.gnu_debuglink`, `.gnu_debugaltlink` and `.gnu.build.attributes` readers
//! (`GnuDebugLink`, `GnuDebugAltLink`, `GnuBuildAttributes`) are not ported, so their sections
//! are left alone; neither is the `EOL` comment each `PT_NOTE` note gets, as the listing has no
//! comment store.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_program_header_constants::PT_NOTE;
use crate::format::elf::info::elf_comment::ElfComment;
use crate::format::elf::info::elf_info_item::{read_item_from_section, ElfInfoItem};
use crate::format::elf::info::elf_note::ElfNoteBase;
use crate::format::elf::info::note_abi_tag::{self, NoteAbiTag};
use crate::format::elf::info::note_gnu_build_id::{self, NoteGnuBuildId};
use crate::format::elf::info::note_gnu_property::{self, NoteGnuProperty};
use crate::program::model::address::Address;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `StandardElfInfoProducer.ELF_CATEGORYPATH`.
pub fn elf_category_path() -> CategoryPath {
    crate::format::elf::info::elf_note::elf_category_path()
}

/// Marks up the standard ELF info sections.
#[derive(Debug, Default, Clone, Copy)]
pub struct StandardElfInfoProducer;

/// Reads one item from its section's start and marks the program up with it, the way
/// `ElfInfoItem.markupElfInfoItemSection` does.
fn markup_section<T: ElfInfoItem>(
    program: &dyn Program,
    section_name: &str,
    read_func: impl FnOnce(&mut BinaryReader, &dyn Program) -> io::Result<T>,
) {
    if let Some(wrapped) = read_item_from_section(program, section_name, read_func) {
        wrapped.item.markup_program(program, &wrapped.address);
    }
}

impl StandardElfInfoProducer {
    /// Called by the ELF loader to give the producer the opportunity to markup the ELF binary
    /// (`markupElfInfo(TaskMonitor)`).
    ///
    /// # Errors
    /// [`CancelledException`] if the `monitor` is cancelled.
    pub fn markup_elf_info(
        &self,
        helper: &dyn ElfLoadHelper,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let program = helper.get_program();
        let program = program.as_ref();

        monitor.check_cancelled()?;
        markup_section(program, note_abi_tag::SECTION_NAME, NoteAbiTag::read_from);
        monitor.check_cancelled()?;
        markup_section(program, note_gnu_build_id::SECTION_NAME, NoteGnuBuildId::read_from);
        monitor.check_cancelled()?;
        markup_section(program, note_gnu_property::SECTION_NAME, NoteGnuProperty::read_from);
        monitor.check_cancelled()?;
        markup_section(program, ElfComment::SECTION_NAME, ElfComment::read);
        self.markup_pt_note_segments(helper, program, monitor)
    }

    /// Mirrors `markupPtNoteSegments`.
    fn markup_pt_note_segments(
        &self,
        helper: &dyn ElfLoadHelper,
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let Some(memory) = program.get_memory() else { return Ok(()) };
        for header in helper.get_elf_header().get_program_headers_of_type(PT_NOTE as i32) {
            monitor.check_cancelled()?;
            let Some(addr) = helper.find_load_address(header, 0) else {
                helper.log("Failed to identify PT_NOTE load address");
                continue;
            };
            let load_size = header.get_adjusted_load_size();
            if memory.get_block(&addr).is_none() || load_size <= 0 {
                helper.log(&format!("Failed to markup non-loaded PT_NOTE at {addr}"));
                continue;
            }
            let mut bytes = vec![0u8; load_size as usize];
            let read = memory.get_bytes(&addr, &mut bytes);
            bytes.truncate(read);
            let mut reader = BinaryReader::from_bytes(bytes, !memory.is_big_endian());
            if self.markup_pt_note(&mut reader, program, addr.clone(), monitor).is_err() {
                // NOTE: There are some unsupported formats which may throw severe exceptions
                helper.log(&format!("Failed to parse and markup ELF Note starting at {addr}"));
            }
        }
        Ok(())
    }

    /// Mirrors `markupPtNote`: each note that starts on undefined data is typed as its structure.
    fn markup_pt_note(
        &self,
        reader: &mut BinaryReader,
        program: &dyn Program,
        mut note_addr: Address,
        monitor: &dyn TaskMonitor,
    ) -> io::Result<()> {
        while reader.has_next() {
            monitor.check_cancelled().map_err(io::Error::other)?;
            let start = reader.get_pointer_index();
            let note = ElfNoteBase::read(reader)?;
            reader.align(4); // fix any notes with non-aligned size payloads
            let note_length = (reader.get_pointer_index() - start) as i64;

            let undefined = program
                .as_program_db()
                .map(|db| {
                    let listing = db.get_listing_store();
                    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
                    listing.is_undefined(&note_addr, &note_addr)
                })
                .unwrap_or(false);
            if undefined {
                if let Some(structure) = note.to_structure() {
                    // a data conflict is logged by Java and the next note is still tried
                    let _ = program.create_data_clearing_undefined(&note_addr, std::sync::Arc::new(structure));
                }
            }
            note_addr = note_addr.add_no_wrap(note_length).map_err(io::Error::other)?;
        }
        Ok(())
    }
}
