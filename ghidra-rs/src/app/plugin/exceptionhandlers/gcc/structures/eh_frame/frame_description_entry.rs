//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame.FrameDescriptionEntry`.
//!
//! A Frame Description Entry (FDE) describes the stack call frame, in particular, how to restore
//! registers. Taken from binutils-2.14.90.0.4/bfd/elf-bfd.h, the layout is a length dword, the
//! pointer back to the CIE, the encoded start and range of the code it covers, the augmentation
//! data (its length and bytes) and the call frame instructions.
//!
//! # Divergences from the Java
//!
//! * The "no value" `Address` fields (`Address.NO_ADDRESS`, `null`) are `Option`s.
//! * A PC range that is negative, which leaves Java with a `null` next address and the range's
//!   end unset (`NO_ADDRESS`), is reported as an [`ExceptionHandlerFrameException`]: the
//!   ported [`AddressRange`] cannot have the sentinel as an end.
//! * `AddressOutOfBoundsException` is [`CieSourceError::AddressOutOfBounds`].
//! * The function at the start of the FDE's range is not created: the 12.2 release only schedules
//!   disassembly there when no function exists (see [`FrameDescriptionEntry::create`]), as a
//!   [`DeferredAnalysis`] request on the program, since an analyzer is not handed the manager.
//! * `region.setFrameDescriptorEntry(this)` hands the region a copy of the entry (the entry the
//!   caller holds goes on to supply the next address), made once the entry's fields are final.

use std::sync::Arc;

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::cmd::data::CreateArrayCmd;
use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::{
    add_memory_reference, address_to_string, create_and_comment_data, create_data, dword_data_type, label_address,
};
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_utils::{read_bytes, read_dword, read_qword, read_uleb128_info};
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, CieSource, CieSourceError, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::sections::DebugFrameSection;
use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::Cie;
use crate::app::plugin::exceptionhandlers::gcc::structures::gccexcepttable::LSDATable;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_eh_decoder::default_space;
use crate::app::plugin::exceptionhandlers::gcc::{DwarfDecodeContext, ExceptionHandlerFrameException, RegionDescriptor};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::program::database::program_db::{DeferredAnalysis, ProgramDB};
use crate::program::model::address::{Address, AddressRange, AddressSet};
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::qword_data_type::QWordDataType;
use crate::program::model::data::unsigned_leb128_data_type::UnsignedLeb128DataType;
use crate::program::model::data::word_data_type::WordDataType;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::symbol::RefType;
use crate::util::msg::Msg;
use crate::util::task::{DummyMonitor, TaskMonitor};

const DWORD_LEN: i32 = 4;
const QWORD_LEN: i32 = 8;
const BYTE_LEN: i32 = 1;

/// A Frame Description Entry.
///
/// Port of `class FrameDescriptionEntry extends GccAnalysisClass`.
#[derive(Debug, Clone)]
pub struct FrameDescriptionEntry {
    augmentation_data: Vec<u8>,
    augmentation_data_ex: Vec<u8>,
    call_frame_instructions: Vec<u8>,
    has_ext_length: bool,
    end_of_frame: bool,
    int_length: i32,
    int_ptr: i32,
    int_augmentation_data_length: i32,
    int_augmentation_data_ex_length: i32,
    int_pc_range: i32,
    cur_size: i32,

    cie: Option<Arc<Cie>>,

    base_address: Option<Address>,

    cie_augmentation_string: Option<String>,
    next_address: Option<Address>,

    pc_begin_addr: Option<Address>,
    pc_end_addr: Option<Address>,

    augmentation_data_addr: Option<Address>,
    augmentation_data_ex_addr: Option<Address>,
}

impl FrameDescriptionEntry {
    /// Constructor for a frame descriptor entry.
    ///
    /// Note: [`create`](Self::create) must be called after constructing a
    /// `FrameDescriptionEntry` to associate it with an address before any of its getters are
    /// called.
    pub fn new() -> Self {
        FrameDescriptionEntry {
            augmentation_data: Vec::new(),
            augmentation_data_ex: Vec::new(),
            call_frame_instructions: Vec::new(),
            has_ext_length: false,
            end_of_frame: false,
            int_length: 0,
            int_ptr: 0,
            int_augmentation_data_length: 0,
            int_augmentation_data_ex_length: 0,
            int_pc_range: 0,
            cur_size: 0,
            cie: None,
            base_address: None,
            cie_augmentation_string: None,
            next_address: None,
            pc_begin_addr: None,
            pc_end_addr: None,
            augmentation_data_addr: None,
            augmentation_data_ex_addr: None,
        }
    }

    /// The number of bytes an address-sized value takes in the default address space (3 uses 4
    /// bytes, 5 through 7 use 8): `getPointerDecodeSize`.
    fn get_pointer_decode_size(program: &ProgramDB) -> i32 {
        let pointer_size = default_space(program).map_or(8, |space| space.pointer_size());
        match pointer_size {
            3 => 4,
            5..=7 => 8,
            other => other,
        }
    }

    /// The data type of an address-sized value: `getAddressSizeDataType`.
    fn get_address_size_data_type(program: &ProgramDB) -> EhResult<Arc<dyn DataType>> {
        let pointer_decode_size = Self::get_pointer_decode_size(program);
        match pointer_decode_size {
            2 => Ok(WordDataType::data_type()),
            4 => Ok(DWordDataType::data_type()),
            8 => Ok(QWordDataType::data_type()),
            other => Err(ExceptionHandlerFrameException::with_message(format!("Unhandled pointer size -- {other} bytes")).into()),
        }
    }

    /// Creates the FDE Length field at the specified address and returns the address immediately
    /// following it.
    fn create_fde_length(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        create_and_comment_data(program, addr, dword_data_type(), "(FDE) Length", CommentType::Eol);
        self.int_length = read_dword(program, addr)? as i32;

        address_add(addr, i64::from(DWORD_LEN))
    }

    /// Creates the pointer to this FDE's associated CIE and returns the address immediately
    /// following it.
    ///
    /// # Errors
    /// [`ExceptionHandlerFrameException`] if the pointer is invalid.
    fn create_cie_pointer(&mut self, program: &ProgramDB, cie_source: &mut dyn CieSource, addr: &Address) -> EhResult<Address> {
        let loc_type = DWordDataType::data_type();
        let loc_type_size = loc_type.get_length();

        create_and_comment_data(program, addr, loc_type, "(FDE) CIE Reference Pointer ", CommentType::Eol);

        self.int_ptr = read_dword(program, addr)? as i32;

        let cie_addr = if Self::is_in_debug_frame(program, addr)? {
            if self.int_ptr == -1 {
                return Err(ExceptionHandlerFrameException::with_message(format!(
                    "Invalid CIE Reference Pointer (0x{:x})",
                    self.int_ptr
                ))
                .into());
            }
            // absolute ref
            Address::new(addr.space().clone(), i64::from(self.int_ptr))
        } else {
            if self.int_ptr == 0 {
                return Err(ExceptionHandlerFrameException::with_message(format!(
                    "Invalid CIE Reference Pointer (0x{:x})",
                    self.int_ptr
                ))
                .into());
            }
            // relative ref
            address_add(addr, -i64::from(self.int_ptr))?
        };

        self.cie = Some(cie_source.get_cie(&cie_addr)?);

        self.cur_size += loc_type_size;

        add_memory_reference(program, addr, &cie_addr, RefType::Data);

        address_add(addr, i64::from(loc_type_size))
    }

    fn is_in_debug_frame(program: &ProgramDB, addr: &Address) -> EhResult<bool> {
        let block = Program::get_memory(program)
            .and_then(|memory| memory.get_block(addr))
            .ok_or_else(|| ExceptionHandlerFrameException::with_message(format!("No memory block holds {addr}")))?;
        Ok(DebugFrameSection::DEBUG_FRAME_BLOCK_NAME == block.get_name())
    }

    /// Creates the PcBegin field at the specified address and returns the address immediately
    /// following it.
    fn create_pc_begin(&mut self, program: &ProgramDB, addr: &Address, region: &RegionDescriptor) -> EhResult<Address> {
        // If the bytes at the current address are undefined, then create the address pointer
        let comment = "(FDE) PcBegin";

        let mut ctx = DwarfDecodeContext::with_entry_point(program, addr.clone(), region.get_eh_memory_block_start().clone());

        let cie = self.cie.as_ref().expect("the CIE pointer is created first");
        let decoder = cie.get_fde_decoder();
        let pc_begin_addr = decoder.decode_address(&mut ctx)?;
        let encoded_len = ctx.get_encoded_length();

        let encoded_dt = decoder.get_data_type(program)?;

        create_and_comment_data(program, addr, encoded_dt, comment, CommentType::Eol);
        if pc_begin_addr.offset() != 0x0 {
            add_memory_reference(program, addr, &pc_begin_addr, RefType::Data);
        }
        self.pc_begin_addr = Some(pc_begin_addr);

        self.cur_size += encoded_len;
        address_add(addr, i64::from(encoded_len))
    }

    /// Creates the PcRange field at the specified address and returns the address immediately
    /// following it, or `None` if the next address would be out of bounds.
    ///
    /// # Errors
    /// [`ExceptionHandlerFrameException`] if the range is negative (see the module docs).
    fn create_pc_range(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Option<Address>> {
        // Create a new pcRange field at the specified address and sets an appropriate comment for
        // the new structure.
        let comment = "(FDE) PcRange";

        let mut data_type = Self::get_address_size_data_type(program)?;
        let range = read_bytes(program, addr, data_type.get_length() as usize)?;
        let big_endian = Program::get_memory(program).is_some_and(|memory| memory.is_big_endian());
        // `(int) converter.getSignedValue(range, range.length)`: the low 32 bits of the value
        let value: u64 = if big_endian {
            range.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
        } else {
            range.iter().rev().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
        };
        self.int_pc_range = value as u32 as i32;

        if self.int_pc_range < 0 {
            return Err(ExceptionHandlerFrameException::with_message(format!("Invalid PC range {}", self.int_pc_range)).into());
        }

        if self.int_pc_range == 0 {
            self.int_pc_range = 1;
        }
        let pc_begin_addr = self.pc_begin_addr.clone().expect("PcBegin is created first");
        self.pc_end_addr = Some(address_add(&pc_begin_addr, i64::from(self.int_pc_range) - 1)?);

        if data_type.get_length() == 8 {
            // While this is 64-bit system, this length may be encoded as a 32-bit value, arguing
            // a length needn't use all 8 bytes. If it *is* encoded in 8 bytes, the top 32-bits
            // will be zero; if it is *not* encoded in 8 and instead 4, the top 32-bits will be
            // non-zero as they're part of the call frame instructions that follow.

            // this dimension can be encoded in less than 8 bytes. ReadElf reads *a byte* for
            // this value
            let next = read_dword(program, &address_add(addr, 4)?)? as i32;
            if next != 0 {
                data_type = DWordDataType::data_type();
            }
        }

        let dt_length = data_type.get_length();
        create_and_comment_data(program, addr, data_type, comment, CommentType::Eol);

        self.cur_size += dt_length;

        // At the end of the block there is no next address.
        Ok(addr.add(i64::from(dt_length)).ok())
    }

    /// Creates the Augmentation Data Length field at the specified address and returns the address
    /// immediately following it.
    fn create_augmentation_data_length(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let uleb128 = read_uleb128_info(program, addr)?;

        self.int_augmentation_data_length = uleb128.as_long() as i32;

        create_and_comment_data(program, addr, UnsignedLeb128DataType::data_type(), "(FDE) Augmentation Data Length", CommentType::Eol);

        self.cur_size += uleb128.get_length();

        address_add(addr, i64::from(uleb128.get_length()))
    }

    /// Records the Augmentation Data at the specified address (it gets a comment, not data) and
    /// returns the address immediately following it.
    fn create_augmentation_data(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        SetCommentCmd::create_comment(program, addr, "(FDE) Augmentation Data", CommentType::Eol);

        self.augmentation_data = read_bytes(program, addr, self.int_augmentation_data_length.max(0) as usize)?;
        self.cur_size += self.int_augmentation_data_length;

        address_add(addr, i64::from(self.int_augmentation_data_length))
    }

    /// Creates the Call Frame Instructions at the specified address and returns the address
    /// immediately following them.
    fn create_call_frame_instructions(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        // Create initial instructions array with remaining bytes.
        let instruction_length = self.int_length - self.cur_size;
        let adt: Arc<dyn DataType> = Arc::new(
            ArrayDataType::with_element_length(ByteDataType::data_type(), instruction_length, BYTE_LEN)
                .map_err(ExceptionHandlerFrameException::with_message)?,
        );
        create_data(program, addr, adt);

        SetCommentCmd::create_comment(program, addr, "(FDE) Call Frame Instructions", CommentType::Eol);

        self.call_frame_instructions = read_bytes(program, addr, instruction_length.max(0) as usize)?;

        self.cur_size += instruction_length;

        match addr.add(i64::from(instruction_length)) {
            Ok(next) => Ok(next),
            // if the instructions end *exactly* on the boundary, we'll end up here..
            Err(_) => address_add(addr, i64::from(instruction_length) - 1),
        }
    }

    /// Creates a Frame Description Entry (FDE) at the address specified. `cie_source` supplies the
    /// CIE the entry points to.
    ///
    /// Note: this method must get called before any of the getters.
    ///
    /// Answers a region descriptor which holds information about this FDE, or `None` at the end
    /// of the frame (a zero length) or when the monitor is cancelled.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory for
    /// the FDE or its associated data can't be accessed;
    /// [`ExceptionHandlerFrameException`] if there is an error creating the FDE information.
    pub fn create(
        &mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        cie_source: &mut dyn CieSource,
        fde_base_address: &Address,
    ) -> EhResult<Option<RegionDescriptor>> {
        if monitor.is_cancelled() {
            return Ok(None);
        }

        let mut addr = Some(fde_base_address.clone());
        self.base_address = Some(fde_base_address.clone());
        let ehblock = Program::get_memory(program)
            .and_then(|memory| memory.get_block(fde_base_address))
            .ok_or_else(|| ExceptionHandlerFrameException::with_message(format!("No memory block holds {fde_base_address}")))?;
        let mut region = RegionDescriptor::new(ehblock.get_start());

        // See if processing should stop due to the current length field == 0
        if read_dword(program, fde_base_address)? as i32 == 0 {
            self.mark_end_of_frame(program, fde_base_address);
            self.end_of_frame = true;
            return Ok(None);
        }

        // Begin creating the fields that compose the FDE.
        let mut at = self.create_fde_length(program, addr.as_ref().expect("set above"))?;
        at = self.create_extended_length(program, &at)?;
        at = self.create_cie_pointer(program, cie_source, &at)?;
        at = self.create_pc_begin(program, &at, &region)?;
        addr = self.create_pc_range(program, &at)?; // This can be None.

        let pc_begin_addr = self.pc_begin_addr.clone().expect("PcBegin is created");
        let pc_end_addr = self.pc_end_addr.clone().expect("PcRange is created");
        region.set_ip_range(AddressRange::new(pc_begin_addr.clone(), pc_end_addr));

        // pcBeginAddr is not necessarily a function start, but it is code: the 12.2 release
        // schedules disassembly if there is not already a function defined there (the snapshot
        // created a function with `CreateFunctionCmd`, which made the `.cold` parts of functions
        // functions of their own). `AutoAnalysisManager.disassemble(AddressSetView)` runs at the
        // disassembly priority of the running task, two before the analyzer's.
        let has_function = program
            .get_function_store()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .function_at(&pc_begin_addr)
            .is_some();
        if !has_function {
            let mut target = AddressSet::new();
            target.add_range(&pc_begin_addr, &pc_begin_addr);
            program.request_analysis(DeferredAnalysis {
                name: "Disassemble".to_string(),
                priority: AnalysisPriority::format_analysis().priority(),
                set: target,
                run: Arc::new(|db, set, monitor| DisassembleCommand::with_start_set(set.clone(), None, true).apply(db, monitor)),
            });
        }

        // If some FDE data remains, then it is the augmentation fields or call frame instructions.
        if self.cur_size < self.int_length {
            // Get the Augmentation String from the CIE
            self.cie_augmentation_string = self.cie.as_ref().and_then(|cie| cie.get_augmentation_string()).map(str::to_string);

            addr = self.create_augmentation_fields(program, addr)?; // If addr is originally None, it remains None.

            // Add call frame instructions and possible padding
            if !self.has_ext_length {
                if let Some(at) = addr.clone() {
                    if self.cur_size < self.int_length {
                        // Create the call frame instructions w/ the remaining bytes.
                        addr = Some(self.create_call_frame_instructions(program, &at)?);
                    }
                }
            } else {
                return Err(ExceptionHandlerFrameException::with_message("ExtLength is not completely implemented.").into());
            }
        }

        self.create_fde_label(program, fde_base_address);

        self.create_augmentation_info(program, &ehblock.get_start(), &mut region)?;

        region.set_frame_descriptor_entry(Arc::new(self.clone()));

        self.next_address = addr; // This could be None.
        Ok(Some(region))
    }

    fn mark_end_of_frame(&self, program: &ProgramDB, addr: &Address) {
        create_and_comment_data(program, addr, dword_data_type(), "End of Frame", CommentType::Eol);
        SetCommentCmd::new(addr.clone(), CommentType::Plate, Some("END OF FRAME")).apply(program);
    }

    /// If length == 0xffffffff, then the next 8 bytes indicate the length of the CIE structure
    /// (not including the "Length" field itself).
    fn create_extended_length(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        if self.int_length == -1 {
            self.has_ext_length = true;
            create_and_comment_data(program, addr, QWordDataType::data_type(), "(FDE) Extended Length", CommentType::Eol);
            self.cur_size += QWORD_LEN;
            return address_add(addr, i64::from(QWORD_LEN));
        }
        Ok(addr.clone())
    }

    fn create_augmentation_fields(&mut self, program: &ProgramDB, addr: Option<Address>) -> EhResult<Option<Address>> {
        self.augmentation_data_addr = None;

        // If the first character is a 'z', Augmentation Data is included.
        let has_augmentation = self.cie_augmentation_string.as_deref().is_some_and(|text| text.starts_with('z'));
        match addr {
            Some(addr) if has_augmentation => {
                // Create the Augmentation Data Length & Augmentation Data fields
                let addr = self.create_augmentation_data_length(program, &addr)?;
                self.augmentation_data_addr = Some(addr.clone());
                Ok(Some(self.create_augmentation_data(program, &addr)?))
            }
            other => Ok(other),
        }
    }

    fn create_fde_label(&self, program: &ProgramDB, fde_base: &Address) {
        let fde_name = format!("fde_{}", address_to_string(program, fde_base));
        if let Err(message) = label_address(program, fde_base, &fde_name) {
            Msg::info("FrameDescriptionEntry", &format!("Unable to label FDE -- {message}"));
        }
    }

    fn create_augmentation_info(&mut self, program: &ProgramDB, eh_block_start: &Address, region: &mut RegionDescriptor) -> EhResult<()> {
        let Some(augmentation_data_addr) = self.augmentation_data_addr.clone() else {
            return Ok(());
        };
        if self.int_augmentation_data_length == 0 {
            return Ok(());
        }
        let cie = self.cie.clone().expect("the CIE pointer is created first");
        let augmentation_string = self.cie_augmentation_string.clone().unwrap_or_default();

        if augmentation_string.find('L').is_some_and(|index| index > 1) {
            self.create_lsda(program, eh_block_start, region, &augmentation_data_addr, &cie)?;
        } else {
            let decoder = cie.get_lsda_decoder();

            let mut ctx = DwarfDecodeContext::with_entry_point(program, augmentation_data_addr.clone(), region.get_eh_memory_block_start().clone());

            let potential_augmentation_data_ex_addr = decoder.decode_address(&mut ctx)?;

            if Program::get_memory(program).is_some_and(|memory| memory.contains(&potential_augmentation_data_ex_addr)) {
                self.augmentation_data_ex_addr = Some(potential_augmentation_data_ex_addr.clone());

                create_data(program, &augmentation_data_addr, DWordDataType::data_type());

                add_memory_reference(program, &augmentation_data_addr, &potential_augmentation_data_ex_addr, RefType::Data);

                let pc_begin = self.pc_begin_addr.clone().expect("PcBegin is created");
                let pc_end = self.pc_end_addr.clone().expect("PcRange is created");
                let label = format!(
                    "eh_augmentation_{}..{}_{}",
                    address_to_string(program, &pc_begin),
                    address_to_string(program, &pc_end),
                    address_to_string(program, &potential_augmentation_data_ex_addr)
                );

                // an invalid name is ignored
                let symbols = program.get_symbol_table();
                let _ = crate::program::model::symbol::SymbolTable::create_label(
                    &mut *symbols.write().unwrap_or_else(|p| p.into_inner()),
                    &potential_augmentation_data_ex_addr,
                    &label,
                    crate::program::model::symbol::SourceType::Analysis,
                );
            } else {
                CreateArrayCmd::new(augmentation_data_addr, self.int_augmentation_data_length, ByteDataType::data_type(), BYTE_LEN).apply(program);
            }
        }
        Ok(())
    }

    fn create_lsda(
        &mut self,
        program: &ProgramDB,
        eh_block_start: &Address,
        region: &mut RegionDescriptor,
        augmentation_data_addr: &Address,
        cie: &Cie,
    ) -> EhResult<()> {
        let mut lsda_decode_context = DwarfDecodeContext::with_eh_block(program, augmentation_data_addr.clone(), eh_block_start.clone());

        let lsda_decoder = get_decoder(cie.get_lsda_encoding());
        let lsda_addr = lsda_decoder.decode_address(&mut lsda_decode_context)?;

        region.set_lsda_address(lsda_addr.clone());

        create_and_comment_data(program, augmentation_data_addr, lsda_decoder.get_data_type(program)?, "(FDE Augmentation Data) LSDA Data Pointer", CommentType::Eol);

        if *augmentation_data_addr == lsda_addr {
            // decoded a reference that returned here -- a null reference
            return Ok(());
        }

        add_memory_reference(program, augmentation_data_addr, &lsda_addr, RefType::Data);

        let initialized = Program::get_memory(program)
            .and_then(|memory| memory.get_block(&lsda_addr))
            .is_some_and(|block| block.is_initialized());
        if !initialized {
            let error_message = format!(
                "Can't create LSDA data @ {}. The address is not in the program's initialized memory!  CIE @ {} FDE @ {}",
                address_to_string(program, &lsda_addr),
                cie.get_address().map(|a| address_to_string(program, a)).unwrap_or_default(),
                self.base_address.as_ref().map(|a| address_to_string(program, a)).unwrap_or_default()
            );

            // Log error.
            Msg::error("FrameDescriptionEntry", &error_message);

            // Add error bookmark.
            program
                .get_bookmark_store()
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .set_bookmark(augmentation_data_addr, "Error", "Exception Handling Data", &error_message);

            return Ok(());
        }

        if let Err(e) = LSDATable::new().create(program, &DummyMonitor, &lsda_addr, region) {
            Msg::error("FrameDescriptionEntry", &format!("Error creating LSDA @ {}  {e}", address_to_string(program, &lsda_addr)));
        }
        Ok(())
    }

    /// Gets the next address in memory after this FDE record, or `None` at the end of the
    /// section.
    pub fn get_next_address(&self) -> Option<&Address> {
        self.next_address.as_ref()
    }

    /// Determines if this FDE encountered a zero length record, which indicates the end of the
    /// frame.
    pub fn is_end_of_frame(&self) -> bool {
        self.end_of_frame
    }

    /// Get the address range that contains the program instructions.
    pub fn get_protection_range(&self) -> Option<AddressRange> {
        match (&self.pc_begin_addr, &self.pc_end_addr) {
            (Some(begin), Some(end)) => Some(AddressRange::new(begin.clone(), end.clone())),
            _ => None,
        }
    }

    /// Get the address of the augmentation data in this FDE record.
    pub fn get_augmentation_data_address(&self) -> Option<&Address> {
        self.augmentation_data_addr.as_ref()
    }

    /// Gets the bytes which specify the FDE field that refers to the augmentation data.
    pub fn get_augmentation_data(&self) -> &[u8] {
        &self.augmentation_data
    }

    /// Gets the start address for the call frame augmentation data.
    pub fn get_augmentation_ex_data_address(&self) -> Option<&Address> {
        self.augmentation_data_ex_addr.as_ref()
    }

    /// The call frame instructions of this FDE.
    pub fn get_call_frame_instructions(&self) -> &[u8] {
        &self.call_frame_instructions
    }

    /// Sets the value this entry maintains to indicate the length of the augmentation data and
    /// reads the data. Answers the length, or -1 if it has already been set:
    /// `setAugmentationDataExLength`.
    pub fn set_augmentation_data_ex_length(&mut self, program: &ProgramDB, len: i32) -> i32 {
        if self.int_augmentation_data_ex_length > 0 {
            return -1;
        }
        self.int_augmentation_data_ex_length = len;

        // a failed read is ignored
        let _ = self.update_augmentation_data_ex(program);

        len
    }

    fn update_augmentation_data_ex(&mut self, program: &ProgramDB) -> EhResult<()> {
        let Some(addr) = self.augmentation_data_ex_addr.clone() else {
            return Err(ExceptionHandlerFrameException::with_message("no call frame augmentation data address").into());
        };
        self.augmentation_data_ex = read_bytes(program, &addr, self.int_augmentation_data_ex_length.max(0) as usize)?;
        Ok(())
    }

    /// Gets the call frame augmentation data that indicates how registers are saved and restored.
    pub fn get_augmentation_ex_data(&self) -> &[u8] {
        &self.augmentation_data_ex
    }
}

impl Default for FrameDescriptionEntry {
    fn default() -> Self {
        Self::new()
    }
}
