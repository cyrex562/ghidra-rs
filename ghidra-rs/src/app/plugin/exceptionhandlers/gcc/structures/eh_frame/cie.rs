//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame.Cie`.
//!
//! A Common Information Entry (CIE) holds information that is shared among many Frame Description
//! Entries (FDEs). There is at least one CIE in every non-empty `.debug_frame` section. The
//! structures modeled here are described in detail in the C++ ABI.
//!
//! # Rust shape
//!
//! `Cie extends GccAnalysisClass`, whose monitor, program and data types the Rust port passes in
//! (see [`gcc_analysis_class`](crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class)):
//! [`Cie::create`] takes the program and the monitor, and a CIE is plain data afterwards, shared
//! by the FDEs that refer to it as an `Arc<Cie>`.
//!
//! # Divergences from the Java
//!
//! * The "no value yet" `Address`/`String` fields are `Option`s.
//! * `processCieId` assigns `curSize = +DWORD_LEN` (a plain assignment, not an add); the size the
//!   initial instructions are measured from therefore does not count the length field or the
//!   extended length, and that is kept.
//! * `DwarfCallFrameOpcodeParser`, which Java only references from commented-out debugging code,
//!   is not used.

use std::sync::Arc;

use crate::app::plugin::exceptionhandlers::gcc::datatype::DwarfEncodingModeDataType;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::{
    add_memory_reference, create_and_comment_data, create_data, dword_data_type,
};
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_utils::{
    read_byte, read_bytes, read_dword, read_sleb128_info, read_uleb128_info,
};
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::{DwarfDecodeContext, DwarfEHDecoder, ExceptionHandlerFrameException};
use crate::app::cmd::comments::SetCommentCmd;
use crate::app::cmd::data::CreateArrayCmd;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::qword_data_type::QWordDataType;
use crate::program::model::data::signed_leb128_data_type::SignedLeb128DataType;
use crate::program::model::data::string_data_type::StringDataType;
use crate::program::model::data::unsigned_leb128_data_type::UnsignedLeb128DataType;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::symbol::RefType;
use crate::util::task::TaskMonitor;

const DWORD_LEN: i32 = 4;
const QWORD_LEN: i32 = 8;
const BYTE_LEN: i32 = 1;

/// A Common Information Entry.
///
/// Port of `class Cie extends GccAnalysisClass`.
#[derive(Debug, Clone)]
pub struct Cie {
    is_in_debug_frame: bool,
    end_of_frame: bool,
    int_length: i32,
    has_ext_length: bool,
    cie_id: i32,
    version: i8,
    augmentation_string: Option<String>,
    ptr_size: i32,
    segment_size: i32,
    code_align_factor: i32,
    data_align_factor: i32,
    return_addr_register: i32,
    augmentation_data_length: i32,
    augmentation_data: Vec<u8>,
    initial_instructions: Vec<u8>,
    cur_size: i32,
    base_address: Option<Address>,
    next_address: Option<Address>,
    fde_encoding: i32,
    lsda_encoding: i32,
    personality_func_addr_encoding: i32,
    personality_func_addr: Option<Address>,
    initial_instruction_count: i32,
}

impl Cie {
    /// Creates a common information entry object, for the debug frame section when
    /// `is_in_debug_frame`.
    ///
    /// Note: [`create`](Self::create) must be called after constructing a `Cie` to associate it
    /// with an address before any of its getters are called: `Cie(TaskMonitor, Program, boolean)`.
    pub fn new(is_in_debug_frame: bool) -> Self {
        Cie {
            is_in_debug_frame,
            end_of_frame: false,
            int_length: 0,
            has_ext_length: false,
            cie_id: 0,
            version: 0,
            augmentation_string: None,
            ptr_size: 0,
            segment_size: 0,
            code_align_factor: 0,
            data_align_factor: 0,
            return_addr_register: 0,
            augmentation_data_length: 0,
            augmentation_data: Vec::new(),
            initial_instructions: Vec::new(),
            cur_size: 0,
            base_address: None,
            next_address: None,
            fde_encoding: 0x0,
            lsda_encoding: 0x0,
            personality_func_addr_encoding: 0x0,
            personality_func_addr: None,
            initial_instruction_count: 0,
        }
    }

    /// Determines if this CIE is in the debug frame section.
    pub fn is_in_debug_frame(&self) -> bool {
        self.is_in_debug_frame
    }

    /// Creates the CIE Length field at the specified location and returns the address
    /// immediately following it.
    fn process_cie_length(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        // Create a new CIE Length field at the specified address and sets an appropriate comment
        // for the new structure.
        create_and_comment_data(program, addr, dword_data_type(), "(CIE) Length", CommentType::Eol);
        self.cur_size += DWORD_LEN;

        // Calculate the integer value for the length field. This is done because many of the
        // comparisons use int values.
        self.int_length = read_dword(program, addr)? as i32;

        address_add(addr, i64::from(DWORD_LEN))
    }

    /// Creates the CIE ID field and returns the address immediately following it.
    fn process_cie_id(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        create_and_comment_data(program, addr, dword_data_type(), "(CIE) ID", CommentType::Eol);
        self.cie_id = read_dword(program, addr)? as i32;
        self.cur_size = DWORD_LEN;
        address_add(addr, i64::from(DWORD_LEN))
    }

    /// Creates the CIE Version field and returns the address immediately following it.
    fn process_version(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        create_and_comment_data(program, addr, ByteDataType::data_type(), "(CIE) Version", CommentType::Eol);
        self.version = read_byte(program, addr)?;
        self.cur_size += BYTE_LEN;
        address_add(addr, i64::from(BYTE_LEN))
    }

    /// Creates the CIE Augmentation String, a case-sensitive, NUL terminated string that
    /// identifies the augmentation to the CIE or to the FDEs associated with this CIE (a zero
    /// length string indicates that no augmentation data is present), and returns the address
    /// immediately following it.
    ///
    /// # Errors
    /// [`ExceptionHandlerFrameException`] if the string couldn't be created.
    fn process_augmentation_string(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        create_and_comment_data(program, addr, Arc::new(StringDataType::new(None)), "(CIE) Augmentation String", CommentType::Eol);
        let Some(data) = program.defined_data_at(addr) else {
            return Err(ExceptionHandlerFrameException::with_message(format!("Couldn't process augmentation string @ {addr}.")).into());
        };
        // the data covers the string and its NUL
        let length = data.length() as i32;
        let bytes = read_bytes(program, addr, length as usize)?;
        let text = &bytes[..bytes.len().saturating_sub(1)];
        self.augmentation_string = Some(text.iter().map(|&b| char::from(b)).collect());
        self.cur_size += length; // the string and the NUL byte '\0'
        address_add(addr, i64::from(length))
    }

    /// Creates the CIE Pointer Size field (CIE version 4+).
    fn process_pointer_size(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        create_and_comment_data(program, addr, ByteDataType::data_type(), "(CIE) Pointer Size", CommentType::Eol);
        self.ptr_size = i32::from(read_byte(program, addr)?);
        self.cur_size += BYTE_LEN;
        address_add(addr, i64::from(BYTE_LEN))
    }

    /// Creates the CIE Segment Size field (CIE version 4+).
    fn process_segment_size(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        create_and_comment_data(program, addr, ByteDataType::data_type(), "(CIE) Segment Size", CommentType::Eol);
        self.segment_size = i32::from(read_byte(program, addr)?);
        self.cur_size += BYTE_LEN;
        address_add(addr, i64::from(BYTE_LEN))
    }

    /// Creates the CIE Code Alignment Factor field.
    fn process_code_align(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let uleb128 = read_uleb128_info(program, addr)?;
        self.code_align_factor = uleb128.as_long() as i32;
        create_and_comment_data(program, addr, UnsignedLeb128DataType::data_type(), "(CIE) Code Alignment", CommentType::Eol);
        self.cur_size += uleb128.get_length();
        address_add(addr, i64::from(uleb128.get_length()))
    }

    /// Creates the CIE Data Alignment Factor field.
    fn process_data_align(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let sleb128 = read_sleb128_info(program, addr)?;
        self.data_align_factor = sleb128.as_long() as i32;
        create_and_comment_data(program, addr, SignedLeb128DataType::data_type(), "(CIE) Data Alignment", CommentType::Eol);
        self.cur_size += sleb128.get_length();
        address_add(addr, i64::from(sleb128.get_length()))
    }

    /// Creates the CIE Return Address Register field.
    fn process_return_addr_register(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let (encoded_dt, encoded_len): (Arc<dyn DataType>, i32) = if self.version == 1 {
            self.return_addr_register = i32::from(read_byte(program, addr)?);
            (ByteDataType::data_type(), BYTE_LEN)
        } else {
            let uleb128 = read_uleb128_info(program, addr)?;
            self.return_addr_register = uleb128.as_long() as i32;
            (UnsignedLeb128DataType::data_type(), uleb128.get_length())
        };
        create_and_comment_data(program, addr, encoded_dt, "(CIE) Return Address Register Column", CommentType::Eol);
        self.cur_size += encoded_len;
        address_add(addr, i64::from(encoded_len))
    }

    /// Creates the CIE augmentation data length.
    fn process_augmentation_data_length(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let uleb128 = read_uleb128_info(program, addr)?;
        self.augmentation_data_length = uleb128.as_long() as i32;
        create_and_comment_data(program, addr, UnsignedLeb128DataType::data_type(), "(CIE) Augmentation Data Length", CommentType::Eol);
        self.cur_size += uleb128.get_length();
        address_add(addr, i64::from(uleb128.get_length()))
    }

    /// Reads the CIE Augmentation Data and holds it in this class. This block of data is defined
    /// by the contents of the Augmentation String and is only present if the Augmentation string
    /// contains the character 'z'. Length of this string is given by the Augmentation length.
    fn grab_augmentation_data(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let length = self.augmentation_data_length.max(0) as usize;
        self.augmentation_data = vec![0u8; length];
        let memory = Program::get_memory(program);
        let bytes_read = memory.map_or(0, |memory| memory.get_bytes(addr, &mut self.augmentation_data));
        self.cur_size += bytes_read as i32;
        address_add(addr, bytes_read as i64)
    }

    /// Creates the initial set of Call Frame instructions. The number of instructions is
    /// determined by the remaining space in the CIE record. Returns the address immediately
    /// following the initial instructions array, or `None` at the end of the block.
    fn process_initial_instructions(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Option<Address>> {
        // Create initial instructions array with remaining bytes
        self.initial_instruction_count = self.int_length - self.cur_size;
        CreateArrayCmd::new(addr.clone(), self.initial_instruction_count, ByteDataType::data_type(), BYTE_LEN).apply(program);
        SetCommentCmd::create_comment(program, addr, "(CIE) Initial Instructions", CommentType::Eol);

        let length = self.initial_instruction_count.max(0) as usize;
        self.initial_instructions = vec![0u8; length];
        let memory = Program::get_memory(program);
        let bytes_read = memory.map_or(0, |memory| memory.get_bytes(addr, &mut self.initial_instructions));
        self.cur_size += bytes_read as i32;

        // reaching the end of the block leaves no next address
        Ok(addr.add(bytes_read as i64).ok())
    }

    /// Creates a Common Information Entry (CIE) at `cie_address`.
    ///
    /// Note: this method must get called before any of the getters: `create(Address)`.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory for
    /// the CIE couldn't be read; [`ExceptionHandlerFrameException`] if some of the CIE
    /// information couldn't be created.
    pub fn create(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor, cie_address: &Address) -> EhResult<()> {
        if monitor.is_cancelled() {
            return Ok(());
        }

        self.base_address = Some(cie_address.clone());
        monitor.set_message("Creating Common Information Entries");

        let mut current_address = cie_address.clone();

        // See if processing should stop due to the current length field == 0
        if read_dword(program, &current_address)? as i32 == 0 {
            self.mark_end_of_frame(program, &current_address);
            self.end_of_frame = true;
            return Ok(());
        }

        // NOTE: The process... method calls that follow are order dependent. Each one is passed
        //       the address of the field it will process and returns the next address after that
        //       field, which will then be used by the next field's process method.

        // Create the CIE length field
        current_address = self.process_cie_length(program, &current_address)?;
        current_address = self.process_extended_length(program, &current_address)?;

        // Create the CIE fields & update the current address as you go.
        current_address = self.process_cie_id(program, &current_address)?;
        current_address = self.process_version(program, &current_address)?;
        current_address = self.process_augmentation_string(program, &current_address)?;

        if self.version >= 4 {
            current_address = self.process_pointer_size(program, &current_address)?;
            current_address = self.process_segment_size(program, &current_address)?;
        }

        current_address = self.process_code_align(program, &current_address)?;
        current_address = self.process_data_align(program, &current_address)?;
        current_address = self.process_return_addr_register(program, &current_address)?;

        if self.is_in_debug_frame {
            self.fde_encoding = 0x0;
        } else {
            current_address = self.process_augmentation_info(program, &current_address)?;
        }

        // Add initial instructions section and possible padding from remaining bytes.
        let mut next_address = Some(current_address.clone());
        if !self.has_ext_length {
            if self.cur_size < self.int_length {
                next_address = self.process_initial_instructions(program, &current_address)?;
            }
        } else {
            return Err(ExceptionHandlerFrameException::with_message("ExtLength is not completely implemented.").into());
        }

        self.next_address = next_address;
        Ok(())
    }

    fn mark_end_of_frame(&self, program: &ProgramDB, addr: &Address) {
        create_and_comment_data(program, addr, dword_data_type(), "End of Frame", CommentType::Eol);
        SetCommentCmd::new(addr.clone(), CommentType::Plate, Some("END OF FRAME")).apply(program);
    }

    /// If length == 0xffffffff, then the next 8 bytes indicate the length of the CIE structure
    /// (not including the "Length" field itself).
    fn process_extended_length(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        if self.int_length == -1 {
            self.has_ext_length = true;
            create_and_comment_data(program, addr, Arc::new(QWordDataType::new(None)), "(CIE) Extended Length", CommentType::Eol);
            self.cur_size += QWORD_LEN;
            return address_add(addr, i64::from(QWORD_LEN));
        }
        Ok(addr.clone())
    }

    fn process_augmentation_info(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let mut addr = addr.clone();

        // If the first character is a 'z', Augmentation Data is included.
        let augmentation_string = self.augmentation_string.clone().unwrap_or_default();
        if augmentation_string.starts_with('z') {
            // Create the Augmentation Data Length and Augmentation Data fields
            addr = self.process_augmentation_data_length(program, &addr)?;
            let augmentation_data_addr = addr.clone();
            addr = self.grab_augmentation_data(program, &addr)?;

            let mut augmentation_data_index = 0usize;
            for ch in augmentation_string.chars().skip(1) {
                if augmentation_data_index >= self.augmentation_data.len() {
                    break;
                }
                let aug_data = i32::from(self.augmentation_data[augmentation_data_index]);

                match ch {
                    'L' => {
                        self.process_lsda_encoding(program, &augmentation_data_addr, augmentation_data_index, aug_data)?;
                        augmentation_data_index += 1;
                    }
                    'R' => {
                        self.process_fde_encoding(program, &augmentation_data_addr, augmentation_data_index, aug_data)?;
                        augmentation_data_index += 1;
                    }
                    'S' => {
                        // stack frame: no data
                    }
                    'P' => {
                        let personality_decoder =
                            self.process_personality_encoding(program, &augmentation_data_addr, augmentation_data_index, aug_data)?;
                        augmentation_data_index += 1;

                        let encoded_length = self.process_personality_function_pointer(
                            program,
                            &augmentation_data_addr,
                            augmentation_data_index,
                            &personality_decoder,
                        )?;
                        augmentation_data_index += encoded_length.max(0) as usize;
                    }
                    _ => {}
                }
            }
        }
        Ok(addr)
    }

    fn process_lsda_encoding(&mut self, program: &ProgramDB, augmentation_data_addr: &Address, index: usize, aug_data: i32) -> EhResult<()> {
        self.lsda_encoding = aug_data;
        let at = address_add(augmentation_data_addr, index as i64)?;
        create_and_comment_data(
            program,
            &at,
            DwarfEncodingModeDataType::data_type(),
            "(CIE Augmentation Data) LSDA Personality Function Pointer Encoding",
            CommentType::Eol,
        );
        Ok(())
    }

    fn process_fde_encoding(&mut self, program: &ProgramDB, augmentation_data_addr: &Address, index: usize, aug_data: i32) -> EhResult<()> {
        self.fde_encoding = aug_data;
        let at = address_add(augmentation_data_addr, index as i64)?;
        create_and_comment_data(
            program,
            &at,
            DwarfEncodingModeDataType::data_type(),
            "(CIE Augmentation Data) FDE Encoding",
            CommentType::Eol,
        );
        Ok(())
    }

    fn process_personality_encoding(
        &mut self,
        program: &ProgramDB,
        augmentation_data_addr: &Address,
        index: usize,
        aug_data: i32,
    ) -> EhResult<DwarfEHDecoder> {
        self.personality_func_addr_encoding = aug_data;
        let personality_decoder = get_decoder(self.personality_func_addr_encoding);
        let at = address_add(augmentation_data_addr, index as i64)?;
        create_and_comment_data(
            program,
            &at,
            DwarfEncodingModeDataType::data_type(),
            "(CIE Augmentation Data) Personality Function Pointer Encoding",
            CommentType::Eol,
        );
        Ok(personality_decoder)
    }

    /// Creates the personality function pointer and its reference; answers the length of the
    /// encoded pointer.
    fn process_personality_function_pointer(
        &mut self,
        program: &ProgramDB,
        augmentation_data_addr: &Address,
        index: usize,
        personality_decoder: &DwarfEHDecoder,
    ) -> EhResult<i32> {
        let at = address_add(augmentation_data_addr, index as i64)?;
        let mut personality_decode_context = DwarfDecodeContext::new(program, at.clone());
        let personality_func_addr = personality_decoder.decode_address(&mut personality_decode_context)?;

        let prnsl_func_ptr_dt = personality_decoder.get_data_type(program)?;
        create_and_comment_data(
            program,
            &at,
            prnsl_func_ptr_dt,
            &format!("(CIE Augmentation Data) Personality Function Pointer ({})", crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::address_to_string(program, &personality_func_addr)),
            CommentType::Eol,
        );

        add_memory_reference(program, &at, &personality_func_addr, RefType::Data);
        self.personality_func_addr = Some(personality_func_addr);
        Ok(personality_decode_context.get_encoded_length())
    }

    /// The address immediately following the Common Information Entry; `None` at the end of the
    /// block or before the CIE is created.
    pub fn get_next_address(&self) -> Option<&Address> {
        self.next_address.as_ref()
    }

    /// The augmentation string which indicates optional fields and how to interpret them.
    pub fn get_augmentation_string(&self) -> Option<&str> {
        self.augmentation_string.as_deref()
    }

    /// The indicator for the FDE address pointer encoding.
    pub fn get_fde_encoding(&self) -> i32 {
        self.fde_encoding
    }

    /// The decoder for the FDE that is associated with this CIE.
    pub fn get_fde_decoder(&self) -> DwarfEHDecoder {
        get_decoder(self.get_fde_encoding())
    }

    /// The indicator for the LSDA pointer encoding.
    pub fn get_lsda_encoding(&self) -> i32 {
        self.lsda_encoding
    }

    /// The decoder for the LSDA that is associated with this CIE.
    pub fn get_lsda_decoder(&self) -> DwarfEHDecoder {
        get_decoder(self.get_lsda_encoding())
    }

    /// The address where this CIE is located in the program.
    pub fn get_address(&self) -> Option<&Address> {
        self.base_address.as_ref()
    }

    /// The value of the data alignment factor for this CIE record.
    pub fn get_data_alignment(&self) -> i32 {
        self.data_align_factor
    }

    /// The value of the code alignment factor for this CIE record.
    pub fn get_code_alignment(&self) -> i32 {
        self.code_align_factor
    }

    /// Determines if this CIE encountered a zero length record, which indicates the end of the
    /// frame.
    pub fn is_end_of_frame(&self) -> bool {
        self.end_of_frame
    }

    /// The segment size for this CIE record.
    pub fn get_segment_size(&self) -> i32 {
        self.segment_size
    }

    /// The pointer size for this CIE record (version 4+; the `ptrSize` of `GccAnalysisClass`).
    pub fn get_pointer_size(&self) -> i32 {
        self.ptr_size
    }

    /// The return address register column for this CIE record.
    pub fn get_return_address_register_column(&self) -> i32 {
        self.return_addr_register
    }

    /// The ID for this CIE record.
    pub fn get_cie_id(&self) -> i32 {
        self.cie_id
    }

    /// The address of the personality function this CIE names, if it names one.
    pub fn get_personality_function_address(&self) -> Option<&Address> {
        self.personality_func_addr.as_ref()
    }

    /// The call frame instructions the CIE starts every FDE's frame with.
    pub fn get_initial_instructions(&self) -> &[u8] {
        &self.initial_instructions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor, ZR_CIE};
    use crate::util::task::DummyMonitor;

    #[test]
    fn a_zr_cie_is_laid_out_and_decoded() {
        let Some(p) = x86_program("a_zr_cie_is_laid_out_and_decoded", &[Block { name: ".eh_frame", start: 0x1000, bytes: &ZR_CIE, execute: false }]) else {
            return;
        };
        let mut cie = Cie::new(false);
        cie.create(&p, &DummyMonitor, &at(&p, 0x1000)).unwrap();

        assert_eq!(cie.get_augmentation_string(), Some("zR"));
        assert_eq!((cie.get_code_alignment(), cie.get_data_alignment(), cie.get_return_address_register_column()), (1, -8, 16));
        assert_eq!(cie.get_fde_encoding(), 0x1b);
        assert_eq!(cie.get_cie_id(), 0);
        assert!(!cie.is_end_of_frame());
        assert_eq!(cie.get_address(), Some(&at(&p, 0x1000)));
        assert_eq!(cie.get_next_address(), Some(&at(&p, 0x1018)));
        assert_eq!(cie.get_fde_decoder().get_data_application_mode(), crate::app::plugin::exceptionhandlers::gcc::DwarfEhDataApplicationMode::PcRel);

        // the fields are data of the types Ghidra gives them
        let layout: Vec<(i64, usize, String)> = (0x1000..0x1018)
            .filter_map(|offset| p.defined_data_at(&at(&p, offset)))
            .map(|d| (d.address().offset(), d.length(), d.data_type().get_name()))
            .collect();
        let expected: Vec<(i64, usize, String)> = [
            (0x1000, 4, "dword"),
            (0x1004, 4, "dword"),
            (0x1008, 1, "byte"),
            (0x1009, 3, "string"),
            (0x100c, 1, "uleb128"),
            (0x100d, 1, "sleb128"),
            (0x100e, 1, "byte"),
            (0x100f, 1, "uleb128"),
            (0x1010, 1, "dwfenc"),
            (0x1011, 7, "byte[7]"),
        ]
        .iter()
        .map(|&(a, l, n)| (a, l, n.to_string()))
        .collect();
        assert_eq!(layout, expected);
        assert_eq!(cie.get_initial_instructions(), &[0x0c, 0x07, 0x08, 0x90, 0x01, 0, 0]);
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x1009)).as_deref(), Some("(CIE) Augmentation String"));
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x1010)).as_deref(), Some("(CIE Augmentation Data) FDE Encoding"));
    }

    #[test]
    fn a_zero_length_is_the_end_of_the_frame() {
        let Some(p) = x86_program("a_zero_length_is_the_end_of_the_frame", &[Block { name: ".eh_frame", start: 0x1000, bytes: &[0; 8], execute: false }]) else {
            return;
        };
        let mut cie = Cie::new(false);
        cie.create(&p, &DummyMonitor, &at(&p, 0x1000)).unwrap();
        assert!(cie.is_end_of_frame());
        assert!(cie.get_next_address().is_none());
        assert_eq!(p.defined_data_at(&at(&p, 0x1000)).unwrap().length(), 4);
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("END OF FRAME"));
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x1000)).as_deref(), Some("End of Frame"));
    }

    #[test]
    fn a_debug_frame_cie_has_no_augmentation_info() {
        // length 0x10: id 0xffffffff, version 1, "", code align 1, data align -8, column 16, then
        // padding to the length
        let bytes: [u8; 20] = [0x10, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 1, 0x78, 0x10, 0x0c, 0x07, 0x08, 0x90, 0x01, 0, 0];
        let Some(p) = x86_program("a_debug_frame_cie_has_no_augmentation_info", &[Block { name: ".debug_frame", start: 0x1000, bytes: &bytes, execute: false }]) else {
            return;
        };
        let mut cie = Cie::new(true);
        cie.create(&p, &DummyMonitor, &at(&p, 0x1000)).unwrap();
        assert!(cie.is_in_debug_frame());
        assert_eq!(cie.get_augmentation_string(), Some(""));
        assert_eq!(cie.get_fde_encoding(), 0);
        assert_eq!(cie.get_cie_id(), -1);
        assert_eq!(cie.get_next_address(), Some(&at(&p, 0x1014)));
    }

    #[test]
    fn a_cancelled_monitor_creates_nothing() {
        let Some(p) = x86_program("a_cancelled_monitor_creates_nothing", &[Block { name: ".eh_frame", start: 0x1000, bytes: &ZR_CIE, execute: false }]) else {
            return;
        };
        let mut cie = Cie::new(false);
        cie.create(&p, &CancelledMonitor, &at(&p, 0x1000)).unwrap();
        assert!(cie.get_address().is_none());
        assert!(p.defined_data_at(&at(&p, 0x1000)).is_none());
    }
}
