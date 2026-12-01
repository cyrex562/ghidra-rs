//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.DwarfEHDecoder`, together with
//! `AbstractDwarfEHDecoder` and the eleven decoders `DwarfDecoderFactory` defines.
//!
//! Decodes a sequence of program bytes to Ghidra addressing types.
//!
//! # Rust shape
//!
//! `DwarfEHDecoder` is an interface whose only implementers are the package-private decoders
//! inside `DwarfDecoderFactory`: one per decode format (`DW_EH_PE_absptr` ... `DW_EH_PE_omit`),
//! each constructed with an application mode and an indirect flag, and sharing everything but the
//! per-format size, read and data type. That is one concrete type, so [`DwarfEHDecoder`] is a
//! small `Copy` struct of those three values and the per-format behaviour is a `match` on the
//! format. [`DwarfDecoderFactory::get_decoder`](super::dwarf_decoder_factory::get_decoder)
//! builds it from the encoding byte; Java's cache of the built decoders has no counterpart
//! because building one is free.
//!
//! # Divergences from the Java
//!
//! * Where Java dereferences a missing `ehBlock`/`functionEntryPoint`/`.text` block (a
//!   `NullPointerException`), decoding fails with a [`MemoryAccessException`].
//! * `AddressTranslationException` (an unusable pointer size) and
//!   `AddressOutOfBoundsException` are reported as [`MemoryAccessException`] too.
//! * The relocation check in [`DwarfEHDecoder::decode_address`] treats a program without a
//!   relocation table as having no relocations.

use std::sync::Arc;

use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_utils::{
    read_dword, read_qword, read_sleb128_info, read_uleb128_info, read_word,
};
use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::ExceptionHandlerFrameException;
use crate::app::plugin::exceptionhandlers::gcc::{DwarfDecodeContext, DwarfEhDataApplicationMode, DwarfEhDataDecodeFormat};
use crate::app::util::opinion::elf_loader::ElfLoader;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSpace};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::qword_data_type::QWordDataType;
use crate::program::model::data::signed_leb128_data_type::SignedLeb128DataType;
use crate::program::model::data::unsigned_leb128_data_type::UnsignedLeb128DataType;
use crate::program::model::data::void_data_type::VoidDataType;
use crate::program::model::data::word_data_type::WordDataType;
use crate::program::model::listing::Program;
use crate::program::model::mem::MemoryAccessException;

/// A decoder of a DWARF exception handling encoding: the data format of the value, how it
/// applies to the address it is at, and whether the decoded value is the address of the real one.
///
/// Port of `DwarfEHDecoder` and its implementations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DwarfEHDecoder {
    format: DwarfEhDataDecodeFormat,
    app_mode: DwarfEhDataApplicationMode,
    is_indirect: bool,
}

impl DwarfEHDecoder {
    /// A decoder for `format` data applied as `mode` (`None` is `DW_EH_PE_absptr`, as in the
    /// `AbstractDwarfEHDecoder` constructor), dereferenced when `is_indirect`.
    pub fn new(format: DwarfEhDataDecodeFormat, mode: Option<DwarfEhDataApplicationMode>, is_indirect: bool) -> Self {
        DwarfEHDecoder { format, app_mode: mode.unwrap_or(DwarfEhDataApplicationMode::AbsPtr), is_indirect }
    }

    /// Gets the exception handling data decoding format: `getDataFormat()`.
    pub fn get_data_format(&self) -> DwarfEhDataDecodeFormat {
        self.format
    }

    /// Gets the data application mode: `getDataApplicationMode()`.
    pub fn get_data_application_mode(&self) -> DwarfEhDataApplicationMode {
        self.app_mode
    }

    /// Whether the decoded value is the address of the value (`DW_EH_PE_indirect`).
    pub fn is_indirect(&self) -> bool {
        self.is_indirect
    }

    /// Whether or not this decoder is for decoding signed or unsigned data: `isSigned()`.
    pub fn is_signed(&self) -> bool {
        use DwarfEhDataDecodeFormat::*;
        matches!(self.format, Signed | Sleb128 | Sdata2 | Sdata4 | Sdata8)
    }

    /// Gets the size of the encoded data, `-1` where it varies and `0` where there is none:
    /// `getDecodeSize(Program)`.
    pub fn get_decode_size(&self, program: &ProgramDB) -> i32 {
        use DwarfEhDataDecodeFormat::*;
        match self.format {
            AbsPtr => {
                let pointer_size = default_space(program).map_or(8, |space| space.pointer_size());
                match pointer_size {
                    3 => 4, // 3 uses 4 bytes
                    5..=7 => 8, // 5 thru 7 use 8 bytes
                    other => other,
                }
            }
            Omit => 0,
            Uleb128 | Signed | Sleb128 => -1,
            Udata2 | Sdata2 => 2,
            Udata4 | Sdata4 => 4,
            Udata8 | Sdata8 => 8,
        }
    }

    /// Decodes an integer value which is indicated by `context`, resolving it against the
    /// application mode and dereferencing it when indirect: `decode(DwarfDecodeContext)`.
    ///
    /// # Errors
    /// [`MemoryAccessException`] if the data can't be read.
    pub fn decode(&self, context: &mut DwarfDecodeContext<'_>) -> Result<i64, MemoryAccessException> {
        let value = self.do_decode(context)?;
        self.resolve_relative_offset(value, context)
    }

    /// Decodes the address which is indicated by `context`: `decodeAddress(DwarfDecodeContext)`.
    ///
    /// # Errors
    /// [`MemoryAccessException`] if the data can't be read.
    pub fn decode_address(&self, context: &mut DwarfDecodeContext<'_>) -> Result<Address, MemoryAccessException> {
        let program = context.get_program();
        let ram = default_space(program).ok_or_else(|| MemoryAccessException::new("program has no default address space"))?;
        let mut offset = self.decode(context)?;

        if self.app_mode == DwarfEhDataApplicationMode::AbsPtr && !has_relocation_at(program, context.get_address()) {
            offset = offset.wrapping_add(image_base_adjustment(program));
        }
        Ok(Address::new(ram, offset))
    }

    /// Gets this decoder's encoded data type: `getDataType(Program)`.
    ///
    /// # Errors
    /// [`ExceptionHandlerFrameException`] where the pointer size has no data type.
    pub fn get_data_type(&self, program: &ProgramDB) -> Result<Arc<dyn DataType>, ExceptionHandlerFrameException> {
        use DwarfEhDataDecodeFormat::*;
        Ok(match self.format {
            AbsPtr => match self.get_decode_size(program) {
                2 => WordDataType::data_type(),
                4 => DWordDataType::data_type(),
                8 => QWordDataType::data_type(),
                size => {
                    return Err(ExceptionHandlerFrameException::with_message(format!(
                        "Don't have a type for {size}-byte pointers"
                    )))
                }
            },
            Omit | Signed => VoidDataType::data_type(),
            Uleb128 => UnsignedLeb128DataType::data_type(),
            Sleb128 => SignedLeb128DataType::data_type(),
            Udata2 | Sdata2 => WordDataType::data_type(),
            Udata4 | Sdata4 => DWordDataType::data_type(),
            Udata8 | Sdata8 => QWordDataType::data_type(),
        })
    }

    /// Decodes the integer according to the format, recording the value and its encoded length
    /// in `context`: `doDecode`. The 2 and 4 byte formats are sign extended, as Java's
    /// `getShort`/`getInt` give them.
    fn do_decode(&self, context: &mut DwarfDecodeContext<'_>) -> Result<i64, MemoryAccessException> {
        use DwarfEhDataDecodeFormat::*;
        let program = context.get_program();
        let addr = context.get_address().clone();
        match self.format {
            AbsPtr => {
                let size = self.get_decode_size(program);
                let offset = match size {
                    2 => i64::from(read_word(program, &addr)?),
                    4 => read_dword(program, &addr)?,
                    8 => read_qword(program, &addr)?,
                    other => {
                        return Err(MemoryAccessException::new(format!("Don't know how to make a {other}-byte pointer")))
                    }
                };
                context.set_decoded_value(Some(offset), size);
                Ok(offset)
            }
            Omit => {
                context.set_decoded_value(None, 0);
                Ok(0)
            }
            Uleb128 => {
                let leb = read_uleb128_info(program, &addr)?;
                context.set_decoded_value(Some(leb.as_long()), leb.get_length());
                Ok(leb.as_long())
            }
            Sleb128 => {
                let leb = read_sleb128_info(program, &addr)?;
                context.set_decoded_value(Some(leb.as_long()), leb.get_length());
                Ok(leb.as_long())
            }
            Udata2 | Sdata2 => {
                let offset = i64::from(read_word(program, &addr)?);
                context.set_decoded_value(Some(offset), 2);
                Ok(offset)
            }
            Udata4 | Sdata4 => {
                let offset = read_dword(program, &addr)?;
                context.set_decoded_value(Some(offset), 4);
                Ok(offset)
            }
            Udata8 | Sdata8 => {
                let offset = read_qword(program, &addr)?;
                context.set_decoded_value(Some(offset), 8);
                Ok(offset)
            }
            Signed => Err(MemoryAccessException::new("Don't know now to decode DW_EH_PE_signed-encoded values")),
        }
    }

    /// Applies the application mode to a decoded value and dereferences it when indirect:
    /// `resolveRelativeOffset`.
    fn resolve_relative_offset(&self, mut value: i64, context: &DwarfDecodeContext<'_>) -> Result<i64, MemoryAccessException> {
        let program = context.get_program();
        let addr = context.get_address();

        if (value == 0 || value == addr.offset()) && self.is_indirect {
            // if val is 0 don't dereference a null pointer
            // if val is unchanged, don't enter a dereference-loop via ptrVal() below
            return Ok(value);
        }

        match self.app_mode {
            DwarfEhDataApplicationMode::DataRel => {
                let start = context
                    .get_eh_block_start()
                    .ok_or_else(|| MemoryAccessException::new("DW_EH_PE_datarel needs the exception handling block"))?;
                value = offset_from(start, value)?;
            }
            DwarfEhDataApplicationMode::FuncRel => {
                let entry = context
                    .get_function_entry_point()
                    .ok_or_else(|| MemoryAccessException::new("DW_EH_PE_funcrel needs the function entry point"))?;
                value = offset_from(entry, value)?;
            }
            DwarfEhDataApplicationMode::PcRel => value = offset_from(addr, value)?,
            DwarfEhDataApplicationMode::TexRel => {
                let text = Program::get_memory(program)
                    .and_then(|memory| memory.get_block_by_name(".text"))
                    .ok_or_else(|| MemoryAccessException::new("DW_EH_PE_texrel needs a .text block"))?;
                value = offset_from(&text.get_start(), value)?;
            }
            // `DW_EH_PE_absptr` is used for counts, offsets, etc as well as pointer values, so it
            // is not 'fixed' here by applying the image base offset from the Elf loader.
            DwarfEhDataApplicationMode::AbsPtr
            | DwarfEhDataApplicationMode::Aligned
            | DwarfEhDataApplicationMode::Indirect
            | DwarfEhDataApplicationMode::Omit => {}
        }

        if self.is_indirect {
            let ram = default_space(program).ok_or_else(|| MemoryAccessException::new("program has no default address space"))?;
            let to_deref = Address::new(ram.clone(), value);
            value = match ram.pointer_size() {
                2 => i64::from(read_word(program, &to_deref)?),
                // a pointer of 8 bytes is read as its low dword, as in `AbstractDwarfEHDecoder.ptrval`
                4 | 8 => read_dword(program, &to_deref)?,
                other => {
                    return Err(MemoryAccessException::new(format!("Don't know how to make a {other}-byte pointer")))
                }
            };
        }
        Ok(value)
    }
}

impl std::fmt::Display for DwarfEHDecoder {
    /// `AbstractDwarfEHDecoder.toString()`: `<format> | <application mode>`, with
    /// ` | DW_EH_PE_indirect` when indirect.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} | {}", format_name(self.format), mode_name(self.app_mode))?;
        if self.is_indirect {
            write!(f, " | {}", mode_name(DwarfEhDataApplicationMode::Indirect))?;
        }
        Ok(())
    }
}

/// The Java enum constant name of a decode format.
fn format_name(format: DwarfEhDataDecodeFormat) -> &'static str {
    use DwarfEhDataDecodeFormat::*;
    match format {
        AbsPtr => "DW_EH_PE_absptr",
        Uleb128 => "DW_EH_PE_uleb128",
        Udata2 => "DW_EH_PE_udata2",
        Udata4 => "DW_EH_PE_udata4",
        Udata8 => "DW_EH_PE_udata8",
        Signed => "DW_EH_PE_signed",
        Sleb128 => "DW_EH_PE_sleb128",
        Sdata2 => "DW_EH_PE_sdata2",
        Sdata4 => "DW_EH_PE_sdata4",
        Sdata8 => "DW_EH_PE_sdata8",
        Omit => "DW_EH_PE_omit",
    }
}

/// The Java enum constant name of an application mode.
fn mode_name(mode: DwarfEhDataApplicationMode) -> &'static str {
    match mode {
        DwarfEhDataApplicationMode::AbsPtr => "DW_EH_PE_absptr",
        DwarfEhDataApplicationMode::PcRel => "DW_EH_PE_pcrel",
        DwarfEhDataApplicationMode::TexRel => "DW_EH_PE_texrel",
        DwarfEhDataApplicationMode::DataRel => "DW_EH_PE_datarel",
        DwarfEhDataApplicationMode::FuncRel => "DW_EH_PE_funcrel",
        DwarfEhDataApplicationMode::Aligned => "DW_EH_PE_aligned",
        DwarfEhDataApplicationMode::Indirect => "DW_EH_PE_indirect",
        DwarfEhDataApplicationMode::Omit => "DW_EH_PE_omit",
    }
}

/// The program's default address space (`getAddressFactory().getDefaultAddressSpace()`).
pub(crate) fn default_space(program: &ProgramDB) -> Option<Arc<AddressSpace>> {
    Program::get_address_factory(program)?.get_default_address_space()
}

/// `base.add(displacement).getOffset()`, failing as `AddressOutOfBoundsException` does.
fn offset_from(base: &Address, displacement: i64) -> Result<i64, MemoryAccessException> {
    base.add(displacement)
        .map(|address| address.offset())
        .map_err(|e| MemoryAccessException::new(format!("{base} + {displacement}: {e}")))
}

/// Whether the program records a relocation at `addr`: `!getRelocations(addr).isEmpty()`.
fn has_relocation_at(program: &ProgramDB, addr: &Address) -> bool {
    Program::get_relocation_table(program).is_some_and(|table| !table.get_relocations(addr).is_empty())
}

/// The difference between the image base the program was loaded at and the one the Elf loader
/// recorded as the original: `getImageBaseAdjustment`.
fn image_base_adjustment(program: &ProgramDB) -> i64 {
    match ElfLoader::get_elf_original_image_base(program) {
        Some(original) => Program::get_image_base(program).map_or(0, |base| base.offset().wrapping_sub(original)),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;

    /// `.eh` at 0x1000: a dword -4 (`fc ff ff ff`), a word 0x1234 at 0x1004, a qword at 0x1008,
    /// uleb128 624485 at 0x1010 and sleb128 -123456 at 0x1013.
    fn program(test: &str) -> Option<ProgramDB> {
        let mut bytes = vec![0xfc, 0xff, 0xff, 0xff, 0x34, 0x12, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01];
        bytes.extend([0xe5, 0x8e, 0x26, 0xc0, 0xbb, 0x78]);
        bytes.resize(0x40, 0);
        x86_program(test, &[Block { name: ".eh", start: 0x1000, bytes: &bytes, execute: false }])
    }

    #[test]
    fn sdata4_pcrel_is_relative_to_the_encoded_address() {
        let Some(p) = program("sdata4_pcrel_is_relative_to_the_encoded_address") else { return };
        let decoder = get_decoder(0x1b);
        assert_eq!(decoder.get_data_format(), DwarfEhDataDecodeFormat::Sdata4);
        assert_eq!(decoder.get_data_application_mode(), DwarfEhDataApplicationMode::PcRel);
        assert!(decoder.is_signed());
        assert_eq!(decoder.get_decode_size(&p), 4);
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1000));
        assert_eq!(decoder.decode(&mut ctx).unwrap(), 0x1000 - 4);
        assert_eq!((ctx.get_decoded_value(), ctx.get_encoded_length()), (Some(-4), 4));
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1000));
        assert_eq!(decoder.decode_address(&mut ctx).unwrap(), at(&p, 0xffc));
    }

    #[test]
    fn datarel_is_relative_to_the_block_and_funcrel_to_the_entry_point() {
        let Some(p) = program("datarel_is_relative_to_the_block_and_funcrel_to_the_entry_point") else { return };
        let datarel = get_decoder(0x3b);
        let mut ctx = DwarfDecodeContext::with_eh_block(&p, at(&p, 0x1008), at(&p, 0x1000));
        // the qword's low dword is 0x05060708 -> read as the dword it is
        assert_eq!(datarel.decode(&mut ctx).unwrap(), 0x1000 + 0x0506_0708);
        let mut missing = DwarfDecodeContext::new(&p, at(&p, 0x1008));
        assert!(datarel.decode(&mut missing).is_err());

        let funcrel = get_decoder(0x4b);
        let mut ctx = DwarfDecodeContext::with_entry_point(&p, at(&p, 0x1000), at(&p, 0x2000));
        assert_eq!(funcrel.decode(&mut ctx).unwrap(), 0x2000 - 4);
    }

    #[test]
    fn absptr_reads_a_pointer_sized_value() {
        let Some(p) = program("absptr_reads_a_pointer_sized_value") else { return };
        let decoder = get_decoder(0x00);
        assert_eq!(decoder.get_data_format(), DwarfEhDataDecodeFormat::AbsPtr);
        assert_eq!(decoder.get_decode_size(&p), 8);
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1008));
        assert_eq!(decoder.decode(&mut ctx).unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(ctx.get_encoded_length(), 8);
        assert_eq!(decoder.get_data_type(&p).unwrap().get_name(), "qword");
    }

    #[test]
    fn fixed_width_formats_sign_extend_and_name_their_data_type() {
        let Some(p) = program("fixed_width_formats_sign_extend_and_name_their_data_type") else { return };
        let udata2 = get_decoder(0x02);
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1004));
        assert_eq!(udata2.decode(&mut ctx).unwrap(), 0x1234);
        assert_eq!(ctx.get_encoded_length(), 2);
        assert_eq!(udata2.get_data_type(&p).unwrap().get_name(), "word");
        assert!(!udata2.is_signed());

        // udata4 is read through `getInt`, so 0xfffffffc is -4 here too
        let udata4 = get_decoder(0x03);
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1000));
        assert_eq!(udata4.decode(&mut ctx).unwrap(), -4);
        assert_eq!(udata4.get_data_type(&p).unwrap().get_name(), "dword");
        assert_eq!(get_decoder(0x04).get_data_type(&p).unwrap().get_name(), "qword");
        assert_eq!(get_decoder(0x0b).get_decode_size(&p), 4);
        assert_eq!(get_decoder(0x0c).get_decode_size(&p), 8);
        assert_eq!(get_decoder(0x0a).get_decode_size(&p), 2);
    }

    #[test]
    fn leb128_formats_have_no_fixed_size() {
        let Some(p) = program("leb128_formats_have_no_fixed_size") else { return };
        let uleb = get_decoder(0x01);
        assert_eq!(uleb.get_decode_size(&p), -1);
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1010));
        assert_eq!(uleb.decode(&mut ctx).unwrap(), 624485);
        assert_eq!(ctx.get_encoded_length(), 3);
        assert_eq!(uleb.get_data_type(&p).unwrap().get_name(), "uleb128");

        let sleb = get_decoder(0x09);
        assert!(sleb.is_signed());
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1013));
        assert_eq!(sleb.decode(&mut ctx).unwrap(), -123456);
        assert_eq!(ctx.get_encoded_length(), 3);
        assert_eq!(sleb.get_data_type(&p).unwrap().get_name(), "sleb128");
    }

    #[test]
    fn omit_and_signed_decode_nothing() {
        let Some(p) = program("omit_and_signed_decode_nothing") else { return };
        let omit = get_decoder(0xff);
        assert_eq!(omit.get_data_format(), DwarfEhDataDecodeFormat::Omit);
        assert_eq!(omit.get_data_application_mode(), DwarfEhDataApplicationMode::Omit);
        assert_eq!(omit.get_decode_size(&p), 0);
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1000));
        assert_eq!(omit.decode(&mut ctx).unwrap(), 0);
        assert_eq!((ctx.get_decoded_value(), ctx.get_encoded_length()), (None, 0));
        assert_eq!(omit.get_data_type(&p).unwrap().get_name(), "void");

        let signed = get_decoder(0x08);
        assert_eq!(signed.get_decode_size(&p), -1);
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1000));
        assert!(signed.decode(&mut ctx).is_err());
    }

    #[test]
    fn indirect_decoding_dereferences_the_value() {
        let Some(p) = program("indirect_decoding_dereferences_the_value") else { return };
        // 0x80 | absptr: the udata4 here is 0x1000-relative nothing: use pcrel|udata4|indirect at
        // 0x1004 (word 0x1234 0 0): the dword is 0x1234, pcrel -> 0x2238, which is unmapped
        let decoder = get_decoder(0x93);
        assert!(decoder.is_indirect());
        let mut ctx = DwarfDecodeContext::new(&p, at(&p, 0x1004));
        assert!(decoder.decode(&mut ctx).is_err());
        // a zero value is not dereferenced
        let mut zero = DwarfDecodeContext::new(&p, at(&p, 0x1030));
        assert_eq!(decoder.decode(&mut zero).unwrap(), 0);
        assert_eq!(decoder.to_string(), "DW_EH_PE_udata4 | DW_EH_PE_pcrel | DW_EH_PE_indirect");
    }

    #[test]
    fn display_names_the_format_and_the_application_mode() {
        assert_eq!(get_decoder(0x1b).to_string(), "DW_EH_PE_sdata4 | DW_EH_PE_pcrel");
        assert_eq!(get_decoder(0x03).to_string(), "DW_EH_PE_udata4 | DW_EH_PE_absptr");
        assert_eq!(get_decoder(0xff).to_string(), "DW_EH_PE_omit | DW_EH_PE_omit");
        assert_eq!(DwarfEHDecoder::new(DwarfEhDataDecodeFormat::Udata2, None, false).get_data_application_mode(), DwarfEhDataApplicationMode::AbsPtr);
    }
}
