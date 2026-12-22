use crate::format::coff::coff_file_header::CoffFileHeader;
use crate::format::coff::coff_machine_type::IMAGE_FILE_MACHINE_AMD64;
use crate::format::coff::coff_relocation::CoffRelocation;
use crate::format::coff::relocation::coff_relocation_context::CoffRelocationContext;
use crate::format::coff::relocation::coff_relocation_handler::{
    read_int, read_long, write_int, write_long, CoffRelocationError, CoffRelocationHandler,
};
use crate::program::model::address::Address;
use crate::program::model::mem::memory_access_exception::MemoryAccessException;
use crate::program::model::reloc::relocation_result::RelocationResult;
use crate::program::model::reloc::RelocationStatus;
use crate::util::classfinder::extension_point::ExtensionPoint;

/// The relocation is ignored.
pub const IMAGE_REL_AMD64_ABSOLUTE: i16 = 0x0000;
/// The 64-bit VA of the relocation target.
pub const IMAGE_REL_AMD64_ADDR64: i16 = 0x0001;
/// The 32-bit VA of the relocation target.
pub const IMAGE_REL_AMD64_ADDR32: i16 = 0x0002;
/// The 32-bit address without an image base (RVA).
pub const IMAGE_REL_AMD64_ADDR32NB: i16 = 0x0003;
/// The 32-bit relative address from the byte following the relocation.
pub const IMAGE_REL_AMD64_REL32: i16 = 0x0004;
/// The 32-bit address relative to byte distance 1 from the relocation.
pub const IMAGE_REL_AMD64_REL32_1: i16 = 0x0005;
/// The 32-bit address relative to byte distance 2 from the relocation.
pub const IMAGE_REL_AMD64_REL32_2: i16 = 0x0006;
/// The 32-bit address relative to byte distance 3 from the relocation.
pub const IMAGE_REL_AMD64_REL32_3: i16 = 0x0007;
/// The 32-bit address relative to byte distance 4 from the relocation.
pub const IMAGE_REL_AMD64_REL32_4: i16 = 0x0008;
/// The 32-bit address relative to byte distance 5 from the relocation.
pub const IMAGE_REL_AMD64_REL32_5: i16 = 0x0009;
/// The 16-bit section index of the section that contains the target (debugging information).
pub const IMAGE_REL_AMD64_SECTION: i16 = 0x000a;
/// The 32-bit offset of the target from the beginning of its section.
pub const IMAGE_REL_AMD64_SECREL: i16 = 0x000b;
/// A 7-bit unsigned offset from the base of the section that contains the target.
pub const IMAGE_REL_AMD64_SECREL7: i16 = 0x000c;
/// CLR tokens.
pub const IMAGE_REL_AMD64_TOKEN: i16 = 0x000d;
/// A 32-bit signed span-dependent value emitted into the object.
pub const IMAGE_REL_AMD64_SREL32: i16 = 0x000e;
/// A pair that must immediately follow every span-dependent value.
pub const IMAGE_REL_AMD64_PAIR: i16 = 0x000f;
/// A 32-bit signed span-dependent value that is applied at link time.
pub const IMAGE_REL_AMD64_SSPAN32: i16 = 0x0010;

/// `X86_64_CoffRelocationHandler`: the relocations of x86-64 (AMD64) COFF files.
#[derive(Debug, Default, Clone, Copy)]
pub struct X86_64CoffRelocationHandler;

impl ExtensionPoint for X86_64CoffRelocationHandler {}

impl CoffRelocationHandler for X86_64CoffRelocationHandler {
    fn can_relocate(&self, file_header: &CoffFileHeader) -> bool {
        file_header.machine() as u16 == IMAGE_FILE_MACHINE_AMD64
    }

    fn relocate(
        &self,
        address: &Address,
        relocation: &CoffRelocation,
        relocation_context: &mut CoffRelocationContext,
    ) -> Result<RelocationResult, CoffRelocationError> {
        let program = relocation_context.get_program().clone();
        let image_base = program.get_image_base();
        let mut memory = program
            .get_memory_mut()
            .ok_or_else(|| MemoryAccessException::new("program has no memory"))?;

        let mut distance: i32 = 0;
        let mut addend: i64 = i64::from(read_int(&*memory, address)?);
        let mut byte_length = 4; // most relocations affect 4-bytes (change if different)

        match relocation.relocation_type() {
            // We are implementing these types:
            IMAGE_REL_AMD64_ADDR64 => {
                addend = read_long(&*memory, address)?; // overwrite default 4-byte addend
                let value = relocation_context.get_symbol_address(relocation)?.add_wrap(addend).offset();
                write_long(&mut *memory, address, value)?;
                byte_length = 8;
            }
            IMAGE_REL_AMD64_ADDR32 => {
                let value = relocation_context.get_symbol_address(relocation)?.add_wrap(addend).offset() as i32;
                write_int(&mut *memory, address, value)?;
            }
            IMAGE_REL_AMD64_ADDR32NB => {
                let base = image_base.ok_or_else(|| MemoryAccessException::new("program has no image base"))?;
                let value = relocation_context.get_symbol_address(relocation)?.add_wrap(addend).subtract(&base) as i32;
                write_int(&mut *memory, address, value)?;
            }
            t @ (IMAGE_REL_AMD64_REL32
            | IMAGE_REL_AMD64_REL32_1
            | IMAGE_REL_AMD64_REL32_2
            | IMAGE_REL_AMD64_REL32_3
            | IMAGE_REL_AMD64_REL32_4
            | IMAGE_REL_AMD64_REL32_5) => {
                // REL32_n falls through to REL32 with a 'distance' of n
                distance += i32::from(t - IMAGE_REL_AMD64_REL32);
                let mut value =
                    relocation_context.get_symbol_address(relocation)?.add_wrap(addend).subtract(address) as i32;
                value = value.wrapping_sub(distance + 4);
                write_int(&mut *memory, address, value)?;
            }

            // We are choosing to ignore these types:
            IMAGE_REL_AMD64_ABSOLUTE | IMAGE_REL_AMD64_SECTION | IMAGE_REL_AMD64_SECREL | IMAGE_REL_AMD64_TOKEN => {
                return Ok(RelocationResult::SKIPPED);
            }

            // We haven't implemented these types yet:
            _ => return Ok(RelocationResult::UNSUPPORTED),
        }
        Ok(RelocationResult::new(RelocationStatus::Applied, byte_length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, label, program_of_language_with_image_base, Block};
    use crate::program::database::program_db::ProgramDB;
    use crate::program::model::listing::Program;
    use crate::program::model::symbol::SymbolTable;
    use std::collections::HashMap;
    use std::sync::Arc;

    /// A program with `.text` at 0x1000 holding `bytes` and a symbol `target` at 0x2000, and a
    /// context whose symbol table has `target` at index 7.
    fn setup(test: &str, bytes: &[u8]) -> Option<(Arc<ProgramDB>, CoffRelocationContext)> {
        setup_with_base(test, 0, bytes)
    }

    fn setup_with_base(test: &str, image_base: i64, bytes: &[u8]) -> Option<(Arc<ProgramDB>, CoffRelocationContext)> {
        let program = program_of_language_with_image_base(
            test,
            "x86:LE:64:default",
            image_base,
            &[
                Block { name: ".text", start: 0x1000, bytes, execute: true },
                Block { name: ".data", start: 0x2000, bytes: &[0; 16], execute: false },
            ],
        )?;
        label(&program, 0x2000, "target");
        let symbol = program.get_symbol_table().read().unwrap().get_symbols_by_name("target").unwrap().remove(0);
        let mut symbols = HashMap::new();
        symbols.insert(7, symbol);
        let program = Arc::new(program);
        let context = CoffRelocationContext::new(program.clone(), symbols);
        Some((program, context))
    }

    fn relocate(
        context: &mut CoffRelocationContext,
        program: &ProgramDB,
        at_offset: i64,
        symbol_index: i32,
        kind: i16,
    ) -> Result<RelocationResult, CoffRelocationError> {
        X86_64CoffRelocationHandler.relocate(&at(program, at_offset), &CoffRelocation::new(0, symbol_index, kind), context)
    }

    fn bytes_at(program: &ProgramDB, offset: i64, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        assert_eq!(Program::get_memory(program).unwrap().get_bytes(&at(program, offset), &mut out), n);
        out
    }

    #[test]
    fn rel32_call_is_symbol_plus_addend_minus_the_end_of_the_field() {
        // call rel32 with a zero addend; the field is at 0x1001
        let Some((program, mut ctx)) = setup("rel32_call_is_symbol_plus_addend_minus_the_end_of_the_field", &[0xe8, 0, 0, 0, 0]) else { return };
        let result = relocate(&mut ctx, &program, 0x1001, 7, IMAGE_REL_AMD64_REL32).unwrap();
        assert_eq!((result.status(), result.byte_length()), (RelocationStatus::Applied, 4));
        // 0x2000 - 0x1001 - 4
        assert_eq!(bytes_at(&program, 0x1000, 5), [0xe8, 0xfb, 0x0f, 0, 0]);
    }

    #[test]
    fn rel32_n_subtracts_n_more_bytes_for_the_trailing_immediate() {
        // `cmp dword [rip+x], imm8`-style: REL32_1 and REL32_4 keep the addend and subtract 4 + n
        let Some((program, mut ctx)) = setup("rel32_n_subtracts_n_more_bytes_for_the_trailing_immediate", &[0x83, 0x3d, 8, 0, 0, 0, 0, 0, 0, 0]) else { return };
        relocate(&mut ctx, &program, 0x1002, 7, IMAGE_REL_AMD64_REL32_1).unwrap();
        // 0x2000 + 8 - 0x1002 - (1 + 4)
        assert_eq!(bytes_at(&program, 0x1002, 4), 0x1001i32.to_le_bytes());
        let Some((program, mut ctx)) = setup("rel32_n_subtracts_n_more_bytes_for_the_trailing_immediate", &[0x83, 0x3d, 0, 0, 0, 0, 0, 0]) else { return };
        relocate(&mut ctx, &program, 0x1002, 7, IMAGE_REL_AMD64_REL32_4).unwrap();
        // 0x2000 - 0x1002 - (4 + 4)
        assert_eq!(bytes_at(&program, 0x1002, 4), 0x0ff6i32.to_le_bytes());
    }

    #[test]
    fn addr64_adds_the_eight_byte_addend() {
        let mut data = 0x10i64.to_le_bytes().to_vec();
        data.extend_from_slice(&[0; 8]);
        let Some((program, mut ctx)) = setup("addr64_adds_the_eight_byte_addend", &data) else { return };
        let result = relocate(&mut ctx, &program, 0x1000, 7, IMAGE_REL_AMD64_ADDR64).unwrap();
        assert_eq!((result.status(), result.byte_length()), (RelocationStatus::Applied, 8));
        assert_eq!(bytes_at(&program, 0x1000, 8), 0x2010i64.to_le_bytes());
    }

    #[test]
    fn addr32_and_addr32nb_differ_by_the_image_base() {
        let Some((program, mut ctx)) = setup_with_base("addr32_and_addr32nb_differ_by_the_image_base", 0x400, &[4, 0, 0, 0, 4, 0, 0, 0]) else { return };
        relocate(&mut ctx, &program, 0x1000, 7, IMAGE_REL_AMD64_ADDR32).unwrap();
        relocate(&mut ctx, &program, 0x1004, 7, IMAGE_REL_AMD64_ADDR32NB).unwrap();
        assert_eq!(bytes_at(&program, 0x1000, 4), 0x2004i32.to_le_bytes());
        assert_eq!(bytes_at(&program, 0x1004, 4), (0x2004i32 - 0x400).to_le_bytes());
    }

    #[test]
    fn ignored_unsupported_and_symbolless_relocations() {
        let Some((program, mut ctx)) = setup("ignored_unsupported_and_symbolless_relocations", &[1, 2, 3, 4]) else { return };
        for kind in [IMAGE_REL_AMD64_ABSOLUTE, IMAGE_REL_AMD64_SECTION, IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_TOKEN] {
            // ignored ones do not even need a symbol
            let result = relocate(&mut ctx, &program, 0x1000, 99, kind).unwrap();
            assert_eq!(result.status(), RelocationStatus::Skipped);
        }
        for kind in [IMAGE_REL_AMD64_SECREL7, IMAGE_REL_AMD64_SREL32, IMAGE_REL_AMD64_PAIR, IMAGE_REL_AMD64_SSPAN32, 0x40] {
            assert_eq!(relocate(&mut ctx, &program, 0x1000, 7, kind).unwrap().status(), RelocationStatus::Unsupported);
        }
        // a relocation that needs a symbol the table does not have
        match relocate(&mut ctx, &program, 0x1000, 99, IMAGE_REL_AMD64_REL32) {
            Err(CoffRelocationError::Relocation(e)) => assert_eq!(e.message(), "missing required symbol"),
            other => panic!("{other:?}"),
        }
        assert_eq!(bytes_at(&program, 0x1000, 4), [1, 2, 3, 4], "nothing was written");
    }

    #[test]
    fn a_relocation_outside_memory_is_a_memory_error() {
        let Some((program, mut ctx)) = setup("a_relocation_outside_memory_is_a_memory_error", &[0; 4]) else { return };
        assert!(matches!(
            relocate(&mut ctx, &program, 0x9000, 7, IMAGE_REL_AMD64_REL32),
            Err(CoffRelocationError::Memory(_))
        ));
    }

    #[test]
    fn only_amd64_files_are_relocated_by_this_handler() {
        let mut data = Vec::new();
        for v in [0x8664u16, 0, 0, 0, 0, 0, 0, 0] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        data.resize(22, 0);
        // magic 0x8664 at 0; nscns 0; timdat 0; symptr 0; nsyms 0; opthdr 0; flags 0
        let provider = std::rc::Rc::new(crate::app::util::bin::byte_array_provider::ByteArrayProvider::new(data.clone()));
        let header = CoffFileHeader::from_byte_provider(provider).unwrap();
        assert!(X86_64CoffRelocationHandler.can_relocate(&header));
        data[0] = 0x4c;
        data[1] = 0x01;
        let provider = std::rc::Rc::new(crate::app::util::bin::byte_array_provider::ByteArrayProvider::new(data));
        let header = CoffFileHeader::from_byte_provider(provider).unwrap();
        assert!(!X86_64CoffRelocationHandler.can_relocate(&header));
        assert!(crate::format::coff::relocation::coff_relocation_handler_factory::get_handler(&header).is_some());
    }
}
