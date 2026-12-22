use crate::format::coff::coff_file_header::CoffFileHeader;
use crate::format::coff::coff_machine_type::IMAGE_FILE_MACHINE_I386;
use crate::format::coff::coff_relocation::CoffRelocation;
use crate::format::coff::relocation::coff_relocation_context::CoffRelocationContext;
use crate::format::coff::relocation::coff_relocation_handler::{
    read_int, write_int, CoffRelocationError, CoffRelocationHandler,
};
use crate::program::model::address::Address;
use crate::program::model::mem::memory_access_exception::MemoryAccessException;
use crate::program::model::reloc::relocation_result::RelocationResult;
use crate::program::model::reloc::RelocationStatus;
use crate::util::classfinder::extension_point::ExtensionPoint;

/// The relocation is ignored.
pub const IMAGE_REL_I386_ABSOLUTE: i16 = 0x0000;
/// Not supported.
pub const IMAGE_REL_I386_DIR16: i16 = 0x0001;
/// Not supported.
pub const IMAGE_REL_I386_REL16: i16 = 0x0002;
/// The target's 32-bit VA.
pub const IMAGE_REL_I386_DIR32: i16 = 0x0006;
/// The target's 32-bit RVA.
pub const IMAGE_REL_I386_DIR32NB: i16 = 0x0007;
/// Not supported.
pub const IMAGE_REL_I386_SEG12: i16 = 0x0009;
/// The 16-bit section index of the section that contains the target (debugging information).
pub const IMAGE_REL_I386_SECTION: i16 = 0x000a;
/// The 32-bit offset of the target from the beginning of its section.
pub const IMAGE_REL_I386_SECREL: i16 = 0x000b;
/// The CLR token.
pub const IMAGE_REL_I386_TOKEN: i16 = 0x000c;
/// A 7-bit offset from the base of the section that contains the target.
pub const IMAGE_REL_I386_SECREL7: i16 = 0x000d;
/// The 32-bit relative displacement to the target, from the byte following the relocation.
pub const IMAGE_REL_I386_REL32: i16 = 0x0014;

/// `X86_32_CoffRelocationHandler`: the relocations of x86 (i386) COFF files.
#[derive(Debug, Default, Clone, Copy)]
pub struct X86_32CoffRelocationHandler;

impl ExtensionPoint for X86_32CoffRelocationHandler {}

impl CoffRelocationHandler for X86_32CoffRelocationHandler {
    fn can_relocate(&self, file_header: &CoffFileHeader) -> bool {
        file_header.machine() as u16 == IMAGE_FILE_MACHINE_I386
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

        let addend = i64::from(read_int(&*memory, address)?);
        let byte_length = 4; // most relocations affect 4-bytes (change if different)

        match relocation.relocation_type() {
            // We are implementing these types:
            IMAGE_REL_I386_DIR32 => {
                let value = relocation_context.get_symbol_address(relocation)?.add_wrap(addend).offset() as i32;
                write_int(&mut *memory, address, value)?;
            }
            IMAGE_REL_I386_DIR32NB => {
                let base = image_base.ok_or_else(|| MemoryAccessException::new("program has no image base"))?;
                let value = relocation_context.get_symbol_address(relocation)?.add_wrap(addend).subtract(&base) as i32;
                write_int(&mut *memory, address, value)?;
            }
            IMAGE_REL_I386_REL32 => {
                let mut value =
                    relocation_context.get_symbol_address(relocation)?.add_wrap(addend).subtract(address) as i32;
                value = value.wrapping_sub(4);
                write_int(&mut *memory, address, value)?;
            }

            // We are choosing to ignore these types:
            IMAGE_REL_I386_ABSOLUTE | IMAGE_REL_I386_SECTION | IMAGE_REL_I386_SECREL | IMAGE_REL_I386_TOKEN => {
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

    fn setup(test: &str, bytes: &[u8]) -> Option<(Arc<ProgramDB>, CoffRelocationContext)> {
        setup_with_base(test, 0, bytes)
    }

    fn setup_with_base(test: &str, image_base: i64, bytes: &[u8]) -> Option<(Arc<ProgramDB>, CoffRelocationContext)> {
        let program = program_of_language_with_image_base(
            test,
            "x86:LE:32:default",
            image_base,
            &[
                Block { name: ".text", start: 0x1000, bytes, execute: true },
                Block { name: ".data", start: 0x2000, bytes: &[0; 16], execute: false },
            ],
        )?;
        label(&program, 0x2000, "target");
        let symbol = program.get_symbol_table().read().unwrap().get_symbols_by_name("target").unwrap().remove(0);
        let mut symbols = HashMap::new();
        symbols.insert(3, symbol);
        let program = Arc::new(program);
        let context = CoffRelocationContext::new(program.clone(), symbols);
        Some((program, context))
    }

    fn relocate(
        context: &mut CoffRelocationContext,
        program: &ProgramDB,
        at_offset: i64,
        kind: i16,
    ) -> Result<RelocationResult, CoffRelocationError> {
        X86_32CoffRelocationHandler.relocate(&at(program, at_offset), &CoffRelocation::new(0, 3, kind), context)
    }

    fn word_at(program: &ProgramDB, offset: i64) -> i32 {
        let mut out = [0u8; 4];
        assert_eq!(Program::get_memory(program).unwrap().get_bytes(&at(program, offset), &mut out), 4);
        i32::from_le_bytes(out)
    }

    #[test]
    fn dir32_is_symbol_plus_addend() {
        // `push offset target+8`: the field holds the addend
        let Some((program, mut ctx)) = setup("dir32_is_symbol_plus_addend", &[0x68, 8, 0, 0, 0]) else { return };
        let result = relocate(&mut ctx, &program, 0x1001, IMAGE_REL_I386_DIR32).unwrap();
        assert_eq!((result.status(), result.byte_length()), (RelocationStatus::Applied, 4));
        assert_eq!(word_at(&program, 0x1001), 0x2008);
    }

    #[test]
    fn rel32_call_is_relative_to_the_end_of_the_field() {
        let Some((program, mut ctx)) = setup("rel32_call_is_relative_to_the_end_of_the_field", &[0xe8, 0, 0, 0, 0]) else { return };
        relocate(&mut ctx, &program, 0x1001, IMAGE_REL_I386_REL32).unwrap();
        assert_eq!(word_at(&program, 0x1001), 0x2000 - 0x1001 - 4);
    }

    #[test]
    fn dir32nb_is_relative_to_the_image_base() {
        let Some((program, mut ctx)) = setup_with_base("dir32nb_is_relative_to_the_image_base", 0x1000, &[0, 0, 0, 0]) else { return };
        relocate(&mut ctx, &program, 0x1000, IMAGE_REL_I386_DIR32NB).unwrap();
        assert_eq!(word_at(&program, 0x1000), 0x1000);
    }

    #[test]
    fn ignored_and_unsupported_types() {
        let Some((program, mut ctx)) = setup("ignored_and_unsupported_types", &[9, 9, 9, 9]) else { return };
        for kind in [IMAGE_REL_I386_ABSOLUTE, IMAGE_REL_I386_SECTION, IMAGE_REL_I386_SECREL, IMAGE_REL_I386_TOKEN] {
            assert_eq!(relocate(&mut ctx, &program, 0x1000, kind).unwrap().status(), RelocationStatus::Skipped);
        }
        for kind in [IMAGE_REL_I386_DIR16, IMAGE_REL_I386_REL16, IMAGE_REL_I386_SEG12, IMAGE_REL_I386_SECREL7, 0x55] {
            assert_eq!(relocate(&mut ctx, &program, 0x1000, kind).unwrap().status(), RelocationStatus::Unsupported);
        }
        assert_eq!(word_at(&program, 0x1000), 0x0909_0909);
    }
}
