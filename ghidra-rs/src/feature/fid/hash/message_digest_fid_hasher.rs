use std::sync::Arc;

use crate::generic::hash::{MessageDigest, MessageDigestFactory};
use crate::program::database::function::function_store::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::database::references::reference_store::ReferenceStore;
use crate::program::database::reloc::relocation_store::RelocationStore;
use crate::program::model::symbol::Reference;
use crate::program::model::address::Address;
use crate::program::model::lang::mask::Mask;
use crate::program::model::lang::operand_type::OperandType;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::listing::instruction::{Instruction, OperandValue};
use crate::program::model::listing::Program;
use crate::program::model::mem::{Memory, MemoryAccessException};
use crate::util::search::instruction_skipper::InstructionSkipper;

use super::fid_hash_quad_impl::FidHashQuadImpl;
use super::fid_hasher::FidHasher;
use super::function_extent_generator::{ExtentUnit, FunctionExtentGenerator};

/// `0xfeeddead` as Java's `int` literal: a placeholder meaning "a scalar or address is here but
/// its value is not used".
const PLACEHOLDER: i32 = 0xfeed_dead_u32 as i32;

/// The most code units hashed: Java stops at `Short.MAX_VALUE - 1` so the count fits a `short`.
const MAX_CODE_UNIT_INDEX: i32 = i16::MAX as i32 - 1;

/// Given a [`FunctionExtentGenerator`] and a [`MessageDigestFactory`], will combine
/// both to become a [`FidHasher`].
///
/// Port of `ghidra.feature.fid.hash.MessageDigestFidHasher`. Java keeps two digests and a
/// 110000-byte buffer in the hasher and reuses them (which makes a hasher single-threaded);
/// here each [`hash`](FidHasher::hash) makes its own, which hashes identically and lets one
/// hasher serve several threads.
pub struct MessageDigestFidHasher {
    short_code_unit_limit: i8,
    generator: Arc<dyn FunctionExtentGenerator>,
    digest_factory: Arc<dyn MessageDigestFactory + Send + Sync>,
    skippers: Vec<Arc<dyn InstructionSkipper + Send + Sync>>,
}

impl MessageDigestFidHasher {
    /// Java: `new MessageDigestFidHasher(FunctionExtentGenerator, byte, MessageDigestFactory,
    /// Collection<InstructionSkipper>)`.
    pub fn new(
        generator: Arc<dyn FunctionExtentGenerator>,
        short_code_unit_limit: i8,
        digest_factory: Arc<dyn MessageDigestFactory + Send + Sync>,
        skippers: Vec<Arc<dyn InstructionSkipper + Send + Sync>>,
    ) -> Self {
        Self { short_code_unit_limit, generator, digest_factory, skippers }
    }

    /// The code unit count below which a function is too short to hash.
    pub fn code_unit_threshold(&self) -> i8 {
        self.short_code_unit_limit
    }

    /// The instruction skippers this hasher was configured with, in the order supplied.
    pub fn skippers(&self) -> &[Arc<dyn InstructionSkipper + Send + Sync>] {
        &self.skippers
    }

    /// The extent generator this hasher was configured with.
    pub fn generator(&self) -> &Arc<dyn FunctionExtentGenerator> {
        &self.generator
    }

    /// The digest factory this hasher was configured with.
    pub fn digest_factory(&self) -> &Arc<dyn MessageDigestFactory + Send + Sync> {
        &self.digest_factory
    }

    /// Whether any relocation lies on the bytes of an operand: the part of the instruction
    /// `mask` selects. Port of the private static `hasRelocation`.
    fn has_relocation(
        mask: &dyn Mask,
        min_address: &Address,
        max_address: &Address,
        relocations: &RelocationStore,
    ) -> bool {
        let bytes = mask.get_bytes();
        let mut min_address = min_address.clone();
        let mut max_address = max_address.clone();
        for b in &bytes {
            if *b != 0 {
                break;
            }
            min_address = min_address.add_wrap(1);
        }
        for b in bytes.iter().rev() {
            if *b != 0 {
                break;
            }
            max_address = max_address.add_wrap(-1);
        }
        relocations.has_relocation_in_range(&min_address, &max_address)
    }

    /// The type of operand `op_index` of the instruction at `address`, as a listing instruction
    /// reports it: the prototype's type, plus [`OperandType::ADDRESS`] when the operand's primary
    /// reference goes to a stack, external or memory address (`InstructionDB.getOperandType`).
    /// That is what makes `lea rcx,[0x1400071a0]` an address operand rather than a plain scalar.
    fn operand_type(
        instruction: &dyn Instruction,
        op_index: i32,
        address: &Address,
        references: &ReferenceStore,
    ) -> u32 {
        let mut operand_type = instruction.get_operand_type(op_index) as u32;
        if let Some(reference) = references.primary_reference_from(address, op_index) {
            let to = reference.to_address();
            if to.is_stack_address() || to.is_external_address() || to.is_memory_address() {
                operand_type |= OperandType::ADDRESS;
            }
        }
        operand_type
    }

    /// Hashes the code units of `extent`; [`hash`](FidHasher::hash) after the extent is known.
    ///
    /// # Errors
    /// [`MemoryAccessException`] if a code unit's bytes cannot be read, or an instruction of the
    /// extent cannot be rebuilt from them.
    pub fn hash_extent(
        &self,
        program: &Arc<ProgramDB>,
        extent: &[ExtentUnit],
    ) -> Result<Option<FidHashQuadImpl>, MemoryAccessException> {
        let limit = i32::from(self.short_code_unit_limit);
        if (extent.len() as i64) < i64::from(limit) {
            return Ok(None); // Not enough code units
        }
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        let memory = program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        let relocations = program.get_relocation_store();
        let relocations = relocations.read().unwrap_or_else(|p| p.into_inner());
        let references = program.get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        let as_program: Arc<dyn Program> = program.clone();
        let factory = SleighLanguage::get_address_factory(program.get_language());

        let mut full_digest = self.digest_factory.create_digest();
        let mut specific_digest = self.digest_factory.create_digest();

        let mut specific_count: i32 = 0;
        let mut call_count: i32 = 0;
        let mut code_unit_index: i32 = -1;

        for unit in extent {
            code_unit_index += 1;
            if code_unit_index >= MAX_CODE_UNIT_INDEX {
                break;
            }
            let (min_address, amount_to_fetch) = match unit {
                ExtentUnit::Instruction(id) => {
                    let record = listing.record(*id);
                    (record.address().clone(), record.length().max(0) as usize)
                }
                ExtentUnit::Data { address, length } => (address.clone(), (*length).max(0) as usize),
            };
            let mut buffer = vec![0u8; amount_to_fetch];
            let actual_number_read = Memory::get_bytes(&*memory, &min_address, &mut buffer);
            if actual_number_read == 0 && amount_to_fetch > 0 {
                return Err(MemoryAccessException::new(format!(
                    "Unable to read the bytes of the code unit at {min_address}"
                )));
            }
            if let ExtentUnit::Instruction(id) = unit {
                let max_address = min_address.add_wrap(amount_to_fetch as i64 - 1);
                if self.skippers.iter().any(|skipper| skipper.should_skip(&buffer)) {
                    code_unit_index -= 1; // Don't count this in the score
                    continue;
                }
                let instruction = listing
                    .to_instruction(*id, &*memory, Some(as_program.clone()), factory.clone())
                    .ok_or_else(|| {
                        MemoryAccessException::new(format!("Unable to rebuild the instruction at {min_address}"))
                    })?;
                let instruction: &dyn Instruction = &instruction;
                if instruction.get_flow_type().is_call() {
                    call_count += 1;
                }
                // this block updates the specific hash with all the operand scalars
                // in the instruction (whereas the full hash has masked all the operands
                // out from the instruction opcodes)
                let prototype = instruction.get_prototype();
                let instruct_mask = prototype.get_instruction_mask();
                for ii in 0..instruction.get_num_operands() {
                    let Some(operand_mask) = prototype.get_operand_value_mask(ii) else {
                        continue;
                    };
                    let mut specific_update: i32 = (ii + 1).wrapping_mul(7777); // Order independent subhash (into specificDigest) for 1 operand
                    let mut full_update: i32 = specific_update; // Order independent subhash (into fullDigest) for 1 operand
                    for obj in instruction.get_op_objects(ii) {
                        match obj {
                            OperandValue::Scalar(scalar) => {
                                let operand_type = Self::operand_type(instruction, ii, &min_address, &references);
                                let mut val: i64 = scalar.get_signed_value();
                                if Self::has_relocation(&*operand_mask, &min_address, &max_address, &relocations) {
                                    // If we know scalar is part of an address, do not include
                                    val = i64::from(PLACEHOLDER); // Placeholder hash, meaning scalar present but not used
                                } else if OperandType::is_scalar(operand_type) {
                                    // If whole operand is the scalar
                                    if OperandType::is_address(operand_type) {
                                        // Make sure its not an address
                                        val = i64::from(PLACEHOLDER); // Scalar is present but value not used in hash
                                    } else {
                                        specific_count += 1; // Count the fact that value is used in hash
                                    }
                                } else if val >= 256 || val <= -256 {
                                    // Not the whole operand: make sure scalar is small
                                    val = i64::from(PLACEHOLDER); // Scalar is present but value not used in hash
                                } else {
                                    specific_count += 1; // Count the fact that value is used in hash
                                }
                                // Mix scalar value to get more bit diversity, add in a commutative way
                                specific_update = specific_update
                                    .wrapping_add((val as i32).wrapping_add(1_234_567).wrapping_mul(67_999));
                                full_update = full_update.wrapping_add(PLACEHOLDER); // Scalar value is never used in full hash, indicate scalar was present
                            }
                            OperandValue::Register(register) => {
                                // Registers get thrown in to all 3 hashes
                                let val = register.offset(); // Use offset in register space in hash
                                let val = val.wrapping_add(7_654_321).wrapping_mul(98_777); // Different mixing function to distinguish from scalar
                                full_update = full_update.wrapping_add(val);
                                specific_update = specific_update.wrapping_add(val);
                            }
                            OperandValue::Address(_) => {
                                // Hash in placeholder value for address scalar (value is not used)
                                specific_update = specific_update
                                    .wrapping_add(PLACEHOLDER.wrapping_add(1_234_567).wrapping_mul(67_999));
                                full_update = full_update.wrapping_add(PLACEHOLDER);
                            }
                            OperandValue::Character(_) | OperandValue::Text(_) => {}
                        }
                    }
                    full_digest.update_int(full_update);
                    specific_digest.update_int(specific_update);
                }
                match instruct_mask {
                    Some(mask) => {
                        // `Mask.applyMask(buffer, 0, buffer, 0)`: the bytes the mask covers are
                        // masked, any bytes past it stay as they are
                        for (byte, m) in buffer.iter_mut().zip(mask.get_bytes()) {
                            *byte &= m;
                        }
                    }
                    None => {
                        // something really bad happened with the instruction prototype not being
                        // able to tell what the mask is; make the entire code unit constant because it
                        // cannot give us reliable information
                        for byte in buffer.iter_mut().take(actual_number_read) {
                            *byte = 0xa5;
                        }
                    }
                }
            }
            full_digest.update_bytes_with_offset(&buffer, 0, actual_number_read);
            specific_digest.update_bytes_with_offset(&buffer, 0, actual_number_read);
        }

        // codeUnitIndex is now a length, not the index of the last element
        code_unit_index += 1;

        if code_unit_index < limit {
            return Ok(None);
        }

        let full_count = (code_unit_index - call_count) as i16;
        let additional_specific_count = specific_count.min(i32::from(i8::MAX)) as i8;

        Ok(Some(FidHashQuadImpl::new(
            full_count,
            full_digest.digest_long(),
            additional_specific_count,
            specific_digest.digest_long(),
        )))
    }
}

impl FidHasher for MessageDigestFidHasher {
    fn hash(
        &self,
        program: &Arc<ProgramDB>,
        func: &FunctionRecord,
    ) -> Result<Option<FidHashQuadImpl>, MemoryAccessException> {
        let extent = self.generator.calculate_extent(program, func);
        self.hash_extent(program, &extent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::hash::test_support::{function_with_body, toy_address, toy_program};
    use crate::feature::fid::hash::{FidHashQuad, FunctionBodyFunctionExtentGenerator};
    use crate::generic::hash::FNV1a64MessageDigestFactory;
    use crate::program::model::reloc::{RelocationStatus, RelocationTable};
    use crate::program::seam_stubs::Processor;
    use crate::util::classfinder::extension_point::ExtensionPoint;

    fn hasher_with(skippers: Vec<Arc<dyn InstructionSkipper + Send + Sync>>) -> MessageDigestFidHasher {
        MessageDigestFidHasher::new(
            Arc::new(FunctionBodyFunctionExtentGenerator),
            4,
            Arc::new(FNV1a64MessageDigestFactory),
            skippers,
        )
    }

    fn hash_function(program: &Arc<ProgramDB>, last: i64) -> Option<FidHashQuadImpl> {
        let function = function_with_body(program, 0x1000, &[(0x1000, last)]);
        hasher_with(Vec::new()).hash(program, &function).unwrap()
    }

    /// `mov r1, imm` four times, then `ret`: ten bytes at `0x1000`.
    fn movs(imms: [u8; 4]) -> Vec<u8> {
        let mut code = Vec::new();
        for imm in imms {
            code.extend_from_slice(&[0x11, imm]);
        }
        code.extend_from_slice(&[0x31, 0x00]);
        code
    }

    #[test]
    fn a_function_shorter_than_the_limit_is_not_hashed() {
        // mov, mov, ret: three code units
        let program = toy_program(&[0x11, 0x01, 0x11, 0x02, 0x31, 0x00]);
        assert_eq!(hash_function(&program, 0x1005), None);
        // four code units are enough
        let program = toy_program(&[0x11, 0x01, 0x11, 0x02, 0x11, 0x03, 0x31, 0x00]);
        assert_eq!(hash_function(&program, 0x1007).unwrap().code_unit_size(), 4);
    }

    #[test]
    fn the_masked_bytes_and_operand_mixes_of_a_function_are_what_the_digests_see() {
        let program = toy_program(&movs([0x2a, 0x2a, 0x2a, 0x2a]));
        let quad = hash_function(&program, 0x1009).unwrap();

        // r1 is at offset 4 of the register space; the immediate is a plain scalar operand
        let register_mix = (4i32 + 7_654_321).wrapping_mul(98_777);
        let placeholder = 0xfeed_dead_u32 as i32;
        let mut full = FNV1a64MessageDigestFactory.create_digest();
        let mut specific = FNV1a64MessageDigestFactory.create_digest();
        for _ in 0..4 {
            full.update_int(7777i32.wrapping_add(register_mix));
            specific.update_int(7777i32.wrapping_add(register_mix));
            full.update_int(15_554i32.wrapping_add(placeholder));
            specific.update_int(15_554i32.wrapping_add((0x2ai32 + 1_234_567).wrapping_mul(67_999)));
            // the instruction mask keeps the opcode nibble only
            full.update_bytes(&[0x10, 0x00]);
            specific.update_bytes(&[0x10, 0x00]);
        }
        // ret has no operands: only its masked bytes
        full.update_bytes(&[0x30, 0x00]);
        specific.update_bytes(&[0x30, 0x00]);

        assert_eq!(quad, FidHashQuadImpl::new(5, full.digest_long(), 4, specific.digest_long()));
    }

    #[test]
    fn immediates_change_the_specific_hash_and_never_the_full_hash() {
        let a = hash_function(&toy_program(&movs([1, 2, 3, 4])), 0x1009).unwrap();
        let b = hash_function(&toy_program(&movs([9, 8, 7, 6])), 0x1009).unwrap();
        assert_eq!(a.full_hash(), b.full_hash());
        assert_ne!(a.specific_hash(), b.specific_hash());
        assert_eq!(a.code_unit_size(), b.code_unit_size());
        assert_eq!(a.specific_hash_additional_size(), 4);
        assert_eq!(b.specific_hash_additional_size(), 4);
    }

    #[test]
    fn registers_change_every_hash() {
        let mut other = movs([1, 2, 3, 4]);
        other[0] = 0x10; // mov r0, 1
        let a = hash_function(&toy_program(&movs([1, 2, 3, 4])), 0x1009).unwrap();
        let b = hash_function(&toy_program(&other), 0x1009).unwrap();
        assert_ne!(a.full_hash(), b.full_hash());
        assert_ne!(a.specific_hash(), b.specific_hash());
    }

    #[test]
    fn a_scalar_operand_with_a_memory_reference_is_an_address_and_is_not_used() {
        use crate::program::model::symbol::{RefType, SourceType};
        let reference = |program: &Arc<ProgramDB>| {
            program
                .get_reference_store()
                .write()
                .unwrap()
                .add_memory_reference(
                    toy_address(program, 0x1000),
                    toy_address(program, 0x2000),
                    RefType::Data,
                    SourceType::Analysis,
                    1,
                )
                .unwrap();
        };
        let a = toy_program(&movs([1, 2, 3, 4]));
        reference(&a);
        let b = toy_program(&movs([9, 2, 3, 4]));
        reference(&b);
        let plain = hash_function(&toy_program(&movs([1, 2, 3, 4])), 0x1009).unwrap();
        let a = hash_function(&a, 0x1009).unwrap();
        let b = hash_function(&b, 0x1009).unwrap();
        // `InstructionDB.getOperandType` adds ADDRESS for a primary reference to memory, so the whole-operand
        // scalar is a placeholder and no longer counts
        assert_eq!(a, b);
        assert_eq!(a.specific_hash_additional_size(), 3);
        assert_eq!(plain.specific_hash_additional_size(), 4);
        assert_eq!(a.full_hash(), plain.full_hash());
    }

    #[test]
    fn a_relocation_on_an_operand_hides_the_scalar() {
        let relocate = |program: &Arc<ProgramDB>| {
            program.get_relocation_store().write().unwrap().add(
                toy_address(program, 0x1001),
                RelocationStatus::Applied,
                1,
                vec![],
                None,
                None,
            );
        };
        let a = toy_program(&movs([1, 2, 3, 4]));
        relocate(&a);
        let b = toy_program(&movs([9, 2, 3, 4]));
        relocate(&b);
        let plain = hash_function(&toy_program(&movs([1, 2, 3, 4])), 0x1009).unwrap();
        let a = hash_function(&a, 0x1009).unwrap();
        let b = hash_function(&b, 0x1009).unwrap();
        // the relocated scalar contributes only its placeholder, so its value no longer matters
        assert_eq!(a, b);
        // and it is no longer counted as a scalar the hash uses
        assert_eq!(a.specific_hash_additional_size(), 3);
        assert_eq!(plain.specific_hash_additional_size(), 4);
        assert_ne!(a.specific_hash(), plain.specific_hash());
        assert_eq!(a.full_hash(), plain.full_hash());
    }

    #[test]
    fn a_relocation_outside_an_operands_bytes_does_not_hide_it() {
        let program = toy_program(&movs([1, 2, 3, 4]));
        // 0x1000 is the opcode/register byte of the first mov: not part of the immediate's mask
        program.get_relocation_store().write().unwrap().add(
            toy_address(&program, 0x1000),
            RelocationStatus::Applied,
            1,
            vec![],
            None,
            None,
        );
        let hashed = hash_function(&program, 0x1009).unwrap();
        let plain = hash_function(&toy_program(&movs([1, 2, 3, 4])), 0x1009).unwrap();
        // the register operand's mask covers byte 0, but a register is not a scalar: nothing changes
        assert_eq!(hashed, plain);
    }

    #[test]
    fn an_address_operand_adds_no_scalar_to_the_count() {
        // bz r0, +2 four times, then ret
        let program = toy_program(&[0x70, 0x00, 0x70, 0x00, 0x70, 0x00, 0x70, 0x00, 0x31, 0x00]);
        let quad = hash_function(&program, 0x1009).unwrap();
        assert_eq!(quad.specific_hash_additional_size(), 0);
        assert_eq!(quad.code_unit_size(), 5);
    }

    struct SkipBytes(Vec<u8>);
    impl ExtensionPoint for SkipBytes {}
    impl InstructionSkipper for SkipBytes {
        fn get_applicable_processor(&self) -> Box<dyn Processor> {
            struct Toy;
            impl Processor for Toy {
                fn name(&self) -> String {
                    "toy".to_string()
                }
            }
            Box::new(Toy)
        }

        fn should_skip(&self, buffer: &[u8]) -> bool {
            buffer == self.0.as_slice()
        }
    }

    #[test]
    fn skipped_instructions_are_neither_counted_nor_hashed() {
        // five movs, one of which is skipped: it hashes like the four that remain
        let skipper: Arc<dyn InstructionSkipper + Send + Sync> = Arc::new(SkipBytes(vec![0x11, 0x63]));
        let with_extra = toy_program(&[0x11, 0x01, 0x11, 0x02, 0x11, 0x63, 0x11, 0x03, 0x11, 0x04, 0x31, 0x00]);
        let function = function_with_body(&with_extra, 0x1000, &[(0x1000, 0x100b)]);
        let skipped = hasher_with(vec![skipper]).hash(&with_extra, &function).unwrap().unwrap();
        let without = hash_function(&toy_program(&[0x11, 0x01, 0x11, 0x02, 0x11, 0x03, 0x11, 0x04, 0x31, 0x00]), 0x1009).unwrap();
        assert_eq!(skipped, without);
        assert_eq!(skipped.code_unit_size(), 5);
        // without the skipper the extra mov is hashed
        let counted = hasher_with(Vec::new()).hash(&with_extra, &function).unwrap().unwrap();
        assert_eq!(counted.code_unit_size(), 6);
        assert_ne!(counted.full_hash(), skipped.full_hash());
    }

    #[test]
    fn units_that_are_not_instructions_are_hashed_as_their_bytes() {
        let program = toy_program(&movs([1, 2, 3, 4]));
        let data = |offset| ExtentUnit::Data { address: toy_address(&program, offset), length: 2 };
        let extent = [data(0x1000), data(0x1002), data(0x1004), data(0x1006)];
        let quad = hasher_with(Vec::new()).hash_extent(&program, &extent).unwrap().unwrap();

        let mut expected = FNV1a64MessageDigestFactory.create_digest();
        expected.update_bytes(&[0x11, 1, 0x11, 2, 0x11, 3, 0x11, 4]);
        let expected = expected.digest_long();
        assert_eq!(quad, FidHashQuadImpl::new(4, expected, 0, expected));
    }

    #[test]
    fn an_extent_shorter_than_the_limit_is_not_hashed() {
        let program = toy_program(&movs([1, 2, 3, 4]));
        let data = |offset| ExtentUnit::Data { address: toy_address(&program, offset), length: 2 };
        let extent = [data(0x1000), data(0x1002), data(0x1004)];
        assert_eq!(hasher_with(Vec::new()).hash_extent(&program, &extent).unwrap(), None);
    }

    #[test]
    fn an_unreadable_code_unit_is_a_memory_access_error() {
        let program = toy_program(&movs([1, 2, 3, 4]));
        let data = |offset| ExtentUnit::Data { address: toy_address(&program, offset), length: 2 };
        let extent = [data(0x1000), data(0x1002), data(0x1004), data(0x5000)];
        assert!(hasher_with(Vec::new()).hash_extent(&program, &extent).is_err());
    }

    #[test]
    fn the_hasher_reports_how_it_was_configured() {
        let hasher = hasher_with(vec![Arc::new(SkipBytes(vec![0x90]))]);
        assert_eq!(hasher.code_unit_threshold(), 4);
        assert_eq!(hasher.skippers().len(), 1);
    }
}
