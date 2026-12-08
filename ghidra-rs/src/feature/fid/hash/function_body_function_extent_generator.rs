use std::sync::Arc;

use crate::program::database::function::function_store::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::AddressSetView;

use super::function_extent_generator::{ExtentUnit, FunctionExtentGenerator};

/// Calculates the function extent by the function body; i.e. what's saved
/// in the database as the body, which could be totally wrong (but then
/// again, so could we, if we try to determine it ourselves).
///
/// Port of `ghidra.feature.fid.hash.FunctionBodyFunctionExtentGenerator`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FunctionBodyFunctionExtentGenerator;

impl FunctionExtentGenerator for FunctionBodyFunctionExtentGenerator {
    /// The instructions that start in the function's body, in address order
    /// (`listing.getInstructions(body, true)`); empty for an empty body.
    fn calculate_extent(&self, program: &Arc<ProgramDB>, func: &FunctionRecord) -> Vec<ExtentUnit> {
        let body = func.body();
        if body.is_empty() {
            return Vec::new();
        }
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        let mut units = Vec::new();
        for range in body.address_ranges() {
            units.extend(
                listing
                    .instructions_in(range.min_address(), range.max_address())
                    .map(ExtentUnit::Instruction),
            );
        }
        units
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::hash::test_support::{function_with_body, toy_program};

    /// `0x1000: bz r0,0x1006 / 0x1002: mov r1,0x2a / 0x1004: jmp 0x1008 / 0x1006: add r1,r0 / 0x1008: ret`
    const CODE: [u8; 10] = [0x70, 0x04, 0x11, 0x2a, 0x20, 0x02, 0x61, 0x00, 0x31, 0x00];

    #[test]
    fn the_extent_is_the_instructions_of_the_body_in_address_order() {
        let program = toy_program(&CODE);
        let function = function_with_body(&program, 0x1000, &[(0x1000, 0x1009)]);
        let extent = FunctionBodyFunctionExtentGenerator.calculate_extent(&program, &function);
        assert_eq!(extent.len(), 5);
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap();
        let addresses: Vec<i64> = extent
            .iter()
            .map(|unit| match unit {
                ExtentUnit::Instruction(id) => listing.record(*id).address().offset(),
                ExtentUnit::Data { .. } => unreachable!("a function body yields instructions"),
            })
            .collect();
        assert_eq!(addresses, vec![0x1000, 0x1002, 0x1004, 0x1006, 0x1008]);
    }

    #[test]
    fn a_body_with_two_ranges_yields_each_range_in_order() {
        let program = toy_program(&CODE);
        let function = function_with_body(&program, 0x1000, &[(0x1000, 0x1005), (0x1008, 0x1009)]);
        let extent = FunctionBodyFunctionExtentGenerator.calculate_extent(&program, &function);
        assert_eq!(extent.len(), 4);
    }

    #[test]
    fn only_instructions_that_start_in_the_body_are_in_the_extent() {
        let program = toy_program(&CODE);
        // [0x1000, 0x1001] holds the start of the first instruction only
        let function = function_with_body(&program, 0x1000, &[(0x1000, 0x1001)]);
        assert_eq!(FunctionBodyFunctionExtentGenerator.calculate_extent(&program, &function).len(), 1);
    }

    #[test]
    fn a_body_that_starts_no_instruction_has_an_empty_extent() {
        let program = toy_program(&CODE);
        // 0x1001 is the middle of the first instruction
        let function = function_with_body(&program, 0x1001, &[(0x1001, 0x1001)]);
        assert!(FunctionBodyFunctionExtentGenerator.calculate_extent(&program, &function).is_empty());
    }
}
