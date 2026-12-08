use std::sync::Arc;

use crate::program::database::code::listing_store::InstructionId;
use crate::program::database::function::function_store::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;

/// One code unit of a function's extent: what the hasher needs to know of a `CodeUnit`.
///
/// Java's extent is a `List<CodeUnit>` and the hasher tests each member with
/// `instanceof Instruction`; here the two cases are the two variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtentUnit {
    /// An instruction of the program's listing.
    Instruction(InstructionId),
    /// A code unit that is not an instruction: its bytes are hashed as they are.
    Data {
        /// The code unit's minimum address.
        address: Address,
        /// The code unit's length in bytes.
        length: i32,
    },
}

/// Calculates the extent of a function, and returns a deterministic, flow-ordered list of
/// code units comprising the function.
///
/// Port of `ghidra.feature.fid.hash.FunctionExtentGenerator`.
pub trait FunctionExtentGenerator: Send + Sync {
    /// Calculates the extent of a function, and returns a deterministic, flow-ordered list of
    /// code units comprising the function.
    ///
    /// # Arguments
    /// * `program` - the program the function is in
    /// * `func` - the function on which to calculate the extent
    ///
    /// # Returns
    /// The list of code units in the function
    fn calculate_extent(&self, program: &Arc<ProgramDB>, func: &FunctionRecord) -> Vec<ExtentUnit>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoUnits;
    impl FunctionExtentGenerator for NoUnits {
        fn calculate_extent(&self, _program: &Arc<ProgramDB>, _func: &FunctionRecord) -> Vec<ExtentUnit> {
            Vec::new()
        }
    }

    #[test]
    fn the_generator_is_object_safe_and_shareable() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn FunctionExtentGenerator>();
        let generator: Arc<dyn FunctionExtentGenerator> = Arc::new(NoUnits);
        let _ = generator;
    }

    #[test]
    fn extent_units_compare_by_content() {
        use crate::program::model::address::{AddressSpace, AddressSpaceType};
        let space = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1);
        let a = ExtentUnit::Data { address: Address::new(space.clone(), 0x10), length: 4 };
        assert_eq!(a, ExtentUnit::Data { address: Address::new(space, 0x10), length: 4 });
    }
}
