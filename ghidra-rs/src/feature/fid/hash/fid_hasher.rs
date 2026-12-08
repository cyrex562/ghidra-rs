use std::sync::Arc;

use crate::program::database::function::function_store::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::mem::MemoryAccessException;

use super::fid_hash_quad_impl::FidHashQuadImpl;

/// FidHasher is an interface with one method--hash. It's used by the FID system to hash
/// a function for inclusion in a FID library, or for searching the libraries for a match.
///
/// Port of `ghidra.feature.fid.hash.FidHasher`. Java's `hash(Function)` finds the program through
/// `Function.getProgram()`; a [`FunctionRecord`] does not know its program, so it is passed too.
pub trait FidHasher: Send + Sync {
    /// Computes the hash for a given function.
    ///
    /// # Arguments
    /// * `program` - the program the function is in
    /// * `func` - the function to hash
    ///
    /// # Returns
    /// The FID hash quad (all 4 hashes at once) or None if there aren't enough code units.
    /// Err if the function body has an inaccessible code unit.
    fn hash(
        &self,
        program: &Arc<ProgramDB>,
        func: &FunctionRecord,
    ) -> Result<Option<FidHashQuadImpl>, MemoryAccessException>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingHasher;
    impl FidHasher for FailingHasher {
        fn hash(
            &self,
            _program: &Arc<ProgramDB>,
            _func: &FunctionRecord,
        ) -> Result<Option<FidHashQuadImpl>, MemoryAccessException> {
            Err(MemoryAccessException::new("memory access denied"))
        }
    }

    #[test]
    fn the_hasher_is_object_safe_and_shareable() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn FidHasher>();
        let hasher: Arc<dyn FidHasher> = Arc::new(FailingHasher);
        let _ = hasher;
    }

    #[test]
    fn a_hasher_reports_an_unreadable_code_unit_as_an_error() {
        use crate::feature::fid::hash::test_support::{function_with_body, toy_program};
        let program = toy_program(&[0x31, 0x00]);
        let function = function_with_body(&program, 0x1000, &[(0x1000, 0x1001)]);
        let err = FailingHasher.hash(&program, &function).unwrap_err();
        assert_eq!(err.to_string(), "memory access denied");
    }
}
