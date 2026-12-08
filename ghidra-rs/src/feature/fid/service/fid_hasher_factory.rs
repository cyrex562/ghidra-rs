use std::sync::Arc;

use crate::feature::fid::hash::{FidHashQuadImpl, FidHasher};
use crate::generic::cache::Factory;
use crate::program::database::function::function_store::FunctionId;
use crate::program::database::program_db::ProgramDB;

/// A factory for caching FID function hashes. Greatly speeds up processing by memoizing hash
/// values for functions which are used repeatedly in different contexts.
///
/// Port of `ghidra.feature.fid.service.FidHasherFactory`. Java's key is the `Function` object,
/// which knows its program; a [`FunctionId`] does not, so the factory holds the program.
pub struct FidHasherFactory<'a> {
    program: &'a ProgramDB,
    hasher: Arc<dyn FidHasher>,
}

impl<'a> FidHasherFactory<'a> {
    /// Creates a new FidHasherFactory hashing functions of `program` with the given hasher.
    pub fn new(program: &'a ProgramDB, hasher: Arc<dyn FidHasher>) -> Self {
        Self { program, hasher }
    }
}

impl Factory<FunctionId, Option<FidHashQuadImpl>> for FidHasherFactory<'_> {
    /// The hash of the function, or `None` when it is too short to hash, is not in the program,
    /// or has a code unit whose bytes cannot be read (Java catches `MemoryAccessException`).
    fn get(&self, function: FunctionId) -> Option<FidHashQuadImpl> {
        let record = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions.function(function)?.clone()
        };
        self.hasher.hash(self.program, &record).unwrap_or(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::feature::fid::hash::test_support::{function_with_body, toy_program};
    use crate::program::database::function::function_store::FunctionRecord;
    use crate::program::model::mem::MemoryAccessException;

    struct MockHasher {
        return_quad: bool,
        called: AtomicBool,
    }

    impl FidHasher for MockHasher {
        fn hash(
            &self,
            _program: &ProgramDB,
            _func: &FunctionRecord,
        ) -> Result<Option<FidHashQuadImpl>, MemoryAccessException> {
            self.called.store(true, Ordering::SeqCst);
            Ok(self.return_quad.then(|| FidHashQuadImpl::new(10, 0x1234_5678_9ABC_DEF0_u64 as i64, 3, 0x0EAD_BEEF)))
        }
    }

    struct FailingHasher;
    impl FidHasher for FailingHasher {
        fn hash(
            &self,
            _program: &ProgramDB,
            _func: &FunctionRecord,
        ) -> Result<Option<FidHashQuadImpl>, MemoryAccessException> {
            Err(MemoryAccessException::new("test failure"))
        }
    }

    fn function() -> (Arc<ProgramDB>, FunctionId) {
        let program = toy_program(&[0x31, 0x00]);
        let id = function_with_body(&program, 0x1000, &[(0x1000, 0x1001)]).id();
        (program, id)
    }

    #[test]
    fn factory_returns_quad_when_hasher_succeeds() {
        let (program, id) = function();
        let hasher = Arc::new(MockHasher { return_quad: true, called: AtomicBool::new(false) });
        let factory = FidHasherFactory::new(&program, hasher.clone());

        assert_eq!(factory.get(id), Some(FidHashQuadImpl::new(10, 0x1234_5678_9ABC_DEF0_u64 as i64, 3, 0x0EAD_BEEF)));
        assert!(hasher.called.load(Ordering::SeqCst));
    }

    #[test]
    fn factory_returns_none_when_hasher_returns_none() {
        let (program, id) = function();
        let hasher = Arc::new(MockHasher { return_quad: false, called: AtomicBool::new(false) });
        let factory = FidHasherFactory::new(&program, hasher.clone());

        assert_eq!(factory.get(id), None);
        assert!(hasher.called.load(Ordering::SeqCst));
    }

    #[test]
    fn factory_returns_none_on_memory_access_exception() {
        let (program, id) = function();
        let factory = FidHasherFactory::new(&program, Arc::new(FailingHasher));

        assert_eq!(factory.get(id), None);
    }

    #[test]
    fn factory_returns_none_for_a_function_not_in_the_program() {
        let (program, id) = function();
        let hasher = Arc::new(MockHasher { return_quad: true, called: AtomicBool::new(false) });
        let factory = FidHasherFactory::new(&program, hasher.clone());
        let entry = crate::feature::fid::hash::test_support::toy_address(&program, 0x1000);
        assert!(program.remove_function(&entry));

        assert_eq!(factory.get(id), None);
        assert!(!hasher.called.load(Ordering::SeqCst));
    }

    #[test]
    fn factory_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<FidHasherFactory<'static>>();
    }

    #[test]
    fn factory_trait_object() {
        let (program, id) = function();
        let hasher = Arc::new(MockHasher { return_quad: true, called: AtomicBool::new(false) });
        let factory: Box<dyn Factory<FunctionId, Option<FidHashQuadImpl>>> =
            Box::new(FidHasherFactory::new(&program, hasher));

        assert!(factory.get(id).is_some());
    }
}
