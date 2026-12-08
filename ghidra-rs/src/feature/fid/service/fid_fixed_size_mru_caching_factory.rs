//! Port of `ghidra.feature.fid.service.FIDFixedSizeMRUCachingFactory`.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::feature::fid::hash::FidHashQuadImpl;
use crate::generic::cache::Factory;
use crate::program::database::function::function_store::FunctionId;

/// What the cache holds: each hash with the tick of its last use.
struct Lru {
    entries: HashMap<FunctionId, (FidHashQuadImpl, u64)>,
    tick: u64,
}

/// A factory that remembers the hashes of the most recently used functions, up to a fixed number,
/// in front of another factory.
///
/// Port of `ghidra.feature.fid.service.FIDFixedSizeMRUCachingFactory`. Java keys its `LRUMap` by
/// the function's entry point instead of the function, which a [`FunctionId`] already is: one id
/// per entry point of a program. A function the delegate cannot hash (`None`) is not remembered,
/// as in Java.
pub struct FidFixedSizeMruCachingFactory<F> {
    cache: Mutex<Lru>,
    size: usize,
    delegate: F,
}

impl<F> FidFixedSizeMruCachingFactory<F> {
    /// Creates a factory remembering up to `size` hashes of `factory`'s.
    pub fn new(factory: F, size: usize) -> Self {
        Self { cache: Mutex::new(Lru { entries: HashMap::new(), tick: 0 }), size, delegate: factory }
    }

    /// How many hashes are remembered.
    pub fn cached_count(&self) -> usize {
        self.cache.lock().unwrap_or_else(|p| p.into_inner()).entries.len()
    }
}

impl<F: Factory<FunctionId, Option<FidHashQuadImpl>>> Factory<FunctionId, Option<FidHashQuadImpl>>
    for FidFixedSizeMruCachingFactory<F>
{
    fn get(&self, function: FunctionId) -> Option<FidHashQuadImpl> {
        {
            let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            cache.tick += 1;
            let tick = cache.tick;
            if let Some((value, used)) = cache.entries.get_mut(&function) {
                *used = tick;
                return Some(*value);
            }
        }
        let value = self.delegate.get(function)?;
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.tick += 1;
        let tick = cache.tick;
        cache.entries.insert(function, (value, tick));
        if cache.entries.len() > self.size {
            // the eldest entry goes
            if let Some(eldest) = cache.entries.iter().min_by_key(|(_, (_, used))| *used).map(|(id, _)| *id) {
                cache.entries.remove(&eldest);
            }
        }
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::feature::fid::hash::test_support::{function_with_body, toy_program};

    /// A delegate counting its calls; it hashes every function but one.
    struct Counting {
        calls: AtomicUsize,
        unhashable: Option<FunctionId>,
    }

    impl Factory<FunctionId, Option<FidHashQuadImpl>> for Counting {
        fn get(&self, function: FunctionId) -> Option<FidHashQuadImpl> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) as i64;
            if Some(function) == self.unhashable {
                return None;
            }
            Some(FidHashQuadImpl::new(10, call, 0, 0))
        }
    }

    /// Three functions of a toy program.
    fn three() -> [FunctionId; 3] {
        let program = toy_program(&[0x31, 0x00, 0x31, 0x00, 0x31, 0x00]);
        [0x1000, 0x1002, 0x1004].map(|entry| function_with_body(&program, entry, &[(entry, entry + 1)]).id())
    }

    #[test]
    fn a_hash_is_asked_of_the_delegate_once() {
        let [a, ..] = three();
        let factory = FidFixedSizeMruCachingFactory::new(Counting { calls: AtomicUsize::new(0), unhashable: None }, 10);
        let first = factory.get(a).unwrap();
        assert_eq!(factory.get(a).unwrap(), first);
        assert_eq!(factory.delegate.calls.load(Ordering::SeqCst), 1);
        assert_eq!(factory.cached_count(), 1);
    }

    #[test]
    fn a_function_the_delegate_cannot_hash_is_asked_again() {
        let [a, ..] = three();
        let factory =
            FidFixedSizeMruCachingFactory::new(Counting { calls: AtomicUsize::new(0), unhashable: Some(a) }, 10);
        assert_eq!(factory.get(a), None);
        assert_eq!(factory.get(a), None);
        assert_eq!(factory.delegate.calls.load(Ordering::SeqCst), 2);
        assert_eq!(factory.cached_count(), 0);
    }

    #[test]
    fn the_least_recently_used_hash_is_dropped_when_the_cache_is_full() {
        let [a, b, c] = three();
        let factory = FidFixedSizeMruCachingFactory::new(Counting { calls: AtomicUsize::new(0), unhashable: None }, 2);
        factory.get(a);
        factory.get(b);
        factory.get(a); // a is now more recent than b
        factory.get(c); // evicts b
        assert_eq!(factory.cached_count(), 2);
        assert_eq!(factory.delegate.calls.load(Ordering::SeqCst), 3);
        factory.get(a);
        assert_eq!(factory.delegate.calls.load(Ordering::SeqCst), 3, "a stayed");
        factory.get(b);
        assert_eq!(factory.delegate.calls.load(Ordering::SeqCst), 4, "b was asked again");
    }
}
