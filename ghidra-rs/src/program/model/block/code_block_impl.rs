//! A block produced by [`SimpleBlockModel`](super::simple_block_model::SimpleBlockModel).

use crate::program::model::address::{Address, AddressSet, AddressSetView};

/// A code or data block: its entry points and the addresses it covers.
///
/// Port of `ghidra.program.model.block.CodeBlockImpl`, as a plain value: Java's block holds a
/// back-reference to its model and forwards `getName`/`getFlowType`/`getSources`/
/// `getDestinations` to it; here the model answers those for a block passed to it
/// ([`SimpleBlockModel::block_name`](super::simple_block_model::SimpleBlockModel::block_name),
/// [`flow_type`](super::simple_block_model::SimpleBlockModel::flow_type),
/// [`sources`](super::simple_block_model::SimpleBlockModel::sources),
/// [`destinations`](super::simple_block_model::SimpleBlockModel::destinations)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeBlockImpl {
    starts: Vec<Address>,
    body: AddressSet,
}

impl CodeBlockImpl {
    /// A block entered at `starts` (kept in natural sorted order) covering `body`.
    ///
    /// # Panics
    /// If `starts` is empty (Java's `getFirstStartAddress` would index past the array).
    pub fn new(mut starts: Vec<Address>, body: AddressSet) -> Self {
        assert!(!starts.is_empty(), "a code block needs an entry point");
        starts.sort();
        CodeBlockImpl { starts, body }
    }

    /// The entry points, sorted. Port of `getStartAddresses`.
    pub fn start_addresses(&self) -> &[Address] {
        &self.starts
    }

    /// The first entry point. Port of `getFirstStartAddress`.
    pub fn first_start_address(&self) -> &Address {
        &self.starts[0]
    }

    /// The addresses the block covers.
    pub fn body(&self) -> &AddressSet {
        &self.body
    }

    /// The lowest covered address. Port of `getMinAddress`.
    pub fn min_address(&self) -> Address {
        self.body.min_address().expect("a code block covers at least its entry point")
    }

    /// The highest covered address. Port of `getMaxAddress`.
    pub fn max_address(&self) -> Address {
        self.body.max_address().expect("a code block covers at least its entry point")
    }

    /// Whether the block covers `address`. Port of `contains(Address)`.
    pub fn contains(&self, address: &Address) -> bool {
        self.body.contains(address)
    }
}
