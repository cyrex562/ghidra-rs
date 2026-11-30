//! Iteration over the instruction blocks overlapping an address set.

use crate::program::model::address::{Address, AddressRange, AddressSet, AddressSetView};
use crate::program::model::block::code_block_impl::CodeBlockImpl;
use crate::program::model::block::simple_block_model::{code_block_at, first_code_block_containing, SimpleBlockModel};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The instruction blocks overlapping an address set, in address order; data blocks are not
/// returned (Java's iterator "has been modified to only return instruction blocks").
///
/// Port of `ghidra.program.model.block.SimpleBlockIterator`. Yields `Err` once if the monitor is
/// cancelled (Java's `hasNext`/`next` throw), then ends.
pub struct SimpleBlockIterator<'m> {
    model: &'m SimpleBlockModel,
    monitor: &'m dyn TaskMonitor,
    set: AddressSet,
    ranges: std::vec::IntoIter<AddressRange>,
    /// The next block found is the first strictly after this address.
    next_addr: Option<Address>,
    /// The block found ahead of `next()`.
    next_block: Option<CodeBlockImpl>,
    error: Option<CancelledException>,
}

impl<'m> SimpleBlockIterator<'m> {
    pub(super) fn over_memory(model: &'m SimpleBlockModel, monitor: &'m dyn TaskMonitor) -> Self {
        let set = AddressSet::from_set(&*model.handles().memory().get_all_initialized_address_set());
        Self::new(model, set, monitor)
    }

    pub(super) fn new(model: &'m SimpleBlockModel, set: AddressSet, monitor: &'m dyn TaskMonitor) -> Self {
        let ranges = set.to_list().into_iter();
        let next_addr = set.min_address();
        let mut it = SimpleBlockIterator { model, monitor, set, ranges, next_addr, next_block: None, error: None };
        if let Some(min) = it.next_addr.clone() {
            match model.first_code_block_containing(&min, monitor) {
                Ok(Some(block)) => {
                    it.next_addr = Some(block.max_address());
                    if it.is_instruction(&block) {
                        it.next_block = Some(block);
                    }
                }
                Ok(None) => {}
                Err(e) => it.error = Some(e),
            }
        }
        it
    }

    fn is_instruction(&self, block: &CodeBlockImpl) -> bool {
        self.model.handles().lock().instruction_at(&block.min_address()).is_some()
    }

    fn instruction_after(&self, addr: &Address) -> Option<Address> {
        self.model.handles().lock().instruction_after(addr).map(|i| i.min)
    }

    fn find_next(&mut self) -> Result<(), CancelledException> {
        let addr = self.next_addr.as_ref().and_then(|a| self.instruction_after(a));
        if let Some(addr) = addr {
            if self.set.contains(&addr) {
                let block = code_block_at(&self.model.handles().lock(), self.model.kind(), &addr, self.monitor)?;
                if let Some(block) = block {
                    self.next_addr = Some(block.max_address());
                    self.next_block = Some(block);
                    return Ok(());
                }
            }
        }
        // out of the current range: look in the next ranges starting past `next_addr`
        while let Some(range) = self.ranges.next() {
            if self.next_addr.as_ref().is_some_and(|n| *n >= *range.min_address()) {
                continue;
            }
            if let Some(block) = self.first_in_range(&range)? {
                self.next_addr = Some(block.max_address());
                self.next_block = Some(block);
                return Ok(());
            }
        }
        self.next_block = None;
        Ok(())
    }

    fn first_in_range(&self, range: &AddressRange) -> Result<Option<CodeBlockImpl>, CancelledException> {
        let mut addr = range.min_address().clone();
        loop {
            let found = first_code_block_containing(&self.model.handles().lock(), self.model.kind(), &addr, self.monitor)?;
            if let Some(block) = found {
                if self.is_instruction(&block) {
                    return Ok(Some(block));
                }
                addr = block.max_address();
            }
            match self.instruction_after(&addr) {
                Some(next) if !self.monitor.is_cancelled() && range.contains(&next) => addr = next,
                _ => return Ok(None),
            }
        }
    }
}

impl Iterator for SimpleBlockIterator<'_> {
    type Item = Result<CodeBlockImpl, CancelledException>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(e) = self.error.take() {
            self.ranges = Vec::new().into_iter();
            return Some(Err(e));
        }
        if self.next_block.is_none() {
            if let Err(e) = self.find_next() {
                self.ranges = Vec::new().into_iter();
                return Some(Err(e));
            }
        }
        self.next_block.take().map(Ok)
    }
}
