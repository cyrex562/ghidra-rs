//! The narrow views of p-code ops and flow blocks that the varnode and cover code needs.
//!
//! C++ `Varnode`, `VarnodeBank` and `Cover` reach into `PcodeOp` and `FlowBlock` through raw
//! pointers. The op arena (D6) and the block arena (D7) are ported after, and depend on, this
//! module, so the dependency is expressed here as small traits instead. `Funcdata` implements them
//! over its arenas (or a borrowed pair of them); the tests implement them over a hand-built
//! table. They are generic parameters (`&impl OpView`), never trait objects: there is one real
//! implementer.
//!
//! Every method corresponds to one `PcodeOp` / `FlowBlock` accessor of the same meaning.

use crate::decompiler::core::address::SeqNum;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};

/// Read access to the p-code ops referenced from varnodes and covers.
pub trait OpView {
    /// The op's opcode (`PcodeOp::code`).
    fn code(&self, op: OpId) -> OpCode;

    /// The op's sequence number (`PcodeOp::getSeqNum`). Its (address, time) pair is what orders
    /// written varnodes in the bank; see
    /// [`VarnodeBank::rekey_def`](super::varnode_bank::VarnodeBank::rekey_def).
    fn seq_num(&self, op: OpId) -> SeqNum;

    /// The op's position within its basic block (`getSeqNum().getOrder()`).
    fn order(&self, op: OpId) -> u32 {
        self.seq_num(op).order()
    }

    /// The op's output varnode (`PcodeOp::getOut`).
    fn output(&self, op: OpId) -> Option<VarnodeId>;

    /// Number of input slots (`PcodeOp::numInput`).
    fn num_input(&self, op: OpId) -> usize;

    /// The varnode in an input slot (`PcodeOp::getIn`); `None` for a cleared slot.
    fn input(&self, op: OpId, slot: usize) -> Option<VarnodeId>;

    /// The index of the basic block holding the op (`getParent()->getIndex()`).
    fn parent_index(&self, op: OpId) -> i32;

    /// Is the op a marker (`MULTIEQUAL`, `INDIRECT`, ...) (`PcodeOp::isMarker`)?
    fn is_marker(&self, op: OpId) -> bool;

    /// For an `INDIRECT` op, the op it is indirect for: the op that the `iop` constant in input 1
    /// refers to (`PcodeOp::getOpFromConst(op->getIn(1)->getAddr())`).
    fn indirect_target(&self, op: OpId) -> OpId;

    /// Does the op produce a formal boolean (`PcodeOp::isCalculatedBool`)?
    fn is_calculated_bool(&self, op: OpId) -> bool;

    /// The first input slot holding `vn` (`PcodeOp::getSlot`).
    fn slot(&self, op: OpId, vn: VarnodeId) -> Option<usize> {
        (0..self.num_input(op)).find(|&i| self.input(op, i) == Some(vn))
    }
}

/// Write access to op input slots, needed only by
/// [`VarnodeBank::replace`](super::varnode_bank::VarnodeBank::replace) and the bank operations
/// that call it when two varnodes collide.
pub trait OpLinks: OpView {
    /// Overwrite one input slot without touching any varnode's descendant list
    /// (the `clearInput` + `setInput` pair in `VarnodeBank::replace`).
    fn set_input_raw(&mut self, op: OpId, slot: usize, vn: VarnodeId);
}

/// Read access to the flow-block graph, addressed by block index (`FlowBlock::getIndex`).
///
/// A [`Cover`](super::cover::Cover) is keyed by block index, so this is all it needs of a block.
pub trait BlockView {
    /// Number of incoming edges of block `blk` (`FlowBlock::sizeIn`).
    fn num_in(&self, blk: i32) -> usize;

    /// Index of the `j`-th incoming block of block `blk` (`getIn(j)->getIndex()`).
    fn in_index(&self, blk: i32, j: usize) -> i32;
}

/// Everything [`Cover`](super::cover::Cover) computations need: op and block queries together.
pub trait CoverContext: OpView + BlockView {}

impl<T: OpView + BlockView + ?Sized> CoverContext for T {}
