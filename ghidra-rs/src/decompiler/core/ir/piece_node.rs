//! Trees of `CPUI_PIECE` operations (`op.hh` / `op.cc`, class `PieceNode`).
//!
//! If a group of varnodes are concatenated into a larger structure, a [`PieceNode`] gathers the op
//! and varnode involved in one step of the concatenation. In a properly formed tree, for each
//! `PIECE` the addresses of the input varnodes and the output varnode align according to the
//! concatenation. Internal varnodes have only one descendant; the leaf and root varnodes can have
//! several.
//!
//! The one question that needs the symbol table (`getSymbolEntry`, D11) is a parameter:
//! `entry_of` answers "which symbol entry maps this varnode", as an opaque identity (C++ compares
//! the `SymbolEntry` pointers), `None` for none.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::op_bank::PcodeOpBank;
use super::pcode_op::BlockOps;
use super::varnode_bank::VarnodeBank;

/// A node in a tree structure of `PIECE` operations (`PieceNode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PieceNode {
    piece_op: OpId,
    slot: usize,
    type_offset: i32,
    leaf: bool,
}

impl PieceNode {
    /// Construct a node (`PieceNode(op, sl, off, l)`).
    pub fn new(op: OpId, slot: usize, type_offset: i32, leaf: bool) -> PieceNode {
        PieceNode { piece_op: op, slot, type_offset, leaf }
    }

    /// Is this node a leaf of the tree (`isLeaf`)?
    pub fn is_leaf(&self) -> bool {
        self.leaf
    }

    /// The byte offset of the node into the data-type (`getTypeOffset`).
    pub fn type_offset(&self) -> i32 {
        self.type_offset
    }

    /// The input slot associated with the node (`getSlot`).
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// The `PIECE` op reading this piece (`getOp`).
    pub fn op(&self) -> OpId {
        self.piece_op
    }

    /// The varnode representing this piece (`getVarnode`).
    pub fn varnode(&self, obank: &PcodeOpBank) -> Option<VarnodeId> {
        obank[self.piece_op].input(self.slot)
    }

    /// Is `vn` a leaf of the `CONCAT` tree rooted at `root_vn` (`PieceNode::isLeaf`)?
    ///
    /// The tree is the maximal set of varnodes that are inputs to `PIECE` ops, with no other uses,
    /// that all flow to the root. `rel_offset` is the byte offset of `vn` within the fully
    /// concatenated value.
    pub fn is_leaf_vn(
        root_vn: VarnodeId,
        vn: VarnodeId,
        rel_offset: i32,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
        mgr: &AddrSpaceManager,
        entry_of: &impl Fn(VarnodeId) -> Option<u64>,
    ) -> bool {
        let v = &vbank[vn];
        if v.is_mapped() && entry_of(root_vn) != entry_of(vn) {
            return true;
        }
        let Some(def) = v.def() else {
            return true;
        };
        if obank[def].code() != OpCode::CpuiPiece {
            return true;
        }
        if v.lone_descend().is_none() {
            return true;
        }
        if v.is_addr_tied() {
            let addr = vbank[root_vn].addr().add(mgr, rel_offset as i64);
            if v.addr() != addr {
                return true;
            }
        }
        false
    }

    /// Find the root of the `CONCAT` tree containing `vn` (`findRoot`): the maximal varnode that
    /// contains `vn` as storage, with a backward path to it through `PIECE` ops. Every varnode on
    /// the path but the root is `proto_partial` or `addr_tied`.
    ///
    /// # Errors
    /// Renormalising a join address failed.
    pub fn find_root(
        vn: VarnodeId,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
        blocks: &impl BlockOps,
        mgr: &mut AddrSpaceManager,
    ) -> CoreResult<VarnodeId> {
        let mut vn = vn;
        while vbank[vn].is_proto_partial() || vbank[vn].is_addr_tied() {
            let mut piece_op: Option<OpId> = None;
            for &op in vbank[vn].descend() {
                let o = &obank[op];
                if o.code() != OpCode::CpuiPiece {
                    continue;
                }
                let Some(slot) = o.get_slot(vn) else {
                    continue;
                };
                let out = o.output().expect("PIECE has an output");
                let mut addr: Address = vbank[out].addr();
                if addr.is_big_endian(mgr) == (slot == 1) {
                    let other = o.input(1 - slot).expect("PIECE has both inputs");
                    addr = addr.add(mgr, vbank[other].size() as i64);
                }
                addr.renormalize(mgr, vbank[vn].size())?;
                if addr == vbank[vn].addr() {
                    match piece_op {
                        Some(p) => {
                            // More than one valid PIECE. The C++ comment says "attach to the
                            // earliest" but the test is `compareOrder(...)` as a truth value,
                            // true for any defined order; kept as written.
                            if obank.compare_order(op, p, blocks) != 0 {
                                piece_op = Some(op);
                            }
                        }
                        None => piece_op = Some(op),
                    }
                }
            }
            match piece_op {
                None => break,
                Some(p) => vn = obank[p].output().expect("PIECE has an output"),
            }
        }
        Ok(vn)
    }

    /// Build the `CONCAT` tree below `root_vn` (`gatherPieces`): walk backward from the current
    /// `PIECE` op, stopping at varnodes deemed leaves, and append one node per input, recording
    /// whether it is a leaf and its offset within the data-type attached to the root.
    ///
    /// `base_offset` is the offset of the output of `op` within the data-type; `root_offset` that
    /// of `root_vn`.
    #[allow(clippy::too_many_arguments)]
    pub fn gather_pieces(
        stack: &mut Vec<PieceNode>,
        root_vn: VarnodeId,
        op: OpId,
        base_offset: i32,
        root_offset: i32,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
        mgr: &AddrSpaceManager,
        entry_of: &impl Fn(VarnodeId) -> Option<u64>,
    ) {
        let root_big = vbank[root_vn].addr().is_big_endian(mgr);
        for i in 0..2usize {
            let o = &obank[op];
            let vn = o.input(i).expect("PIECE has both inputs");
            let other = o.input(1 - i).expect("PIECE has both inputs");
            let offset = if root_big == (i == 1) {
                base_offset + vbank[other].size()
            } else {
                base_offset
            };
            let res = PieceNode::is_leaf_vn(root_vn, vn, offset - root_offset, vbank, obank, mgr, entry_of);
            stack.push(PieceNode::new(op, i, offset, res));
            if !res {
                let def = vbank[vn].def().expect("a non-leaf piece is written");
                PieceNode::gather_pieces(
                    stack, root_vn, def, offset, root_offset, vbank, obank, mgr, entry_of,
                );
            }
        }
    }
}
