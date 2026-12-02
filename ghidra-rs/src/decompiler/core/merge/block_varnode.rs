//! `BlockVarnode`: a varnode with the index of the block that defines it (`merge.hh`).

use crate::decompiler::core::ir::{OpView, VarnodeBank, VarnodeId};

/// A varnode together with the index of the basic block that defines it (`BlockVarnode`).
///
/// A varnode with no defining op has index 0. The pair makes sorting varnodes by their defining
/// block cheap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockVarnode {
    index: i32,
    vn: VarnodeId,
}

impl BlockVarnode {
    /// The record for a varnode (`set`).
    pub fn new(vn: VarnodeId, bank: &VarnodeBank, ops: &impl OpView) -> BlockVarnode {
        let index = match bank[vn].def() {
            None => 0,
            Some(op) => ops.parent_index(op),
        };
        BlockVarnode { index, vn }
    }

    /// The varnode (`getVarnode`).
    pub fn varnode(&self) -> VarnodeId {
        self.vn
    }

    /// The index of the defining block (`getIndex`).
    pub fn index(&self) -> i32 {
        self.index
    }

    /// Find the first record whose block index is `blocknum` in a list sorted by index
    /// (`findFront`), or `None` if no varnode is defined in that block.
    pub fn find_front(blocknum: i32, list: &[BlockVarnode]) -> Option<usize> {
        let mut min = 0usize;
        let mut max = list.len() as isize - 1;
        while (min as isize) < max {
            let cur = (min + max as usize) / 2;
            if list[cur].index >= blocknum {
                max = cur as isize;
            } else {
                min = cur + 1;
            }
        }
        if (min as isize) > max {
            return None;
        }
        if list[min].index != blocknum {
            return None;
        }
        Some(min)
    }
}

#[cfg(test)]
mod tests {
    use slotmap::SlotMap;

    use super::*;

    fn list(indices: &[i32]) -> Vec<BlockVarnode> {
        let mut m: SlotMap<VarnodeId, ()> = SlotMap::with_key();
        indices.iter().map(|&index| BlockVarnode { index, vn: m.insert(()) }).collect()
    }

    #[test]
    fn find_front_returns_the_first_record_of_a_block() {
        let l = list(&[0, 0, 2, 2, 2, 5, 7, 7]);
        assert_eq!(BlockVarnode::find_front(0, &l), Some(0));
        assert_eq!(BlockVarnode::find_front(2, &l), Some(2));
        assert_eq!(BlockVarnode::find_front(5, &l), Some(5));
        assert_eq!(BlockVarnode::find_front(7, &l), Some(6));
    }

    #[test]
    fn find_front_of_a_block_with_no_varnode_is_none() {
        let l = list(&[1, 1, 4, 4]);
        for missing in [0, 2, 3, 5, 100] {
            assert_eq!(BlockVarnode::find_front(missing, &l), None, "block {missing}");
        }
        assert_eq!(BlockVarnode::find_front(0, &[]), None);
        assert_eq!(BlockVarnode::find_front(3, &list(&[3])), Some(0));
    }
}
