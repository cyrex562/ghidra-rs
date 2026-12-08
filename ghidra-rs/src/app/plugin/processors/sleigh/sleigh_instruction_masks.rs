//! The instruction and operand masks of a sleigh instruction prototype: the `MASKS_ONLY` half of
//! `ghidra.app.plugin.processors.sleigh.SleighDebugLogger`.
//!
//! Java computes a prototype's masks (`SleighInstructionPrototype.cacheInstructionMasks`) by
//! parsing the instruction a second time with a `SleighDebugLogger` in `MASKS_ONLY` mode. While
//! the decision trees resolve the instruction, the logger is told which bits each decision node
//! and each matched `InstructionPattern` looked at, grouped by the operand being resolved
//! (`startPatternGroup` / `endPatternGroup` / `addInstructionPattern`). Afterwards `buildMasks`
//! turns those groups into the instruction mask (every bit a decision looked at) and one mask per
//! operand (the token-field bits its value comes from), with the operand bits cleared out of the
//! instruction mask.
//!
//! Here the resolving parse records into an [`InstructionMaskRecorder`] kept on the parser
//! context ([`SleighParserContext`](crate::app::plugin::processors::sleigh::sleigh_parser_context::SleighParserContext)),
//! so the instruction is parsed once; [`build_masks`] is `buildMasks`. The verbose half of the
//! logger (text, indentation, context and global-set dumps) produces no mask and is not here.
//!
//! Java quirks that are kept on purpose, because the masks they produce are what Function ID
//! hashes: a decision node's bit pattern is recorded as `PatternBlock(0, mask, value)` and then
//! placed by the *walker* offset alone, ignoring the offset `PatternBlock` normalization moved
//! the mask to.

use std::collections::HashMap;

use crate::program::model::lang::sleigh::constructor::Constructor;
use crate::program::model::lang::sleigh::expression::PatternExpression;
use crate::program::model::lang::sleigh::symbol::{OperandSymbol, SleighSymbol, SymbolTable};
use crate::program::model::lang::sleigh::walker::ConstructTree;

/// One entry of a pattern group: a nested group or one recorded bit pattern.
#[derive(Debug, Clone)]
enum Child {
    /// A committed sub-group (Java `PatternGroup`).
    Group(usize),
    /// A bit pattern at a byte offset (Java `InstructionBitPattern`): the pattern's mask words.
    Bits { offset: i32, mask: Vec<u32> },
}

/// Java `SleighDebugLogger.PatternGroup`.
#[derive(Debug, Clone)]
struct Group {
    parent: Option<usize>,
    children: Vec<Child>,
}

/// The patterns a resolving parse looked at, grouped by operand: Java's `mainGroup`,
/// `mainSubGroups`, `currentGroup` and `currentDepth` of `SleighDebugLogger`.
#[derive(Debug, Clone)]
pub struct InstructionMaskRecorder {
    /// Index 0 is `mainGroup`.
    groups: Vec<Group>,
    current: usize,
    depth: i32,
    main_sub_groups: HashMap<String, usize>,
}

impl Default for InstructionMaskRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl InstructionMaskRecorder {
    /// A recorder with only the main group.
    pub fn new() -> Self {
        Self {
            groups: vec![Group { parent: None, children: Vec::new() }],
            current: 0,
            depth: 0,
            main_sub_groups: HashMap::new(),
        }
    }

    /// Port of `startPatternGroup(String)`.
    pub fn start_pattern_group(&mut self, name: Option<&str>) {
        let new_group = self.groups.len();
        self.groups.push(Group { parent: Some(self.current), children: Vec::new() });
        if self.current == 0 {
            if let Some(name) = name {
                // keep main sub-groups
                self.main_sub_groups.insert(name.to_string(), new_group);
            }
        }
        self.current = new_group;
        self.depth += 1;
    }

    /// Port of `endPatternGroup(boolean)`: a committed group joins its parent.
    pub fn end_pattern_group(&mut self, commit: bool) {
        let Some(parent) = self.groups[self.current].parent else {
            return;
        };
        if commit {
            let group = self.current;
            self.groups[parent].children.push(Child::Group(group));
        }
        self.current = parent;
        self.depth -= 1;
    }

    /// Port of `addInstructionPattern(int, PatternBlock)`: `mask` is the pattern block's mask
    /// vector, `offset` the byte offset it applies at.
    pub fn add_instruction_pattern(&mut self, offset: i32, mask: &[u32]) {
        self.groups[self.current].children.push(Child::Bits { offset, mask: mask.to_vec() });
    }

    /// `PatternGroup.getMask(int)`: the union of every pattern in the group and its sub-groups,
    /// `length` bytes long.
    fn group_mask(&self, group: usize, length: usize) -> Vec<u8> {
        let mut mask = vec![0u8; length];
        for child in &self.groups[group].children {
            match child {
                Child::Group(g) => {
                    for (m, g) in mask.iter_mut().zip(self.group_mask(*g, length)) {
                        *m |= g;
                    }
                }
                Child::Bits { offset, mask: words } => {
                    // InstructionBitPattern.getBytes
                    let mut bytes = vec![0u8; length];
                    for (i, word) in words.iter().enumerate() {
                        let mut v = *word;
                        let base = i as i64 * 4;
                        for n in (0..4i64).rev() {
                            let index = base + n + i64::from(*offset);
                            if index >= 0 && (index as usize) < length {
                                bytes[index as usize] = v as u8;
                            }
                            v >>= 8;
                        }
                    }
                    for (m, b) in mask.iter_mut().zip(bytes) {
                        *m |= b;
                    }
                }
            }
        }
        mask
    }
}

/// The instruction mask and the operand value masks of a prototype.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrototypeMasks {
    /// The bits that identify the instruction (operand bits excluded).
    pub instruction: Vec<u8>,
    /// For each operand, in display order, the bits its value comes from.
    pub operands: Vec<Vec<u8>>,
}

/// Port of `SleighDebugLogger.buildMasks`, over the recorded patterns and the resolved tree.
///
/// `mnemonic_state` is the tree node that prints the mnemonic and `opresolve` its operand indexes
/// in display order; `length` is the instruction length. Returns `None` where Java reports that
/// the pattern is not complete (a group still open).
pub fn build_masks(
    recorder: &InstructionMaskRecorder,
    tree: &ConstructTree,
    table: &SymbolTable,
    big_endian: bool,
    mnemonic_state: usize,
    opresolve: &[i32],
    length: i32,
) -> Option<PrototypeMasks> {
    if recorder.depth != 0 {
        return None;
    }
    let ctx = MaskContext { recorder, tree, table, big_endian };
    let mut instruction = recorder.group_mask(0, length.max(0) as usize);
    let mut operands = Vec::with_capacity(opresolve.len());
    for index in 0..opresolve.len() {
        let op_mask = ctx.build_operand_mask(mnemonic_state, opresolve, index, instruction.len());
        // ensure that operand mask bits are not included in instruction mask
        for (dest, clear) in instruction.iter_mut().zip(&op_mask) {
            *dest &= !clear;
        }
        operands.push(op_mask);
    }
    Some(PrototypeMasks { instruction, operands })
}

struct MaskContext<'a> {
    recorder: &'a InstructionMaskRecorder,
    tree: &'a ConstructTree,
    table: &'a SymbolTable,
    big_endian: bool,
}

impl MaskContext<'_> {
    /// Port of `buildOperandMask(int)`.
    fn build_operand_mask(&self, mnemonic_state: usize, opresolve: &[i32], op_index: usize, length: usize) -> Vec<u8> {
        let mut mask = vec![0u8; length];
        // SleighInstructionPrototype.getOperandSymbol
        let Some(sym) = self
            .tree
            .get(mnemonic_state)
            .ct
            .as_ref()
            .and_then(|ct: &std::sync::Arc<Constructor>| ct.get_operand(self.table, opresolve[op_index] as usize))
        else {
            return mask;
        };
        self.combine_operand_mask(mnemonic_state, sym, &mut mask);
        if mask.iter().all(|b| *b == 0) {
            // attempt to steal operand symbol pattern bits from instruction mask
            // if operand value bits not identified above
            if let Some(group) = self.recorder.main_sub_groups.get(&sym.header.name) {
                mask = self.recorder.group_mask(*group, mask.len());
            }
        }
        mask
    }

    /// Port of `combineOperandMask(ConstructState, OperandSymbol, byte[])`.
    fn combine_operand_mask(&self, state: usize, sym: &OperandSymbol, mask: &mut [u8]) {
        let hand = sym.get_index();
        let mut expression: Option<PatternExpression> = None;
        match sym.get_defining_symbol(self.table) {
            Some(SleighSymbol::Subtable(_)) => {
                if let Some(sub_state) = self.sub_state(state, hand) {
                    self.combine_symbol_mask(sub_state, mask);
                }
            }
            // A symbol with no pattern expression contributes no bits.
            Some(triple) => expression = triple.get_pattern_expression().ok(),
            None => expression = sym.get_defining_expression().cloned(),
        }
        let Some(expression) = expression else {
            return;
        };
        if sym.get_offset_base() < 0 {
            let offset = self.tree.get(state).get_offset() + sym.get_relative_offset();
            self.combine_pattern_mask(state, &expression, offset, mask);
        } else if let Some(sub_state) = self.sub_state(state, hand) {
            let offset = self.tree.get(sub_state).get_offset();
            self.combine_pattern_mask(sub_state, &expression, offset, mask);
        }
    }

    fn sub_state(&self, state: usize, index: i32) -> Option<usize> {
        let index = usize::try_from(index).ok()?;
        (index < self.tree.get(state).sub_states.len()).then(|| self.tree.get_sub_state(state, index))
    }

    /// Port of `combinePatternMask(ConstructState, PatternExpression, int, byte[])`.
    fn combine_pattern_mask(&self, state: usize, expression: &PatternExpression, pattern_offset: i32, mask: &mut [u8]) {
        if let Some(unary) = expression.unary_operand() {
            self.combine_pattern_mask(state, unary, pattern_offset, mask);
        } else if let Some((left, right)) = expression.binary_operands() {
            self.combine_pattern_mask(state, left, pattern_offset, mask);
            self.combine_pattern_mask(state, right, pattern_offset, mask);
        } else if let PatternExpression::Operand(op_val) = expression {
            let operand = self
                .table
                .find_constructor(op_val.table_id, op_val.constructor_id)
                .and_then(|c| c.get_operand(self.table, op_val.index as usize));
            if let Some(operand) = operand {
                self.combine_operand_mask(state, operand, mask);
            }
        } else if let PatternExpression::TokenField(tf) = expression {
            let size = tf.byteend + 1;
            let start_byte_index = tf.bytestart;
            let end_byte_index = size - 1;
            let start_bit = tf.bitstart % 8;
            let end_bit = tf.bitend % 8;
            for i in start_byte_index..=end_byte_index {
                let mut first_bit = 0;
                let mut last_bit = 7;
                if i == end_byte_index {
                    if self.big_endian {
                        first_bit = start_bit;
                    } else {
                        last_bit = end_bit;
                    }
                }
                if i == start_byte_index {
                    if self.big_endian {
                        last_bit = end_bit;
                    } else {
                        first_bit = start_bit;
                    }
                }
                let byte_mask = ((0xffi32 >> (7 - last_bit + first_bit)) << first_bit) as u8;
                let index = i64::from(i) + i64::from(pattern_offset);
                if index >= 0 && (index as usize) < mask.len() {
                    mask[index as usize] |= byte_mask;
                }
            }
        }
    }

    /// Port of `combineSymbolMask(ConstructState, byte[])`: every operand the constructor prints.
    fn combine_symbol_mask(&self, state: usize, mask: &mut [u8]) {
        let Some(ct) = self.tree.get(state).ct.clone() else {
            return;
        };
        for piece in ct.get_print_pieces() {
            let Some(rest) = piece.strip_prefix('\n') else {
                continue;
            };
            let Some(letter) = rest.chars().next() else {
                continue;
            };
            let op_index = (letter as i32 - 'A' as i32) as usize;
            if let Some(operand) = ct.get_operand(self.table, op_index) {
                self.combine_operand_mask(state, operand, mask);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_mask_is_the_union_of_its_patterns_and_committed_subgroups() {
        let mut r = InstructionMaskRecorder::new();
        r.add_instruction_pattern(0, &[0xff00_0000]);
        r.start_pattern_group(Some("op1"));
        r.add_instruction_pattern(1, &[0x00f0_0000]);
        r.end_pattern_group(true);
        r.start_pattern_group(None);
        r.add_instruction_pattern(2, &[0xff00_0000]);
        r.end_pattern_group(false);
        assert_eq!(r.group_mask(0, 3), vec![0xff, 0x00, 0xf0]);
        assert_eq!(r.main_sub_groups.get("op1"), Some(&1));
        assert_eq!(r.group_mask(1, 3), vec![0x00, 0x00, 0xf0]);
    }
}
