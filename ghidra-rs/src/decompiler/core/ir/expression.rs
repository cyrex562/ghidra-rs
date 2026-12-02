//! Collecting, analysing and matching expressions in the p-code data-flow (`expression.hh/.cc`):
//! functional equality of varnodes, boolean-condition correlation, additive-term ordering and
//! pointer-offset back-tracking.
//!
//! Everything here reads only the two arenas of a function, so the functions take
//! `(&VarnodeBank, &PcodeOpBank)`. A cleared input slot (a null dereference in C++) makes a
//! comparison fail rather than panic. The bitfield expression classes of the same C++ file are in
//! [`bitfield_expression`](super::bitfield_expression). See `docs/decompiler-shapes.md` (DY).

use std::cmp::Ordering;

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::address::signbit_negative;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::op_bank::PcodeOpBank;
use super::pcode_op::NoBlocks;
use super::varnode::Varnode;
use super::varnode_bank::VarnodeBank;

/// An edge in a data-flow path or graph (`PcodeOpNode`): an op and the input slot that reads
/// the varnode at the other end of the edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PcodeOpNode {
    /// The p-code end-point of the edge.
    pub op: OpId,
    /// Slot indicating the input varnode end-point of the edge.
    pub slot: usize,
}

impl PcodeOpNode {
    /// Construct an edge.
    pub fn new(op: OpId, slot: usize) -> PcodeOpNode {
        PcodeOpNode { op, slot }
    }

    /// Simple comparator for putting edges in a sorted container (`operator<`): the ops are
    /// compared by their sequence time first, then the slot. Two distinct ops with the same time
    /// are not ordered by the time, and then the slot is *not* consulted, as in C++.
    pub fn less(&self, other: &PcodeOpNode, obank: &PcodeOpBank) -> bool {
        if self.op != other.op {
            return obank[self.op].time() < obank[other.op].time();
        }
        if self.slot != other.slot {
            return self.slot < other.slot;
        }
        false
    }

    /// Allow a sorting that groups together input varnodes with the same high-level variable
    /// (`compareByHigh`): is the varnode read by `a` ordered before the one read by `b`?
    /// Varnodes without a high variable sort first.
    pub fn compare_by_high(
        a: &PcodeOpNode,
        b: &PcodeOpNode,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) -> bool {
        let high = |n: &PcodeOpNode| obank[n.op].input(n.slot).and_then(|v| vbank[v].high());
        high(a) < high(b)
    }
}

/// Node for a forward traversal of a varnode expression (`TraverseNode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraverseNode {
    /// The varnode at the point of traversal.
    pub vn: VarnodeId,
    /// The flags associated with the node ([`TraverseNode::ACTIONALT`] ...).
    pub flags: u32,
}

impl TraverseNode {
    /// Alternate path traverses a solid action or *non-incidental* `COPY`.
    pub const ACTIONALT: u32 = 1;
    /// Main path traverses an `INDIRECT`.
    pub const INDIRECT: u32 = 2;
    /// Alternate path traverses an `INDIRECT`.
    pub const INDIRECTALT: u32 = 4;
    /// Least significant byte(s) of the original value have been truncated.
    pub const LSB_TRUNCATED: u32 = 8;
    /// Original value has been concatenated as the *most significant* portion.
    pub const CONCAT_HIGH: u32 = 0x10;

    /// Construct a node.
    pub fn new(vn: VarnodeId, flags: u32) -> TraverseNode {
        TraverseNode { vn, flags }
    }

    /// Return `true` if the alternate path looks more valid than the main path
    /// (`isAlternatePathValid`).
    ///
    /// Two different paths from a common varnode each terminate at a `CALL`, `CALLIND`, or
    /// `RETURN`. Evaluate which path most likely represents actual parameter/return value
    /// passing, based on traversal information about each path. `vn` is the varnode terminating
    /// the alternate path and `flags` indicates the traversals of both paths.
    pub fn is_alternate_path_valid(
        vn: VarnodeId,
        flags: u32,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) -> bool {
        let both = Self::INDIRECT | Self::INDIRECTALT;
        if flags & both == Self::INDIRECT {
            // Main path traversed an INDIRECT, alternate did not
            return true;
        }
        if flags & both == Self::INDIRECTALT {
            return false; // Alternate path traversed INDIRECT, main did not
        }
        if flags & Self::ACTIONALT != 0 {
            return true; // Alternate path traversed a dedicated COPY
        }
        let mut vn = vn;
        if vbank[vn].lone_descend().is_none() {
            return false;
        }
        let Some(mut op) = vbank[vn].def() else {
            return true;
        };
        // Skip any incidental COPY
        while obank[op].is_incidental_copy() && obank[op].code() == OpCode::CpuiCopy {
            let Some(next) = obank[op].input(0) else {
                return false;
            };
            vn = next;
            if vbank[vn].lone_descend().is_none() {
                return false;
            }
            match vbank[vn].def() {
                Some(d) => op = d,
                None => return true,
            }
        }
        !obank[op].is_marker() // MULTIEQUAL or INDIRECT indicates multiple values
    }
}

/// How two boolean varnodes are related (`BooleanMatch::same` / `complementary` /
/// `uncorrelated`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BooleanMatchResult {
    /// The pair always hold the same value.
    Same = 1,
    /// The pair always hold complementary values.
    Complementary = 2,
    /// The pair values are uncorrelated.
    Uncorrelated = 3,
}

impl BooleanMatchResult {
    /// Flip `Same` and `Complementary`; `Uncorrelated` stays.
    fn flipped(self) -> BooleanMatchResult {
        match self {
            BooleanMatchResult::Same => BooleanMatchResult::Complementary,
            BooleanMatchResult::Complementary => BooleanMatchResult::Same,
            BooleanMatchResult::Uncorrelated => BooleanMatchResult::Uncorrelated,
        }
    }
}

/// Static methods for determining if two boolean expressions are the *same* or *complementary*
/// (`BooleanMatch`).
///
/// Traverse (up to a specific depth) the two boolean expressions consisting of `BOOL_AND`,
/// `BOOL_OR`, and `BOOL_XOR` operations. Leaf operators in the expression can be other
/// operators with boolean output (`INT_LESS`, `INT_SLESS`, etc.).
pub struct BooleanMatch;

impl BooleanMatch {
    /// Test if two operations with the same op-code produce complementary boolean values.
    ///
    /// This only tests for the cases where the op-code is `INT_LESS` or `INT_SLESS` and one of
    /// the inputs is constant (`x < 9` against `8 < x`).
    fn same_op_complement(
        bin1: OpId,
        bin2: OpId,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) -> bool {
        let opcode = obank[bin1].code();
        if opcode != OpCode::CpuiIntSless && opcode != OpCode::CpuiIntLess {
            return false;
        }
        let inp = |op: OpId, i: usize| obank[op].input(i);
        let (Some(b1_1), Some(b1_0)) = (inp(bin1, 1), inp(bin1, 0)) else {
            return false;
        };
        let constslot: usize = if vbank[b1_1].is_constant() { 1 } else { 0 };
        let (c1, o1) = if constslot == 1 { (b1_1, b1_0) } else { (b1_0, b1_1) };
        if !vbank[c1].is_constant() {
            return false;
        }
        let (Some(c2), Some(o2)) = (inp(bin2, 1 - constslot), inp(bin2, constslot)) else {
            return false;
        };
        if !vbank[c2].is_constant() {
            return false;
        }
        if !Self::varnode_same(o1, o2, vbank) {
            return false;
        }
        let mut val1 = vbank[c1].offset();
        let mut val2 = vbank[c2].offset();
        if constslot != 0 {
            std::mem::swap(&mut val1, &mut val2);
        }
        if val1.wrapping_add(1) != val2 {
            return false;
        }
        if val2 == 0 && opcode == OpCode::CpuiIntLess {
            return false; // Corner case for unsigned
        }
        if opcode == OpCode::CpuiIntSless {
            // Corner case for signed
            let sz = vbank[c1].size();
            if signbit_negative(val2, sz) && !signbit_negative(val1, sz) {
                return false;
            }
        }
        true
    }

    /// Do the given varnodes hold the same value, possibly as constants?
    fn varnode_same(a: VarnodeId, b: VarnodeId, vbank: &VarnodeBank) -> bool {
        if a == b {
            return true;
        }
        if vbank[a].is_constant() && vbank[b].is_constant() {
            return vbank[a].offset() == vbank[b].offset();
        }
        false
    }

    /// Determine if two boolean varnodes hold related values (`evaluate`).
    ///
    /// The values may be the *same*, or opposite of each other (*complementary*). Otherwise the
    /// values are *uncorrelated*. The trees constructing each varnode are examined up to a
    /// maximum `depth`; if this is exceeded *uncorrelated* is returned.
    pub fn evaluate(
        vn1: VarnodeId,
        vn2: VarnodeId,
        depth: i32,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) -> BooleanMatchResult {
        use BooleanMatchResult::{Complementary, Same, Uncorrelated};
        if vn1 == vn2 {
            return Same;
        }
        let in_of = |op: OpId, i: usize| obank[op].input(i);
        let mut op1: Option<OpId> = None;
        let mut opc1 = OpCode::CpuiMax;
        if vbank[vn1].is_written() {
            if let Some(o) = vbank[vn1].def() {
                op1 = Some(o);
                opc1 = obank[o].code();
                if opc1 == OpCode::CpuiBoolNegate {
                    return match in_of(o, 0) {
                        Some(i0) => Self::evaluate(i0, vn2, depth, vbank, obank).flipped(),
                        None => Uncorrelated,
                    };
                }
            }
        }
        // else: don't give up before checking if op2 is BOOL_NEGATE
        let op2;
        let opc2;
        match vbank[vn2].def().filter(|_| vbank[vn2].is_written()) {
            Some(o) => {
                op2 = o;
                opc2 = obank[o].code();
                if opc2 == OpCode::CpuiBoolNegate {
                    return match in_of(o, 0) {
                        Some(i0) => Self::evaluate(vn1, i0, depth, vbank, obank).flipped(),
                        None => Uncorrelated,
                    };
                }
            }
            None => return Uncorrelated,
        }
        let Some(op1) = op1 else {
            return Uncorrelated;
        };
        if !obank[op1].is_bool_output() || !obank[op2].is_bool_output() {
            return Uncorrelated;
        }
        let is_logic = |c: OpCode| {
            c == OpCode::CpuiBoolAnd || c == OpCode::CpuiBoolOr || c == OpCode::CpuiBoolXor
        };
        if depth != 0 && is_logic(opc1) {
            if is_logic(opc2)
                && (opc1 == opc2
                    || (opc1 == OpCode::CpuiBoolAnd && opc2 == OpCode::CpuiBoolOr)
                    || (opc1 == OpCode::CpuiBoolOr && opc2 == OpCode::CpuiBoolAnd))
            {
                let (Some(a0), Some(a1), Some(b0), Some(b1)) =
                    (in_of(op1, 0), in_of(op1, 1), in_of(op2, 0), in_of(op2, 1))
                else {
                    return Uncorrelated;
                };
                let mut pair1 = Self::evaluate(a0, b0, depth - 1, vbank, obank);
                let pair2;
                if pair1 == Uncorrelated {
                    // Try the other possible pairing (commutative op)
                    pair1 = Self::evaluate(a0, b1, depth - 1, vbank, obank);
                    if pair1 == Uncorrelated {
                        return Uncorrelated;
                    }
                    pair2 = Self::evaluate(a1, b0, depth - 1, vbank, obank);
                } else {
                    pair2 = Self::evaluate(a1, b1, depth - 1, vbank, obank);
                }
                if pair2 == Uncorrelated {
                    return Uncorrelated;
                }
                if opc1 == opc2 {
                    if pair1 == Same && pair2 == Same {
                        return Same;
                    } else if opc1 == OpCode::CpuiBoolXor {
                        if pair1 == Complementary && pair2 == Complementary {
                            return Same;
                        }
                        return Complementary;
                    }
                } else if pair1 == Complementary && pair2 == Complementary {
                    // Must be BOOL_AND and BOOL_OR
                    return Complementary; // De Morgan's Law
                }
            }
            return Uncorrelated;
        }
        // Two boolean output ops, compare them directly
        if opc1 == opc2 {
            let num_inputs = obank[op1].num_input();
            let mut same_op = true;
            for i in 0..num_inputs {
                match (in_of(op1, i), in_of(op2, i)) {
                    (Some(a), Some(b)) if Self::varnode_same(a, b, vbank) => {}
                    _ => {
                        same_op = false;
                        break;
                    }
                }
            }
            if same_op {
                return Same;
            }
            if Self::same_op_complement(op1, op2, vbank, obank) {
                return Complementary;
            }
            return Uncorrelated;
        }
        // Check if the binary ops are complements of one another
        if opc1 != opc2.op_code_flip() {
            return Uncorrelated;
        }
        let slot1 = 0usize;
        let slot2 = if opc2.get_boolean_flip() { 1usize } else { 0usize };
        let pair = |s1: usize, s2: usize| match (in_of(op1, s1), in_of(op2, s2)) {
            (Some(a), Some(b)) => Self::varnode_same(a, b, vbank),
            _ => false,
        };
        if !pair(slot1, slot2) || !pair(1 - slot1, 1 - slot2) {
            return Uncorrelated;
        }
        Complementary
    }
}

/// A helper describing the similarity of the boolean condition between two `CBRANCH`
/// operations (`BooleanExpressionMatch`).
///
/// It determines if the two `CBRANCH`es share the same condition, or if the conditions are
/// complements of each other.
#[derive(Clone, Copy, Debug, Default)]
pub struct BooleanExpressionMatch {
    /// `true` if the compared `CBRANCH` keys on the opposite boolean value of the root.
    matchflip: bool,
}

impl BooleanExpressionMatch {
    /// Maximum depth to trace a boolean expression.
    pub const MAX_DEPTH: i32 = 1;

    /// A matcher with no result yet.
    pub fn new() -> BooleanExpressionMatch {
        BooleanExpressionMatch::default()
    }

    /// Perform the correlation test on two `CBRANCH` operations (`verifyCondition`).
    pub fn verify_condition(
        &mut self,
        op: OpId,
        iop: OpId,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) -> bool {
        let (Some(c1), Some(c2)) = (obank[op].input(1), obank[iop].input(1)) else {
            return false;
        };
        let res = BooleanMatch::evaluate(c1, c2, Self::MAX_DEPTH, vbank, obank);
        if res == BooleanMatchResult::Uncorrelated {
            return false;
        }
        self.matchflip = res == BooleanMatchResult::Complementary;
        if obank[op].is_boolean_flip() {
            self.matchflip = !self.matchflip;
        }
        if obank[iop].is_boolean_flip() {
            self.matchflip = !self.matchflip;
        }
        true
    }

    /// Get the `MULTIEQUAL` slot in the critical path (`getMultiSlot`): always `-1`.
    pub fn multi_slot(&self) -> i32 {
        -1
    }

    /// Return `true` if the expressions are anti-correlated (`getFlip`).
    pub fn flip(&self) -> bool {
        self.matchflip
    }
}

/// A term in an additive expression (`AdditiveEdge`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdditiveEdge {
    op: OpId,
    slot: usize,
    vn: VarnodeId,
    mult: Option<OpId>,
}

impl AdditiveEdge {
    /// Construct the term read by input `slot` of `op`, optionally scaled by the `mult` op.
    /// `None` if the slot is cleared.
    pub fn new(obank: &PcodeOpBank, op: OpId, slot: usize, mult: Option<OpId>) -> Option<AdditiveEdge> {
        let vn = obank[op].input(slot)?;
        Some(AdditiveEdge { op, slot, vn, mult })
    }

    /// The (optional) multiplier being applied to the term (`getMultiplier`).
    pub fn multiplier(&self) -> Option<OpId> {
        self.mult
    }

    /// The component op adding in the term (`getOp`).
    pub fn op(&self) -> OpId {
        self.op
    }

    /// The input slot reading the term (`getSlot`).
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// The varnode term (`getVarnode`).
    pub fn varnode(&self) -> VarnodeId {
        self.vn
    }
}

/// A class for ordering varnode terms in an additive expression (`TermOrder`).
///
/// Given the final op in a data-flow expression that sums two or more varnode *terms*, this
/// collects all the terms then allows sorting of the terms to facilitate constant collapse and
/// factoring simplifications.
#[derive(Clone, Debug)]
pub struct TermOrder {
    root: OpId,
    terms: Vec<AdditiveEdge>,
    sorter: Vec<usize>,
}

impl TermOrder {
    /// Construct given the root op.
    pub fn new(root: OpId) -> TermOrder {
        TermOrder { root, terms: Vec::new(), sorter: Vec::new() }
    }

    /// The number of terms in the expression (`getSize`).
    pub fn size(&self) -> usize {
        self.terms.len()
    }

    /// The collected terms in collection order.
    pub fn terms(&self) -> &[AdditiveEdge] {
        &self.terms
    }

    /// Collect all the terms in the expression (`collect`).
    ///
    /// Assuming the output of the root is the root of an expression formed with `INT_ADD`,
    /// collect all the varnode *terms* of the expression.
    pub fn collect(&mut self, vbank: &VarnodeBank, obank: &PcodeOpBank) {
        let mut opstack: Vec<(OpId, Option<OpId>)> = vec![(self.root, None)];
        while let Some((curop, multop)) = opstack.pop() {
            for i in 0..obank[curop].num_input() {
                let Some(curvn) = obank[curop].input(i) else {
                    continue;
                };
                // curvn is a node of the subtree IF it is defined by an INT_ADD op that
                // is its lone user, otherwise it is a term
                let cv = &vbank[curvn];
                let mut term = || {
                    if let Some(e) = AdditiveEdge::new(obank, curop, i, multop) {
                        self.terms.push(e);
                    }
                };
                if !cv.is_written() || cv.lone_descend().is_none() {
                    term();
                    continue;
                }
                let Some(subop) = cv.def() else {
                    term();
                    continue;
                };
                if obank[subop].code() != OpCode::CpuiIntAdd {
                    if obank[subop].code() == OpCode::CpuiIntMult
                        && obank[subop].input(1).is_some_and(|v| vbank[v].is_constant())
                    {
                        let addop = obank[subop].input(0).and_then(|v| vbank[v].def());
                        if let Some(addop) = addop {
                            if obank[addop].code() == OpCode::CpuiIntAdd {
                                let lone = obank[addop]
                                    .output()
                                    .is_some_and(|o| vbank[o].lone_descend().is_some());
                                if lone {
                                    opstack.push((addop, Some(subop)));
                                    continue;
                                }
                            }
                        }
                    }
                    term();
                    continue;
                }
                opstack.push((subop, multop));
            }
        }
    }

    /// Sort the terms using [`additive_compare`](Self::additive_compare) (`sortTerms`).
    pub fn sort_terms(&mut self, vbank: &VarnodeBank, obank: &PcodeOpBank) {
        let view = obank.view(NoBlocks);
        self.sorter = (0..self.terms.len()).collect();
        let terms = &self.terms;
        self.sorter.sort_by(|&a, &b| {
            let tv = |x: usize, y: usize| {
                Varnode::term_order(terms[x].vn, terms[y].vn, vbank, &view) == -1
            };
            if tv(a, b) {
                Ordering::Less
            } else if tv(b, a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
    }

    /// A comparison operator for ordering terms in a sum (`additiveCompare`).
    ///
    /// This is based on [`Varnode::term_order`], which groups constant terms and ignores
    /// multiplicative coefficients. `true` if the first term is less than the second.
    pub fn additive_compare(
        op1: &AdditiveEdge,
        op2: &AdditiveEdge,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) -> bool {
        Varnode::term_order(op1.vn, op2.vn, vbank, &obank.view(NoBlocks)) == -1
    }

    /// The indices into [`terms`](Self::terms) of the sorted list of references (`getSort`).
    pub fn get_sort(&self) -> &[usize] {
        &self.sorter
    }

    /// The terms in sorted order.
    pub fn sorted(&self) -> impl Iterator<Item = &AdditiveEdge> + '_ {
        self.sorter.iter().map(move |&i| &self.terms[i])
    }
}

/// A term of an [`AddExpression`]: a varnode with a multiplicative coefficient.
#[derive(Clone, Copy, Debug)]
struct Term {
    vn: VarnodeId,
    coeff: u64,
}

impl Term {
    /// Compare two terms for functional equivalence.
    fn is_equivalent(&self, op2: &Term, vbank: &VarnodeBank, obank: &PcodeOpBank) -> bool {
        if self.coeff != op2.coeff {
            return false;
        }
        functional_equality(self.vn, op2.vn, vbank, obank)
    }
}

/// Lightweight matching of two additive expressions (`AddExpression`).
///
/// Collect (up to two) terms along with any constants and coefficients. Determine if two
/// expressions are equivalent.
#[derive(Clone, Debug, Default)]
pub struct AddExpression {
    constval: u64,
    terms: Vec<Term>,
}

impl AddExpression {
    /// Construct an empty expression.
    pub fn new() -> AddExpression {
        AddExpression::default()
    }

    /// The number of (non-constant) terms gathered.
    pub fn num_terms(&self) -> usize {
        self.terms.len()
    }

    /// The constants collected, summed.
    pub fn constant(&self) -> u64 {
        self.constval
    }

    fn add(&mut self, vn: VarnodeId, coeff: u64) {
        if self.terms.len() < 2 {
            self.terms.push(Term { vn, coeff });
        }
    }

    /// Recursively collect terms, up to the given depth (`gather`).
    ///
    /// `INT_ADD` either contributes to the constant sum, or it is recursively walked. Term
    /// coefficients are collected from `INT_MULT` with a constant.
    fn gather(
        &mut self,
        vn: VarnodeId,
        mut coeff: u64,
        mut depth: i32,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) {
        let v = &vbank[vn];
        if v.is_constant() {
            self.constval = self.constval.wrapping_add(coeff.wrapping_mul(v.offset()));
            self.constval &= calc_mask(v.size());
            return;
        }
        if v.is_written() {
            if let Some(op) = v.def() {
                let o = &obank[op];
                if o.code() == OpCode::CpuiIntAdd {
                    if let (Some(i0), Some(i1)) = (o.input(0), o.input(1)) {
                        if !vbank[i1].is_constant() {
                            depth -= 1;
                        }
                        if depth >= 0 {
                            self.gather(i0, coeff, depth, vbank, obank);
                            self.gather(i1, coeff, depth, vbank, obank);
                            return;
                        }
                    }
                } else if o.code() == OpCode::CpuiIntMult {
                    if let (Some(i0), Some(i1)) = (o.input(0), o.input(1)) {
                        if vbank[i1].is_constant() {
                            coeff = coeff.wrapping_mul(vbank[i1].offset());
                            coeff &= calc_mask(v.size());
                            self.gather(i0, coeff, depth, vbank, obank);
                            return;
                        }
                    }
                }
            }
        }
        self.add(vn, coeff);
    }

    /// Walk the expression given two roots being subtracted from one another
    /// (`gatherTwoTermsSubtract`): up to two non-constant additive terms are gathered.
    pub fn gather_two_terms_subtract(
        &mut self,
        a: VarnodeId,
        b: VarnodeId,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) {
        let depth = if vbank[a].is_constant() || vbank[b].is_constant() { 1 } else { 0 };
        self.gather(a, 1, depth, vbank, obank);
        self.gather(b, calc_mask(vbank[b].size()), depth, vbank, obank);
    }

    /// Walk the expression given two roots being added to each other (`gatherTwoTermsAdd`).
    pub fn gather_two_terms_add(
        &mut self,
        a: VarnodeId,
        b: VarnodeId,
        vbank: &VarnodeBank,
        obank: &PcodeOpBank,
    ) {
        let depth = if vbank[a].is_constant() || vbank[b].is_constant() { 1 } else { 0 };
        self.gather(a, 1, depth, vbank, obank);
        self.gather(b, 1, depth, vbank, obank);
    }

    /// Gather up to two terms given the root varnode (`gatherTwoTermsRoot`).
    pub fn gather_two_terms_root(&mut self, root: VarnodeId, vbank: &VarnodeBank, obank: &PcodeOpBank) {
        self.gather(root, 1, 1, vbank, obank);
    }

    /// Determine if two expressions are equivalent (`isEquivalent`): `true` if it can be proven
    /// that the expressions always produce the same value.
    pub fn is_equivalent(&self, op2: &AddExpression, vbank: &VarnodeBank, obank: &PcodeOpBank) -> bool {
        if self.constval != op2.constval {
            return false;
        }
        if self.terms.len() != op2.terms.len() {
            return false;
        }
        let eq = |a: &Term, b: &Term| a.is_equivalent(b, vbank, obank);
        match self.terms.len() {
            1 => eq(&self.terms[0], &op2.terms[0]),
            2 => {
                (eq(&self.terms[0], &op2.terms[0]) && eq(&self.terms[1], &op2.terms[1]))
                    || (eq(&self.terms[0], &op2.terms[1]) && eq(&self.terms[1], &op2.terms[0]))
            }
            _ => false,
        }
    }
}

/// The result of [`functional_equality_level`]: a level and, for a level above zero, the
/// pairs of varnodes whose equality the result depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EqualityLevel {
    /// `-1` if the varnodes do not (or cannot immediately be shown to) hold the same value, `0`
    /// if they do, `>0` (the number of pairs) if the result is contingent on further pairs.
    pub level: i32,
    /// The first element of each contingent pair (`res1`).
    pub res1: [Option<VarnodeId>; 2],
    /// The second element of each contingent pair (`res2`).
    pub res2: [Option<VarnodeId>; 2],
}

impl EqualityLevel {
    fn just(level: i32) -> EqualityLevel {
        EqualityLevel { level, res1: [None; 2], res2: [None; 2] }
    }
}

/// Basic comparison of two varnodes (`functionalEqualityLevel0`): `0` if they must hold the
/// same value, `-1` if they definitely don't, `1` if the answer depends on the ops writing
/// them.
fn functional_equality_level0(vn1: VarnodeId, vn2: VarnodeId, vbank: &VarnodeBank) -> i32 {
    if vn1 == vn2 {
        return 0;
    }
    let (a, b) = (&vbank[vn1], &vbank[vn2]);
    if a.size() != b.size() {
        return -1;
    }
    if a.is_constant() {
        if b.is_constant() {
            return if a.offset() == b.offset() { 0 } else { -1 };
        }
        return -1;
    }
    if a.is_free() || b.is_free() {
        return -1;
    }
    1
}

/// Try to determine if `vn1` and `vn2` contain the same value (`functionalEqualityLevel`).
///
/// The `level` returned is `-1` if they do *not*, or if it can't be immediately verified; `0` if
/// they *do* hold the same value; and `>0` if the result is contingent on additional varnode
/// pairs having the same value, in which case the pairs are `(res1[i], res2[i])`.
pub fn functional_equality_level(
    vn1: VarnodeId,
    vn2: VarnodeId,
    vbank: &VarnodeBank,
    obank: &PcodeOpBank,
) -> EqualityLevel {
    let testval = functional_equality_level0(vn1, vn2, vbank);
    if testval != 1 {
        return EqualityLevel::just(testval);
    }
    if !vbank[vn1].is_written() || !vbank[vn2].is_written() {
        return EqualityLevel::just(-1); // Did not find at least one level of match
    }
    let (Some(op1), Some(op2)) = (vbank[vn1].def(), vbank[vn2].def()) else {
        return EqualityLevel::just(-1);
    };
    let (o1, o2) = (&obank[op1], &obank[op2]);
    let opc = o1.code();
    if opc != o2.code() {
        return EqualityLevel::just(-1);
    }
    let mut num = o1.num_input();
    if num != o2.num_input() {
        return EqualityLevel::just(-1);
    }
    if o1.is_marker() {
        return EqualityLevel::just(-1);
    }
    if o2.is_call() {
        return EqualityLevel::just(-1);
    }
    if opc == OpCode::CpuiLoad {
        // FIXME (C++): we assume two loads produce the same result if the address is the same
        // and the loads occur in the same instruction
        if o1.addr() != o2.addr() {
            return EqualityLevel::just(-1);
        }
    }
    if num >= 3 {
        if opc != OpCode::CpuiPtradd {
            return EqualityLevel::just(-1); // If this is a PTRADD
        }
        let (Some(e1), Some(e2)) = (o1.input(2), o2.input(2)) else {
            return EqualityLevel::just(-1);
        };
        if vbank[e1].offset() != vbank[e2].offset() {
            return EqualityLevel::just(-1); // Make sure the elsize constant is equal
        }
        num = 2; // Otherwise treat as having 2 inputs
    }
    if num == 0 {
        return EqualityLevel::just(-1);
    }
    let mut res1: [Option<VarnodeId>; 2] = [None; 2];
    let mut res2: [Option<VarnodeId>; 2] = [None; 2];
    for i in 0..num {
        res1[i] = o1.input(i);
        res2[i] = o2.input(i);
        if res1[i].is_none() || res2[i].is_none() {
            return EqualityLevel::just(-1);
        }
    }
    let r = |l: i32, a: [Option<VarnodeId>; 2], b: [Option<VarnodeId>; 2]| EqualityLevel {
        level: l,
        res1: a,
        res2: b,
    };
    let lvl = |a: Option<VarnodeId>, b: Option<VarnodeId>| match (a, b) {
        (Some(a), Some(b)) => functional_equality_level0(a, b, vbank),
        _ => -1,
    };
    let mut testval = lvl(res1[0], res2[0]);
    if testval == 0 {
        // A match locks in this comparison ordering
        if num == 1 {
            return r(0, res1, res2);
        }
        testval = lvl(res1[1], res2[1]);
        if testval == 0 {
            return r(0, res1, res2);
        }
        if testval < 0 {
            return EqualityLevel::just(-1);
        }
        res1[0] = res1[1]; // Match is contingent on second pair
        res2[0] = res2[1];
        return r(1, res1, res2);
    }
    if num == 1 {
        return r(testval, res1, res2);
    }
    let testval2 = lvl(res1[1], res2[1]);
    if testval2 == 0 {
        // A match locks in this comparison ordering
        return r(testval, res1, res2);
    }
    let unmatchsize = if testval == 1 && testval2 == 1 { 2 } else { -1 };
    if !o1.is_commutative() {
        return r(unmatchsize, res1, res2);
    }
    // unmatchsize must be 2 or -1 here on a commutative operator, try flipping
    let comm1 = lvl(res1[0], res2[1]);
    let comm2 = lvl(res1[1], res2[0]);
    if comm1 == 0 && comm2 == 0 {
        return r(0, res1, res2);
    }
    if comm1 < 0 || comm2 < 0 {
        return r(unmatchsize, res1, res2);
    }
    if comm1 == 0 {
        // AND (comm2==1)
        res1[0] = res1[1]; // Left over unmatch is res1[1] and res2[0]
        return r(1, res1, res2);
    }
    if comm2 == 0 {
        // AND (comm1==1)
        res2[0] = res2[1]; // Left over unmatch is res1[0] and res2[1]
        return r(1, res1, res2);
    }
    // If we reach here (comm1==1) AND (comm2==1)
    if unmatchsize == 2 {
        // If the original ordering wasn't impossible, prefer it
        return r(2, res1, res2);
    }
    res2.swap(0, 1); // Otherwise swap the ordering
    r(2, res1, res2)
}

/// Determine if two varnodes hold the same value (`functionalEquality`): `true` only if it can
/// be immediately determined that they are equivalent.
pub fn functional_equality(
    vn1: VarnodeId,
    vn2: VarnodeId,
    vbank: &VarnodeBank,
    obank: &PcodeOpBank,
) -> bool {
    functional_equality_level(vn1, vn2, vbank, obank).level == 0
}

/// Return `true` if `vn1` and `vn2` are verifiably different values (`functionalDifference`).
/// This is actually a rather speculative test; `depth` is the maximum level to recurse.
pub fn functional_difference(
    vn1: VarnodeId,
    vn2: VarnodeId,
    depth: i32,
    vbank: &VarnodeBank,
    obank: &PcodeOpBank,
) -> bool {
    if vn1 == vn2 {
        return false;
    }
    let (a, b) = (&vbank[vn1], &vbank[vn2]);
    if !a.is_written() || !b.is_written() {
        if a.is_constant() && b.is_constant() {
            return a.addr() != b.addr();
        }
        if a.is_input() && b.is_input() {
            return false; // Might be the same
        }
        if a.is_free() || b.is_free() {
            return false; // Might be the same
        }
        return true;
    }
    let (Some(op1), Some(op2)) = (a.def(), b.def()) else {
        return true;
    };
    if obank[op1].code() != obank[op2].code() {
        return true;
    }
    let num = obank[op1].num_input();
    if num != obank[op2].num_input() {
        return true;
    }
    if depth == 0 {
        return true; // Different as far as we can tell
    }
    let depth = depth - 1;
    for i in 0..num {
        match (obank[op1].input(i), obank[op2].input(i)) {
            (Some(x), Some(y)) => {
                if functional_difference(x, y, depth, vbank, obank) {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

/// Back-track as far as possible from a pointer varnode through `PTRSUB`, `INT_ADD`, and `COPY`
/// collecting offsets (`rootPointer`).
///
/// The pointer that is reached by back-tracking is returned together with the accumulated
/// offset.
pub fn root_pointer(vn: VarnodeId, vbank: &VarnodeBank, obank: &PcodeOpBank) -> (VarnodeId, u64) {
    let mut vn = vn;
    let mut offset: u64 = 0;
    loop {
        if !vbank[vn].is_written() {
            break;
        }
        let Some(op) = vbank[vn].def() else { break };
        let o = &obank[op];
        match o.code() {
            OpCode::CpuiPtrsub => {
                let (Some(i0), Some(i1)) = (o.input(0), o.input(1)) else { break };
                offset = offset.wrapping_add(vbank[i1].offset());
                vn = i0;
            }
            OpCode::CpuiIntAdd => {
                let (Some(i0), Some(cvn)) = (o.input(0), o.input(1)) else { break };
                if !vbank[cvn].is_constant() {
                    break;
                }
                offset = offset.wrapping_add(vbank[cvn].offset());
                vn = i0;
            }
            OpCode::CpuiCopy => match o.input(0) {
                Some(i0) => vn = i0,
                None => break,
            },
            _ => break,
        }
    }
    (vn, offset)
}

/// Determine if two pointer varnodes always hold the same value (`pointerEquality`).
pub fn pointer_equality(
    vn1: VarnodeId,
    vn2: VarnodeId,
    vbank: &VarnodeBank,
    obank: &PcodeOpBank,
) -> bool {
    if vn1 == vn2 {
        return true;
    }
    let (r1, off1) = root_pointer(vn1, vbank, obank);
    let (r2, off2) = root_pointer(vn2, vbank, obank);
    if off1 != off2 {
        return false;
    }
    r1 == r2
}
