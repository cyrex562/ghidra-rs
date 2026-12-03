//! Transforms of a function's data-flow (`transform.hh`, `transform.cc`).
//!
//! * [`LanedRegister`]/[`LanedIterator`]: a register storage location and the ways it may be split
//!   into lanes (task L1).
//! * [`LaneDescription`]: a tiling of a big varnode into lanes.
//! * [`TransformVar`]/[`TransformOp`]/[`TransformManager`]: placeholders for the varnodes and ops of
//!   a rewritten piece of data-flow, and the machinery that applies them to a [`Funcdata`]
//!   (task D20). The flows that build the placeholders (`SplitFlow`, `SubfloatFlow`, `LaneDivide`)
//!   are in [`subflow`](super::subflow).

use std::collections::{BTreeMap, HashSet};

use super::address::{calc_mask, pcode_right};
use super::error::{CoreError, CoreResult};
use super::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use super::ir::{op_from_iop_offset, OpId, VarnodeId};
use super::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

/// The largest lane size a `vector_lane_sizes` attribute may name.
const MAX_LANE_SIZE: i32 = 16;

/// A (register) storage location of a given size and the ways it might be split into lanes
/// (`LanedRegister`).
///
/// The record is keyed by the size of the whole register only: the decompiler does not tell
/// laned registers of the same size apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LanedRegister {
    whole_size: i32,
    size_bit_mask: u32,
}

impl LanedRegister {
    /// A record for a register of `size` bytes, with a 1-bit in `mask` for every permissible
    /// lane size (`LanedRegister(int4,uint4)`).
    pub fn new(size: i32, mask: u32) -> LanedRegister {
        LanedRegister { whole_size: size, size_bit_mask: mask }
    }

    /// Collect the lane sizes of a `vector_lane_sizes` attribute for a register of
    /// `register_size` bytes (`parseSizes`).
    ///
    /// `lane_sizes` is a comma separated list of sizes in bytes. As with the C++ stream
    /// extraction, each number may be decimal, `0x` hexadecimal or `0` octal, leading white space
    /// is skipped and an item that is not a number reads as 0.
    ///
    /// # Errors
    /// A size that is not positive, is not smaller than the register, or is over 16 ("Bad lane
    /// size"). (The released decompiler checks the register size and rejects zero.)
    pub fn parse_sizes(register_size: i32, lane_sizes: &str) -> CoreResult<LanedRegister> {
        let mut record = LanedRegister::new(register_size, 0);
        for value in lane_sizes.split(',') {
            let size = read_integer(value);
            if size <= 0 || size >= i64::from(register_size) || size > MAX_LANE_SIZE as i64 {
                return Err(CoreError::low(format!("Bad lane size: {value}")));
            }
            record.add_lane_size(size as i32);
        }
        Ok(record)
    }

    /// The size in bytes of the whole laned register (`getWholeSize`).
    pub fn whole_size(&self) -> i32 {
        self.whole_size
    }

    /// The bit mask of possible lane sizes (`getSizeBitMask`).
    pub fn size_bit_mask(&self) -> u32 {
        self.size_bit_mask
    }

    /// Add a new `size` to the allowed list (`addLaneSize`). Sizes above 16 are not allowed by
    /// [`parse_sizes`](Self::parse_sizes); a size of 32 or more is ignored.
    pub fn add_lane_size(&mut self, size: i32) {
        if (0..32).contains(&size) {
            self.size_bit_mask |= 1u32 << size;
        }
    }

    /// Is `size` among the allowed lane sizes (`allowedLane`)?
    pub fn allowed_lane(&self, size: i32) -> bool {
        (0..32).contains(&size) && (self.size_bit_mask >> size) & 1 != 0
    }

    /// Iterate over the possible lane sizes, smallest first (`begin`/`end`).
    pub fn iter(&self) -> LanedIterator {
        LanedIterator { size: 0, mask: self.size_bit_mask }
    }
}

impl<'a> IntoIterator for &'a LanedRegister {
    type Item = i32;
    type IntoIter = LanedIterator;

    fn into_iter(self) -> LanedIterator {
        self.iter()
    }
}

/// Iterator over the possible lane sizes of a [`LanedRegister`] (`LanedIterator`), in increasing
/// order.
#[derive(Clone, Copy, Debug)]
pub struct LanedIterator {
    /// The next candidate lane size.
    size: i32,
    /// The collection being iterated over.
    mask: u32,
}

impl Iterator for LanedIterator {
    type Item = i32;

    /// `normalize` then `operator*`/`operator++`: the next size whose bit is set.
    fn next(&mut self) -> Option<i32> {
        while self.size < 32 && (self.mask >> self.size) != 0 {
            let size = self.size;
            self.size += 1;
            if (self.mask >> size) & 1 != 0 {
                return Some(size);
            }
        }
        None
    }
}

/// A description of the logical lanes within a *big* varnode (`LaneDescription`).
///
/// A lane is a byte offset and size within a varnode. Lanes within a varnode are disjoint. In
/// general a varnode is expected to be tiled with lanes of one size, but the API allows
/// non-uniform lanes. Lane indexes are `i32` as in C++ (a missing lane reads as size/position 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneDescription {
    whole_size: i32,
    lane_size: Vec<i32>,
    lane_position: Vec<i32>,
}

impl LaneDescription {
    /// Lanes that are all `sz` bytes of a region of `orig_size` bytes (`LaneDescription(int4,int4)`).
    pub fn uniform(orig_size: i32, sz: i32) -> LaneDescription {
        let num_lanes = if sz > 0 { orig_size / sz } else { 0 };
        let lane_size = vec![sz; num_lanes.max(0) as usize];
        let lane_position = (0..num_lanes.max(0)).map(|i| i * sz).collect();
        LaneDescription { whole_size: orig_size, lane_size, lane_position }
    }

    /// Two lanes of `lo` (least significant) and `hi` bytes (`LaneDescription(int4,int4,int4)`).
    pub fn two_lanes(orig_size: i32, lo: i32, hi: i32) -> LaneDescription {
        LaneDescription { whole_size: orig_size, lane_size: vec![lo, hi], lane_position: vec![0, lo] }
    }

    /// Trim `self` to the subrange of `size` bytes that starts `lsb_offset` bytes in, throwing
    /// out the lanes outside it, so the whole is the subrange (`subset`). Returns `false`, and
    /// leaves `self` alone, if the subrange cuts through a lane.
    pub fn subset(&mut self, lsb_offset: i32, size: i32) -> bool {
        if lsb_offset == 0 && size == self.whole_size {
            return true; // subrange is the whole range
        }
        let first_lane = self.boundary(lsb_offset);
        if first_lane < 0 {
            return false;
        }
        let last_lane = self.boundary(lsb_offset + size);
        if last_lane < 0 {
            return false;
        }
        let mut new_lane_size = Vec::new();
        let mut new_position = Vec::new();
        let mut position = 0;
        for i in first_lane..last_lane {
            let sz = self.size(i);
            new_position.push(position);
            new_lane_size.push(sz);
            position += sz;
        }
        self.lane_position = new_position;
        self.whole_size = size;
        self.lane_size = new_lane_size;
        true
    }

    /// The total number of lanes (`getNumLanes`).
    pub fn num_lanes(&self) -> i32 {
        self.lane_size.len() as i32
    }

    /// The size in bytes of the region being split (`getWholeSize`).
    pub fn whole_size(&self) -> i32 {
        self.whole_size
    }

    /// The size in bytes of lane `i` (`getSize`); 0 for a lane that does not exist.
    pub fn size(&self, i: i32) -> i32 {
        usize::try_from(i).ok().and_then(|i| self.lane_size.get(i)).copied().unwrap_or(0)
    }

    /// The significance offset in bytes of lane `i` (`getPosition`); 0 for a lane that does not exist.
    pub fn position(&self, i: i32) -> i32 {
        usize::try_from(i).ok().and_then(|i| self.lane_position.get(i)).copied().unwrap_or(0)
    }

    /// The index of the lane that starts at `byte_pos` (`getBoundary`). Position 0 maps to index
    /// 0 and a position equal to the whole size maps to the number of lanes. Positions out of
    /// bounds or not on a lane boundary give -1.
    pub fn boundary(&self, byte_pos: i32) -> i32 {
        if byte_pos < 0 || byte_pos > self.whole_size {
            return -1;
        }
        if byte_pos == self.whole_size {
            return self.lane_position.len() as i32;
        }
        let mut min = 0i32;
        let mut max = self.lane_position.len() as i32 - 1;
        while min <= max {
            let index = (min + max) / 2;
            let pos = self.position(index);
            if pos == byte_pos {
                return index;
            }
            if pos < byte_pos {
                min = index + 1;
            } else {
                max = index - 1;
            }
        }
        -1
    }

    /// Decide if a truncation is natural for the description (`restriction`).
    ///
    /// A subset of lanes (`skip_lanes` is its first lane; `num_lanes` its count, unused as in
    /// C++) is truncated by dropping `byte_pos` bytes off the front and keeping `size` bytes. If the
    /// truncation holds at least one lane and splits none, returns `(number of lanes, first lane)` of
    /// the truncation.
    pub fn restriction(&self, _num_lanes: i32, skip_lanes: i32, byte_pos: i32, size: i32) -> Option<(i32, i32)> {
        let res_skip = self.boundary(self.position(skip_lanes) + byte_pos);
        if res_skip < 0 {
            return None;
        }
        let final_index = self.boundary(self.position(skip_lanes) + byte_pos + size);
        if final_index < 0 {
            return None;
        }
        let res_num = final_index - res_skip;
        (res_num != 0).then_some((res_num, res_skip))
    }

    /// Decide if a subset of lanes can be extended naturally (`extension`).
    ///
    /// The subset starts at lane `skip_lanes` and sits `byte_pos` bytes from the front of an
    /// extension of `size` bytes. If the extension lies in the description and splits no lane,
    /// returns `(number of lanes, first lane)` of the extension.
    pub fn extension(&self, _num_lanes: i32, skip_lanes: i32, byte_pos: i32, size: i32) -> Option<(i32, i32)> {
        let res_skip = self.boundary(self.position(skip_lanes) - byte_pos);
        if res_skip < 0 {
            return None;
        }
        let final_index = self.boundary(self.position(skip_lanes) - byte_pos + size);
        if final_index < 0 {
            return None;
        }
        let res_num = final_index - res_skip;
        (res_num != 0).then_some((res_num, res_skip))
    }
}

/// The name of a placeholder variable in a [`TransformManager`] (a `TransformVar *`).
///
/// The lanes of one split varnode are contiguous in the arena: [`lane`](Self::lane) is the C++
/// `rvn + i`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TvId(u32);

impl TvId {
    /// The placeholder `i` lanes after this one (`rvn + i`).
    pub fn lane(self, i: i32) -> TvId {
        TvId(self.0.wrapping_add(i as u32))
    }

    /// The arena index.
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// The name of a placeholder op in a [`TransformManager`] (a `TransformOp *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TopId(u32);

impl TopId {
    /// The arena index.
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// The kinds of replacement varnodes (`TransformVar::piece` ... `constant_iop`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TvKind {
    /// The new varnode is a piece of an original varnode (`piece`).
    Piece,
    /// The varnode preexisted in the original data-flow (`preexisting`).
    Preexisting,
    /// A new temporary (unique space) varnode (`normal_temp`).
    NormalTemp,
    /// A temporary representing a piece of an original varnode (`piece_temp`).
    PieceTemp,
    /// A new constant varnode (`constant`).
    Constant,
    /// The special `iop` constant encoding a reference to an op (`constant_iop`).
    ConstantIop,
}

/// Flags of a [`TransformVar`] (`TransformVar::split_terminator`, `input_duplicate`).
pub mod tv_flags {
    /// The last (most significant) piece of a split array.
    pub const SPLIT_TERMINATOR: u32 = 1;
    /// This is a piece of an input that has already been visited.
    pub const INPUT_DUPLICATE: u32 = 2;
}

/// Special annotations on placeholder ops (`TransformOp::op_replacement` ...).
pub mod top_special {
    /// The op replaces an existing op.
    pub const OP_REPLACEMENT: u32 = 1;
    /// The op already exists (but will be transformed).
    pub const OP_PREEXISTING: u32 = 2;
    /// Mark the op as an indirect creation.
    pub const INDIRECT_CREATION: u32 = 4;
    /// Mark the op as an indirect creation and possible call output.
    pub const INDIRECT_CREATION_POSSIBLE_OUT: u32 = 8;
}

/// Placeholder node for a varnode that will exist after a transform is applied (`TransformVar`).
#[derive(Clone, Debug)]
pub struct TransformVar {
    /// The original *big* varnode of which this is a component.
    vn: Option<VarnodeId>,
    /// The new explicit varnode, once created.
    replacement: Option<VarnodeId>,
    kind: TvKind,
    flags: u32,
    /// Size of the lane varnode in bytes.
    byte_size: i32,
    /// Size of the logical value in bits.
    bit_size: i32,
    /// Value of a constant, or the (bit) position within the original big varnode.
    val: u64,
    /// The op that defines the new varnode.
    def: Option<TopId>,
}

impl TransformVar {
    fn new(kind: TvKind, vn: Option<VarnodeId>, bit_size: i32, byte_size: i32, val: u64) -> TransformVar {
        TransformVar { vn, replacement: None, kind, flags: 0, byte_size, bit_size, val, def: None }
    }

    /// The original varnode this placeholder models (`getOriginal`).
    pub fn original(&self) -> Option<VarnodeId> {
        self.vn
    }

    /// The op that defines this placeholder (`getDef`).
    pub fn def(&self) -> Option<TopId> {
        self.def
    }

    /// The kind of replacement.
    pub fn kind(&self) -> TvKind {
        self.kind
    }

    /// The new varnode, once the transform has been applied.
    pub fn replacement(&self) -> Option<VarnodeId> {
        self.replacement
    }

    /// The size of the new varnode in bytes.
    pub fn byte_size(&self) -> i32 {
        self.byte_size
    }

    /// The size of the logical value in bits.
    pub fn bit_size(&self) -> i32 {
        self.bit_size
    }

    /// The constant value, or the bit position within the original varnode.
    pub fn value(&self) -> u64 {
        self.val
    }

    /// The [`tv_flags`] of the placeholder.
    pub fn flags(&self) -> u32 {
        self.flags
    }
}

/// Placeholder node for an op that will exist after a transform is applied (`TransformOp`).
#[derive(Clone, Debug)]
pub struct TransformOp {
    /// The original op this one is splitting or replacing.
    op: OpId,
    /// The new replacement op.
    replacement: Option<OpId>,
    opc: OpCode,
    special: u32,
    output: Option<TvId>,
    input: Vec<Option<TvId>>,
    /// The op that follows this one, until this one has been inserted.
    follow: Option<TopId>,
}

impl TransformOp {
    /// The output placeholder variable (`getOut`).
    pub fn output(&self) -> Option<TvId> {
        self.output
    }

    /// The `i`-th input placeholder variable (`getIn`).
    pub fn input(&self, i: usize) -> Option<TvId> {
        self.input.get(i).copied().flatten()
    }

    /// The number of input slots.
    pub fn num_input(&self) -> usize {
        self.input.len()
    }

    /// The original op.
    pub fn original(&self) -> OpId {
        self.op
    }

    /// The new op, once the transform has been applied.
    pub fn replacement(&self) -> Option<OpId> {
        self.replacement
    }

    /// The op-code of the new op.
    pub fn opcode(&self) -> OpCode {
        self.opc
    }

    /// The [`top_special`] flags.
    pub fn special(&self) -> u32 {
        self.special
    }
}

/// How a [`TransformManager`] decides whether a new piece keeps the storage of its original varnode
/// (the virtual `preserveAddress`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressPolicy {
    /// Keep the address when the piece is byte aligned and the varnode is not a temporary.
    Default,
    /// Keep the address only for input varnodes (`SubfloatFlow`).
    InputOnly,
}

/// Builds a set of placeholders describing a rewrite of data-flow, then applies it
/// (`TransformManager`).
#[derive(Clone, Debug)]
pub struct TransformManager {
    vars: Vec<TransformVar>,
    ops: Vec<TransformOp>,
    /// Map from the create index of large varnodes to the first of their new pieces.
    piece_map: BTreeMap<u32, TvId>,
    /// The placeholders that are not in the piece map, in creation order.
    new_varnodes: Vec<TvId>,
    /// The varnodes the trace has already visited (`Varnode::mark`).
    marks: HashSet<VarnodeId>,
    policy: AddressPolicy,
}

impl TransformManager {
    /// An empty manager with the given address policy.
    pub fn new(policy: AddressPolicy) -> TransformManager {
        TransformManager {
            vars: Vec::new(),
            ops: Vec::new(),
            piece_map: BTreeMap::new(),
            new_varnodes: Vec::new(),
            marks: HashSet::new(),
            policy,
        }
    }

    /// The placeholder variable `id`.
    pub fn var(&self, id: TvId) -> &TransformVar {
        &self.vars[id.index()]
    }

    /// The placeholder op `id`.
    pub fn op(&self, id: TopId) -> &TransformOp {
        &self.ops[id.index()]
    }

    /// The number of placeholder ops.
    pub fn num_ops(&self) -> usize {
        self.ops.len()
    }

    /// The ids of the placeholder ops, in creation order.
    pub fn op_ids(&self) -> impl Iterator<Item = TopId> {
        (0..self.ops.len() as u32).map(TopId)
    }

    /// Has the trace visited this varnode already (`Varnode::isMark`)?
    pub fn is_marked(&self, vn: VarnodeId) -> bool {
        self.marks.contains(&vn)
    }

    /// Record that the trace has visited the varnode (`Varnode::setMark`).
    pub fn set_mark(&mut self, vn: VarnodeId) {
        self.marks.insert(vn);
    }

    /// Forget every visited varnode (`clearVarnodeMarks`).
    pub fn clear_varnode_marks(&mut self) {
        self.marks.clear();
    }

    /// Should the address of `vn` be preserved when constructing a piece of it
    /// (`preserveAddress`)? `true` if overlapping storage should be used, `false` if the new
    /// varnode should be a unique temporary.
    pub fn preserve_address(
        &self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        vn: VarnodeId,
        _bit_size: i32,
        lsb_offset: i32,
    ) -> bool {
        let v = &fd.graph.ir.vbank[vn];
        match self.policy {
            AddressPolicy::InputOnly => v.is_input(),
            AddressPolicy::Default => {
                if lsb_offset & 7 != 0 {
                    return false; // Logical value not aligned
                }
                env.arch.spaces().space(v.space()).space_type() != SpaceType::Internal
            }
        }
    }

    fn push_var(&mut self, var: TransformVar) -> TvId {
        let id = TvId(self.vars.len() as u32);
        self.vars.push(var);
        id
    }

    /// Make a placeholder for the preexisting varnode `vn` (`newPreexistingVarnode`).
    pub fn new_preexisting_varnode(&mut self, fd: &Funcdata, vn: VarnodeId) -> TvId {
        let v = &fd.graph.ir.vbank[vn];
        // value of 0 treats this as a "piece" of itself at offset 0, which lets get_piece find it
        let mut var = TransformVar::new(TvKind::Preexisting, Some(vn), v.size() * 8, v.size(), 0);
        var.flags = tv_flags::SPLIT_TERMINATOR;
        let id = self.push_var(var);
        self.piece_map.insert(v.create_index(), id);
        id
    }

    /// Make a placeholder for a new unique-space varnode of `size` bytes (`newUnique`).
    pub fn new_unique(&mut self, size: i32) -> TvId {
        let id = self.push_var(TransformVar::new(TvKind::NormalTemp, None, size * 8, size, 0));
        self.new_varnodes.push(id);
        id
    }

    /// Make a placeholder for a new constant (`newConstant`). A piece of an existing constant is
    /// made from its value and the number of least significant bits to strip.
    pub fn new_constant(&mut self, size: i32, lsb_offset: i32, val: u64) -> TvId {
        let val = pcode_right(val, lsb_offset) & calc_mask(size);
        let id = self.push_var(TransformVar::new(TvKind::Constant, None, size * 8, size, val));
        self.new_varnodes.push(id);
        id
    }

    /// Make a placeholder for the special `iop` constant of the original `iop` varnode `vn`
    /// (`newIop`), used for `INDIRECT`s.
    pub fn new_iop(&mut self, fd: &Funcdata, vn: VarnodeId) -> TvId {
        let v = &fd.graph.ir.vbank[vn];
        let id = self.push_var(TransformVar::new(TvKind::ConstantIop, None, v.size() * 8, v.size(), v.offset()));
        self.new_varnodes.push(id);
        id
    }

    /// Make a placeholder for the single logical value of `bit_size` bits that starts `lsb_offset`
    /// bits into the big varnode `vn` (`newPiece`).
    pub fn new_piece(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        vn: VarnodeId,
        bit_size: i32,
        lsb_offset: i32,
    ) -> TvId {
        let byte_size = (bit_size + 7) / 8;
        let kind = if self.preserve_address(fd, env, vn, bit_size, lsb_offset) {
            TvKind::Piece
        } else {
            TvKind::PieceTemp
        };
        let mut var = TransformVar::new(kind, Some(vn), bit_size, byte_size, lsb_offset as u64);
        var.flags = tv_flags::SPLIT_TERMINATOR;
        let id = self.push_var(var);
        self.piece_map.insert(fd.graph.ir.vbank[vn].create_index(), id);
        id
    }

    /// Make placeholders splitting `vn` into all the lanes of `description` (`newSplit`). Returns
    /// the first (least significant) placeholder; the others follow it ([`TvId::lane`]).
    ///
    /// # Errors
    /// The description has no lanes.
    pub fn new_split(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        vn: VarnodeId,
        description: &LaneDescription,
    ) -> CoreResult<TvId> {
        self.new_split_subset(fd, env, vn, description, description.num_lanes(), 0)
    }

    /// Make placeholders splitting `vn` into the `num_lanes` lanes of `description` that start at
    /// `start_lane` (`newSplit` with a subset). Constants are split into constant lanes.
    ///
    /// # Errors
    /// The subset has no lanes.
    pub fn new_split_subset(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        vn: VarnodeId,
        description: &LaneDescription,
        num_lanes: i32,
        start_lane: i32,
    ) -> CoreResult<TvId> {
        if num_lanes <= 0 {
            return Err(CoreError::low("Cannot split a varnode into no lanes"));
        }
        let first = TvId(self.vars.len() as u32);
        let base_bit_pos = description.position(start_lane) * 8;
        let (is_constant, offset) = {
            let v = &fd.graph.ir.vbank[vn];
            (v.is_constant(), v.offset())
        };
        for i in 0..num_lanes {
            let bitpos = description.position(start_lane + i) * 8 - base_bit_pos;
            let byte_size = description.size(start_lane + i);
            let var = if is_constant {
                // bits beyond the precision of a constant are assumed 0
                let val = pcode_right(offset, bitpos) & calc_mask(byte_size);
                TransformVar::new(TvKind::Constant, Some(vn), byte_size * 8, byte_size, val)
            } else {
                let kind = if self.preserve_address(fd, env, vn, byte_size * 8, bitpos) {
                    TvKind::Piece
                } else {
                    TvKind::PieceTemp
                };
                TransformVar::new(kind, Some(vn), byte_size * 8, byte_size, bitpos as u64)
            };
            self.vars.push(var);
        }
        self.vars[first.index() + num_lanes as usize - 1].flags = tv_flags::SPLIT_TERMINATOR;
        self.piece_map.insert(fd.graph.ir.vbank[vn].create_index(), first);
        Ok(first)
    }

    /// Make a placeholder op to replace the existing op `replace` (`newOpReplace`). Its inputs and
    /// output are set afterwards.
    pub fn new_op_replace(&mut self, num_params: usize, opc: OpCode, replace: OpId) -> TopId {
        self.push_op(TransformOp {
            op: replace,
            replacement: None,
            opc,
            special: top_special::OP_REPLACEMENT,
            output: None,
            input: vec![None; num_params],
            follow: None,
        })
    }

    /// Make a placeholder op that replaces no existing op and is inserted just before the
    /// placeholder `follow` (`newOp`).
    pub fn new_op(&mut self, num_params: usize, opc: OpCode, follow: TopId) -> TopId {
        let op = self.ops[follow.index()].op;
        self.push_op(TransformOp {
            op,
            replacement: None,
            opc,
            special: 0,
            output: None,
            input: vec![None; num_params],
            follow: Some(follow),
        })
    }

    /// Make a placeholder for an existing op that is transformed in place, changing its op-code and
    /// inputs but not its output (`newPreexistingOp`).
    pub fn new_preexisting_op(&mut self, num_params: usize, opc: OpCode, original_op: OpId) -> TopId {
        self.push_op(TransformOp {
            op: original_op,
            replacement: None,
            opc,
            special: top_special::OP_PREEXISTING,
            output: None,
            input: vec![None; num_params],
            follow: None,
        })
    }

    fn push_op(&mut self, op: TransformOp) -> TopId {
        let id = TopId(self.ops.len() as u32);
        self.ops.push(op);
        id
    }

    /// Set `INDIRECT`-creation flags of the placeholder `rop` from the original `INDIRECT` `ind_op`
    /// (`inheritIndirect`).
    pub fn inherit_indirect(&mut self, fd: &Funcdata, rop: TopId, ind_op: OpId) {
        let o = &fd.graph.ir.obank[ind_op];
        if !o.is_indirect_creation() {
            return;
        }
        let zero = o.input(0).is_some_and(|v| fd.graph.ir.vbank[v].is_indirect_zero());
        self.ops[rop.index()].special |=
            if zero { top_special::INDIRECT_CREATION } else { top_special::INDIRECT_CREATION_POSSIBLE_OUT };
    }

    /// The placeholder for the preexisting varnode `vn`, made if it does not exist
    /// (`getPreexistingVarnode`). A constant always gets a new placeholder.
    pub fn get_preexisting_varnode(&mut self, fd: &Funcdata, vn: VarnodeId) -> TvId {
        let v = &fd.graph.ir.vbank[vn];
        if v.is_constant() {
            return self.new_constant(v.size(), 0, v.offset());
        }
        if let Some(&id) = self.piece_map.get(&v.create_index()) {
            return id;
        }
        self.new_preexisting_varnode(fd, vn)
    }

    /// The placeholder for the logical value of `bit_size` bits `lsb_offset` bits into `vn`, made if
    /// it does not exist (`getPiece`).
    ///
    /// # Errors
    /// A placeholder with a different size or offset exists for `vn`.
    pub fn get_piece(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        vn: VarnodeId,
        bit_size: i32,
        lsb_offset: i32,
    ) -> CoreResult<TvId> {
        if let Some(&id) = self.piece_map.get(&fd.graph.ir.vbank[vn].create_index()) {
            let res = &self.vars[id.index()];
            if res.bit_size != bit_size || res.val != lsb_offset as u64 {
                return Err(CoreError::low("Cannot create multiple pieces for one Varnode through getPiece"));
            }
            return Ok(id);
        }
        Ok(self.new_piece(fd, env, vn, bit_size, lsb_offset))
    }

    /// The placeholders splitting `vn` into the lanes of `description`, made if they do not exist
    /// (`getSplit`).
    ///
    /// # Errors
    /// The description has no lanes.
    pub fn get_split(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        vn: VarnodeId,
        description: &LaneDescription,
    ) -> CoreResult<TvId> {
        if let Some(&id) = self.piece_map.get(&fd.graph.ir.vbank[vn].create_index()) {
            return Ok(id);
        }
        self.new_split(fd, env, vn, description)
    }

    /// The placeholders splitting `vn` into a subset of the lanes of `description`, made if they do
    /// not exist (`getSplit` with a subset).
    ///
    /// # Errors
    /// The subset has no lanes.
    pub fn get_split_subset(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        vn: VarnodeId,
        description: &LaneDescription,
        num_lanes: i32,
        start_lane: i32,
    ) -> CoreResult<TvId> {
        if let Some(&id) = self.piece_map.get(&fd.graph.ir.vbank[vn].create_index()) {
            return Ok(id);
        }
        self.new_split_subset(fd, env, vn, description, num_lanes, start_lane)
    }

    /// Make `rvn` the input in position `slot` of the placeholder op `rop` (`opSetInput`).
    pub fn op_set_input(&mut self, rop: TopId, rvn: TvId, slot: usize) {
        let input = &mut self.ops[rop.index()].input;
        if input.len() <= slot {
            input.resize(slot + 1, None);
        }
        input[slot] = Some(rvn);
    }

    /// Make `rvn` the output of the placeholder op `rop` (`opSetOutput`): sets both the `output` of
    /// the op and the `def` of the variable.
    pub fn op_set_output(&mut self, rop: TopId, rvn: TvId) {
        self.ops[rop.index()].output = Some(rvn);
        self.vars[rvn.index()].def = Some(rop);
    }

    /// Should a placeholder for a preexisting binary op be made now (`preexistingGuard`)?
    ///
    /// Marking prevents duplicate records, except for a preexisting op with two non-constant
    /// inputs: its output is not marked, so the op is visited once per input. `slot` is the slot the
    /// op was reached on and `rvn` the placeholder of the *other* input. Returns `true` if the
    /// record should be made, which is exactly once.
    pub fn preexisting_guard(&self, slot: i32, rvn: TvId) -> bool {
        if slot == 0 {
            return true; // came in on the first slot, build the op
        }
        // the op was (will be) visited on slot 0, don't create it now
        !matches!(self.vars[rvn.index()].kind, TvKind::Piece | TvKind::PieceTemp)
    }

    /// Apply the whole transform to the function (`apply`): create the new ops and varnodes, remove
    /// the replaced ops, make the new input varnodes, and connect the inputs.
    ///
    /// # Errors
    /// An edit of the function fails, or a placeholder is incomplete (an input with no variable).
    pub fn apply(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let mut input_list = Vec::new();
        self.create_ops(fd, env)?;
        self.create_varnodes(fd, env, &mut input_list)?;
        self.remove_old(fd, env)?;
        self.transform_input_varnodes(fd, env, &input_list)?;
        self.place_inputs(fd, env)
    }

    /// Create the real varnode of a variable placeholder (`TransformVar::createReplacement`). If
    /// the variable is an output, its op has already been created.
    fn create_var_replacement(&mut self, id: TvId, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let var = self.vars[id.index()].clone();
        if var.replacement.is_some() {
            return Ok(()); // already created
        }
        let def_op = match var.def {
            None => None,
            Some(d) => Some(
                self.ops[d.index()]
                    .replacement
                    .ok_or_else(|| CoreError::low("Placeholder variable is defined by an op not yet created"))?,
            ),
        };
        let replacement = match var.kind {
            TvKind::Preexisting => var.vn.ok_or_else(|| CoreError::low("Preexisting placeholder has no varnode"))?,
            TvKind::Constant => fd.new_constant(env, var.byte_size, var.val)?,
            TvKind::NormalTemp | TvKind::PieceTemp => match def_op {
                None => fd.new_unique(env, var.byte_size, None)?,
                Some(op) => fd.new_unique_out(env, var.byte_size, op)?,
            },
            TvKind::Piece => {
                let vn = var.vn.ok_or_else(|| CoreError::low("Piece placeholder has no varnode"))?;
                let mut lsb_offset = var.val as i32; // Least significant bits to truncate
                if lsb_offset & 7 != 0 {
                    return Err(CoreError::low("Varnode piece is not byte aligned"));
                }
                lsb_offset >>= 3; // Least significant bytes to truncate
                let (vsize, vaddr, vspace) = {
                    let v = &fd.graph.ir.vbank[vn];
                    (v.size(), v.addr(), v.space())
                };
                let addr_off = if env.arch.spaces().space(vspace).is_big_endian() {
                    vsize - lsb_offset - var.byte_size
                } else {
                    lsb_offset
                };
                let mut addr = vaddr.add(env.arch.spaces(), i64::from(addr_off));
                addr.renormalize(env.arch.spaces_mut(), var.byte_size)?;
                let new_vn = match def_op {
                    None => fd.new_varnode(env, var.byte_size, &addr, None)?,
                    Some(op) => fd.new_varnode_out(env, var.byte_size, &addr, op)?,
                };
                fd.transfer_varnode_properties(vn, new_vn, lsb_offset);
                new_vn
            }
            TvKind::ConstantIop => {
                let indirect_effect = op_from_iop_offset(var.val);
                fd.new_varnode_iop(env, indirect_effect)?
            }
        };
        self.vars[id.index()].replacement = Some(replacement);
        Ok(())
    }

    /// Create or modify the real op of an op placeholder and insert it into its block if possible
    /// (`TransformOp::createReplacement`).
    fn create_op_replacement(&mut self, id: TopId, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let (op, opc, special, output, follow, ninput) = {
            let r = &self.ops[id.index()];
            (r.op, r.opc, r.special, r.output, r.follow, r.input.len())
        };
        if special & top_special::OP_PREEXISTING != 0 {
            self.ops[id.index()].replacement = Some(op);
            fd.op_set_opcode(op, opc);
            while ninput < fd.graph.ir.obank[op].num_input() {
                let last = fd.graph.ir.obank[op].num_input() - 1;
                fd.op_remove_input(&env.view(), op, last);
            }
            for i in 0..fd.graph.ir.obank[op].num_input() {
                fd.op_unset_input(&env.view(), op, i); // clear any remaining inputs
            }
            while fd.graph.ir.obank[op].num_input() < ninput {
                let slot = fd.graph.ir.obank[op].num_input().saturating_sub(1);
                fd.graph.ir.obank[op].insert_input(slot);
            }
            return Ok(());
        }
        let addr = fd.graph.ir.obank[op].addr();
        let new_op = fd.new_op(ninput, addr);
        self.ops[id.index()].replacement = Some(new_op);
        fd.op_set_opcode(new_op, opc);
        if let Some(out) = output {
            self.create_var_replacement(out, fd, env)?;
        }
        if follow.is_none() {
            // can be inserted immediately
            if opc == OpCode::CpuiMultiequal {
                let parent = fd.graph.ir.obank[op]
                    .parent()
                    .ok_or_else(|| CoreError::low("Transformed op is not in a block"))?;
                fd.op_insert_begin(new_op, parent)?;
            } else {
                fd.op_insert_before(new_op, op)?;
            }
        }
        Ok(())
    }

    /// Try to put the new op of `id` into its block, which it can do once the op it follows has been
    /// inserted (`attemptInsertion`).
    fn attempt_insertion(&mut self, id: TopId, fd: &mut Funcdata) -> CoreResult<bool> {
        let Some(follow) = self.ops[id.index()].follow else {
            return Ok(true); // already inserted
        };
        if self.ops[follow.index()].follow.is_some() {
            return Ok(false); // the follow is not inserted yet
        }
        let new_op = self.ops[id.index()]
            .replacement
            .ok_or_else(|| CoreError::low("Transform op was not created"))?;
        let follow_op = self.ops[follow.index()]
            .replacement
            .ok_or_else(|| CoreError::low("Transform op was not created"))?;
        if self.ops[id.index()].opc == OpCode::CpuiMultiequal {
            let parent = fd.graph.ir.obank[follow_op]
                .parent()
                .ok_or_else(|| CoreError::low("Transformed op is not in a block"))?;
            fd.op_insert_begin(new_op, parent)?;
        } else {
            fd.op_insert_before(new_op, follow_op)?;
        }
        self.ops[id.index()].follow = None; // mark that this has been inserted
        Ok(true)
    }

    /// Create a real op for each placeholder and put all the new ops into control flow (`createOps`).
    fn create_ops(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        for i in 0..self.ops.len() as u32 {
            self.create_op_replacement(TopId(i), fd, env)?;
        }
        loop {
            let mut follow_count = 0;
            let mut inserted = 0;
            for i in 0..self.ops.len() as u32 {
                let was_pending = self.ops[i as usize].follow.is_some();
                if !self.attempt_insertion(TopId(i), fd)? {
                    follow_count += 1;
                } else if was_pending {
                    inserted += 1;
                }
            }
            if follow_count == 0 {
                return Ok(());
            }
            if inserted == 0 {
                return Err(CoreError::low("Transform ops follow each other in a cycle"));
            }
        }
    }

    /// Create a real varnode for each placeholder, recording the pieces that are inputs
    /// (`createVarnodes`).
    fn create_varnodes(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        input_list: &mut Vec<TvId>,
    ) -> CoreResult<()> {
        let mut seen_inputs: HashSet<VarnodeId> = HashSet::new();
        let firsts: Vec<TvId> = self.piece_map.values().copied().collect();
        for first in firsts {
            let mut i = 0;
            loop {
                let rvn = first.lane(i);
                let var = self
                    .vars
                    .get(rvn.index())
                    .ok_or_else(|| CoreError::low("Lane array has no terminator"))?;
                if var.kind == TvKind::Piece {
                    let vn = var.vn.ok_or_else(|| CoreError::low("Piece placeholder has no varnode"))?;
                    if fd.graph.ir.vbank[vn].is_input() {
                        input_list.push(rvn);
                        if !seen_inputs.insert(vn) {
                            self.vars[rvn.index()].flags |= tv_flags::INPUT_DUPLICATE;
                        }
                    }
                }
                self.create_var_replacement(rvn, fd, env)?;
                if self.vars[rvn.index()].flags & tv_flags::SPLIT_TERMINATOR != 0 {
                    break;
                }
                i += 1;
            }
        }
        for i in 0..self.new_varnodes.len() {
            let rvn = self.new_varnodes[i];
            self.create_var_replacement(rvn, fd, env)?;
        }
        Ok(())
    }

    /// Remove the old ops that were replaced, and their output varnodes (`removeOld`).
    fn remove_old(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        for i in 0..self.ops.len() {
            let (special, op) = (self.ops[i].special, self.ops[i].op);
            if special & top_special::OP_REPLACEMENT != 0 && !fd.graph.ir.obank[op].is_dead() {
                fd.op_destroy(&env.view(), op)?; // destroy the old op (and its output varnode)
            }
        }
        Ok(())
    }

    /// Remove the old input varnodes and mark the new ones as inputs (`transformInputVarnodes`).
    fn transform_input_varnodes(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        input_list: &[TvId],
    ) -> CoreResult<()> {
        for &rvn in input_list {
            let var = &self.vars[rvn.index()];
            let (flags, vn, replacement) = (var.flags, var.vn, var.replacement);
            if flags & tv_flags::INPUT_DUPLICATE == 0 {
                if let Some(vn) = vn {
                    fd.delete_varnode(vn)?;
                }
            }
            let replacement = replacement.ok_or_else(|| CoreError::low("Input piece was not created"))?;
            let new_input = fd.set_input_varnode(env, replacement)?;
            self.vars[rvn.index()].replacement = Some(new_input);
        }
        Ok(())
    }

    /// Set the input varnodes of every new op, and do the special marking of `INDIRECT` creations
    /// (`placeInputs`, `specialHandling`).
    fn place_inputs(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        for i in 0..self.ops.len() {
            let op = self.ops[i]
                .replacement
                .ok_or_else(|| CoreError::low("Transform op was not created"))?;
            for slot in 0..self.ops[i].input.len() {
                let rvn = self.ops[i].input[slot].ok_or_else(|| CoreError::low("Transform op has an unset input"))?;
                let vn = self.vars[rvn.index()]
                    .replacement
                    .ok_or_else(|| CoreError::low("Transform input was not created"))?;
                fd.op_set_input(env, op, vn, slot)?;
            }
            let special = self.ops[i].special;
            if special & top_special::INDIRECT_CREATION != 0 {
                fd.mark_indirect_creation(op, false)?;
            } else if special & top_special::INDIRECT_CREATION_POSSIBLE_OUT != 0 {
                fd.mark_indirect_creation(op, true)?;
            }
        }
        Ok(())
    }
}

/// Read an integer the way `istream >> int4` does with no base flag set: optional sign, `0x`
/// hexadecimal, leading-`0` octal or decimal; no digits reads as 0 (C++11 writes 0 on failure).
fn read_integer(text: &str) -> i64 {
    let text = text.trim_start();
    let (negative, rest) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let (radix, digits) = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16, hex)
    } else if rest.len() > 1 && rest.starts_with('0') {
        (8, &rest[1..])
    } else {
        (10, rest)
    };
    let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
    let magnitude = i64::from_str_radix(&digits[..end], radix).unwrap_or(0);
    if negative {
        -magnitude
    } else {
        magnitude
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sizes_builds_the_mask_and_iterates_in_order() {
        let r = LanedRegister::parse_sizes(32, "1,2,4,8").unwrap();
        assert_eq!(r.whole_size(), 32);
        assert_eq!(r.size_bit_mask(), (1 << 1) | (1 << 2) | (1 << 4) | (1 << 8));
        assert_eq!(r.iter().collect::<Vec<_>>(), [1, 2, 4, 8]);
        assert!(r.allowed_lane(4) && !r.allowed_lane(3) && !r.allowed_lane(-1) && !r.allowed_lane(40));
        assert_eq!((&r).into_iter().count(), 4);
    }

    #[test]
    fn parse_sizes_reads_numbers_like_a_stream() {
        let r = LanedRegister::parse_sizes(32, " 0x10, 010,2").unwrap();
        assert_eq!(r.iter().collect::<Vec<_>>(), [2, 8, 16]);
        // an empty item reads as 0, as C++11 extraction does on failure, and the released
        // decompiler refuses a lane size of 0
        assert!(LanedRegister::parse_sizes(16, "4,,8").unwrap_err().to_string().contains("Bad lane size: "));
    }

    #[test]
    fn parse_sizes_rejects_out_of_range_sizes() {
        assert!(LanedRegister::parse_sizes(16, "1,17").unwrap_err().to_string().contains("Bad lane size: 17"));
        assert!(LanedRegister::parse_sizes(16, "-1").is_err());
        // released 12.2: not a lane of the whole register's size, and not zero
        assert!(LanedRegister::parse_sizes(16, "16").unwrap_err().to_string().contains("Bad lane size: 16"));
        assert!(LanedRegister::parse_sizes(16, "0").is_err());
        assert!(LanedRegister::parse_sizes(32, "16").is_ok());
    }

    #[test]
    fn empty_record_iterates_nothing_and_add_lane_size_accumulates() {
        let mut r = LanedRegister::default();
        assert_eq!(r.iter().next(), None);
        r.add_lane_size(16);
        r.add_lane_size(1);
        r.add_lane_size(99);
        assert_eq!(r.iter().collect::<Vec<_>>(), [1, 16]);
        assert_eq!(r.size_bit_mask(), (1 << 16) | 2);
        // the iterator copies the mask: iterating twice gives the same sizes
        assert_eq!(r.iter().count(), r.iter().count());
    }
}
