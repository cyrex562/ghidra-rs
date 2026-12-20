//! `BitFieldNodeState` and the base class `BitFieldTransform` of the insert and pull transforms.

use std::collections::VecDeque;

use crate::decompiler::core::address::BitRange;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, InsertExpression, VarnodeId};
use crate::decompiler::core::types::{BitFieldTriple, Metatype, TypeBitField, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::super::batch_b::{code, inp, is_const, off_of, outp, po, size_of, vn};

/// The parts of a `TypeBitField` the transforms read: its data-type and its place in the
/// structure. A copy, so that a state does not borrow the type factory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitFieldInfo {
    /// Underlying (integer) data-type of the bit-field (`TypeBitField::type`).
    pub ty: TypeId,
    /// Description of the bit-field within its structure (`TypeBitField::bits`).
    pub bits: BitRange,
    /// Is the data-type a signed integer (`type->getMetatype() == TYPE_INT`)?
    pub is_int: bool,
}

impl BitFieldInfo {
    /// Describe the given bit-field.
    pub fn new(field: &TypeBitField, types: &TypeFactory) -> Self {
        BitFieldInfo { ty: field.ty, bits: field.bits, is_int: types.get(field.ty).metatype() == Metatype::Int }
    }
}

/// Description of the bit-fields covered by a varnode (`BitFieldNodeState`).
#[derive(Clone, Copy, Debug)]
pub struct BitFieldNodeState {
    /// Bits being used from this varnode.
    pub bits_used: BitRange,
    /// Bits from the bit-field being followed.
    pub bits_field: BitRange,
    /// Varnode holding the bit-fields (`None` once the state is no longer followed).
    pub node: Option<VarnodeId>,
    /// Bit-field being followed (`None` for a hole).
    pub field: Option<BitFieldInfo>,
    /// Original position of the least significant bit.
    pub orig_least_sig_bit: i32,
    /// Has the bit-field been sign-extended into the node?
    pub is_sign_extended: bool,
}

impl BitFieldNodeState {
    /// Constructor to follow a field.
    pub fn for_field(used: &BitRange, node: VarnodeId, field: BitFieldInfo) -> Self {
        let bits_field = BitRange::in_container(&field.bits, used.byte_offset, used.byte_size);
        BitFieldNodeState {
            bits_used: *used,
            bits_field,
            node: Some(node),
            field: Some(field),
            orig_least_sig_bit: bits_field.least_sig_bit,
            is_sign_extended: field.is_int && bits_field.is_most_significant(),
        }
    }

    /// Constructor for a hole.
    pub fn for_hole(used: &BitRange, node: VarnodeId, least_sig: i32, num_bits: i32) -> Self {
        let bits_field = BitRange::new(used.byte_offset, used.byte_size, least_sig, num_bits, used.is_big_endian);
        BitFieldNodeState {
            bits_used: *used,
            bits_field,
            node: Some(node),
            field: None,
            orig_least_sig_bit: bits_field.least_sig_bit,
            is_sign_extended: false,
        }
    }

    /// Copy another state, but replace `bits_field` (the copy constructor with a new range).
    pub fn derived(copy: &BitFieldNodeState, new_field: &BitRange, node: VarnodeId, sgn_ext: bool) -> Self {
        BitFieldNodeState {
            bits_used: copy.bits_used,
            bits_field: *new_field,
            node: Some(node),
            field: copy.field,
            orig_least_sig_bit: copy.orig_least_sig_bit,
            is_sign_extended: sgn_ext,
        }
    }

    /// Can the current varnode be treated as the isolated bit-field (`isFieldAligned`)?
    pub fn is_field_aligned(&self) -> bool {
        self.bits_field.least_sig_bit == 0 && self.bits_field.num_bits == self.bits_used.num_bits
    }

    /// Is the signedness of the field the same as the extension used to extract it
    /// (`doesSignExtensionMatch`)? C++ dereferences the field, which a hole does not have; a hole
    /// never reaches the test (see `BitFieldPullTransform::process_forward`), and compares as an
    /// unsigned field here.
    pub fn does_sign_extension_match(&self) -> bool {
        self.is_sign_extended == self.field.is_some_and(|f| f.is_int)
    }
}

/// Stable sort by a strict "comes before" predicate (the `list::sort(comp)` of C++), without the
/// total-order requirement `slice::sort_by` has.
pub(super) fn sort_by_less<T>(items: &mut [T], less: impl Fn(&T, &T) -> bool) {
    for i in 1..items.len() {
        let mut j = i;
        while j > 0 && less(&items[j], &items[j - 1]) {
            items.swap(j, j - 1);
            j -= 1;
        }
    }
}

/// The state shared by the transforms of bit-field expressions (`BitFieldTransform`): the
/// structure owning the bit-fields, the fields still to follow, and where the root varnode sits
/// in the structure.
#[derive(Debug)]
pub struct BitFieldTransform {
    /// Structure owning the bit-fields (`None` if the data-type is not, or not part of, one).
    pub(super) parent_struct: Option<TypeId>,
    /// Fields that are being followed.
    pub(super) work_list: VecDeque<BitFieldNodeState>,
    /// Byte offset into the parent structure (`-1` if there is no parent structure).
    pub(super) initial_offset: i32,
    /// Size of the varnode containing the bit-fields (`-1` before it is known).
    pub(super) container_size: i32,
    /// Endianness associated with the bit-fields.
    pub(super) is_big_endian: bool,
}

impl BitFieldTransform {
    /// Set up the basic information about the bit-field data-type `dt`, with `off` the initial
    /// byte offset into it for the root varnode.
    pub fn new(env: &FuncEnvMut<'_, '_>, dt: TypeId, off: i32) -> Self {
        let mut parent_struct = None;
        let mut initial_offset = -1;
        let ty = env.types.get(dt);
        if ty.metatype() == Metatype::Struct {
            parent_struct = Some(dt);
            initial_offset = off;
        } else if ty.metatype() == Metatype::PartialStruct {
            if let Some(part) = ty.as_partial_struct() {
                let (container, part_off) = (part.container, part.offset);
                if env.types.get(container).metatype() == Metatype::Struct {
                    parent_struct = Some(container);
                    initial_offset = off + part_off;
                }
            }
        }
        let space = env.arch.default_data_space();
        let is_big_endian = env.arch.spaces().space(space).is_big_endian();
        BitFieldTransform { parent_struct, work_list: VecDeque::new(), initial_offset, container_size: -1, is_big_endian }
    }

    /// Build the work list: a state for each bit-field the varnode `node` of `node_size` bytes
    /// overlaps, and, if `follow_holes`, for each hole between them (`establishFields`).
    pub(super) fn establish_fields(
        &mut self,
        env: &FuncEnvMut<'_, '_>,
        node: VarnodeId,
        node_size: i32,
        follow_holes: bool,
    ) {
        let Some(parent) = self.parent_struct else { return };
        let vn_bit_size = node_size * 8;
        let bitrange = BitRange::new(self.initial_offset, node_size, 0, vn_bit_size, self.is_big_endian);
        let mut overlap: Vec<BitFieldTriple> = Vec::new();
        env.types.collect_bit_fields(parent, 0, &mut overlap, self.initial_offset, node_size);
        // `std::sort`; fields starting at the same bit tie, so the library's tie order matters
        crate::decompiler::core::stl_sort::stl_sort_by(&mut overlap, |a, b| BitFieldTriple::less(env.types, a, b));
        let mut pos = 0;
        for triple in &overlap {
            // Iterate from least significant to most
            let bf = env.types.bit_field(triple);
            let mut field_pos = bitrange.translate_lsb(&bf.bits);
            let mut field_end = field_pos + bf.bits.num_bits;
            if field_pos > vn_bit_size {
                field_pos = vn_bit_size;
            }
            if field_end > vn_bit_size {
                field_end = vn_bit_size;
            }
            if field_pos > pos {
                // We have a hole
                if follow_holes {
                    self.work_list.push_back(BitFieldNodeState::for_hole(&bitrange, node, pos, field_pos - pos));
                }
                pos = field_pos;
            }
            let code = bitrange.overlap_test(&bf.bits);
            if code == 0 || code == 3 {
                // Field is properly contained in the varnode
                self.work_list.push_back(BitFieldNodeState::for_field(&bitrange, node, BitFieldInfo::new(bf, env.types)));
            } else if follow_holes {
                self.work_list.push_back(BitFieldNodeState::for_hole(&bitrange, node, pos, field_end - pos));
            }
            pos = field_end;
        }
        if pos < vn_bit_size && follow_holes {
            // Final hole
            self.work_list.push_back(BitFieldNodeState::for_hole(&bitrange, node, pos, vn_bit_size - pos));
        }
    }

    /// Build the (partial) data-type associated with the root bit-field container
    /// (`buildPartialType`).
    ///
    /// # Errors
    /// The partial structure cannot be built.
    pub(super) fn build_partial_type(&self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<TypeId> {
        let parent = self.parent_struct.ok_or_else(|| CoreError::low("No bit-field structure"))?;
        if self.container_size == env.types.get(parent).size() {
            return Ok(parent);
        }
        env.types.get_type_partial_struct(parent, self.initial_offset, self.container_size)
    }

    /// Return `true` if the specified bits in a varnode are overwritten in the same basic block
    /// (`findOverwrite`). This assumes other unspecified bits within the given varnode are
    /// preserved at the point of overwrite.
    ///
    /// # Errors
    /// An op expected to have inputs or an output does not.
    pub(super) fn find_overwrite(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        node: VarnodeId,
        bl: BlockId,
        range: &BitRange,
    ) -> CoreResult<bool> {
        let mut min_range = *range;
        min_range.minimize_container();
        let addr = vn(d, node).addr().add(env.arch.spaces(), i64::from(min_range.byte_offset - range.byte_offset));
        let contained = |d: &Funcdata, v: VarnodeId| addr.contained_by(min_range.byte_size, &vn(d, v).addr(), size_of(d, v));
        for start in vn(d, node).descend().to_vec() {
            let mut cur_vn = node;
            let mut cur_op = Some(start);
            let mut cur_range = *range;
            while let Some(op) = cur_op {
                if po(d, op).parent() != Some(bl) {
                    if cur_range.num_bits != 0 {
                        return Ok(false); // Bits are used outside the block
                    }
                    break;
                }
                match code(d, op) {
                    OpCode::CpuiPiece => {
                        if inp(d, op, 0)? == cur_vn {
                            let sz = size_of(d, inp(d, op, 1)?);
                            cur_range.extend_bytes(sz);
                            cur_range.shift(sz * 8);
                        } else {
                            cur_range.extend_bytes(size_of(d, inp(d, op, 0)?));
                        }
                    }
                    OpCode::CpuiIntLeft => {
                        let cvn = inp(d, op, 1)?;
                        if !is_const(d, cvn) {
                            return Ok(false);
                        }
                        cur_range.shift(off_of(d, cvn) as i32);
                    }
                    OpCode::CpuiIntRight => {
                        let cvn = inp(d, op, 1)?;
                        if !is_const(d, cvn) {
                            return Ok(false);
                        }
                        cur_range.shift(-(off_of(d, cvn) as i32));
                    }
                    OpCode::CpuiCopy | OpCode::CpuiIntOr | OpCode::CpuiIntXor | OpCode::CpuiIntNegate => {
                        // Remaining range continues to be used
                    }
                    OpCode::CpuiIntAnd => {
                        let cvn = inp(d, op, 1)?;
                        if is_const(d, cvn) {
                            cur_range.intersect_mask(off_of(d, cvn));
                        }
                    }
                    OpCode::CpuiInsert => {
                        let mask = InsertExpression::get_range_mask(&d.op_context(env), op)?;
                        cur_range.intersect_mask(!mask);
                    }
                    OpCode::CpuiIndirect => {
                        cur_vn = outp(d, op)?;
                        return Ok(contained(d, cur_vn) && cur_range.num_bits == 0);
                    }
                    _ => {
                        if cur_range.num_bits != 0 {
                            return Ok(false); // Bits are actively used, not overwritten
                        }
                        break; // No overlap yet, but don't follow this path further
                    }
                }
                cur_vn = outp(d, op)?;
                if contained(d, cur_vn) && cur_range.num_bits == 0 {
                    return Ok(true);
                }
                if vn(d, cur_vn).has_no_descend() {
                    break;
                }
                cur_op = vn(d, cur_vn).lone_descend();
            }
        }
        Ok(false)
    }
}
