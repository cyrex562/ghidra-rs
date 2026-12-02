//! Expressions that read or write a bitfield of a structure (`BitFieldExpression`,
//! `InsertExpression`, `InsertStoreExpression`, `PullExpression` of `expression.hh/.cc`).
//!
//! The expression centres around a `CPUI_INSERT`, `CPUI_ZPULL` or `CPUI_SPULL` op but encompasses
//! several p-code ops that represent a single read of or write to a bitfield within a structure.
//! These classes recover the expected elements of the expression; `is_valid` is `true` if the
//! expression has the expected form and can be interpreted as a single read or write.
//!
//! They look at the data-types of varnodes (resolved through the union cache) and at the symbol
//! behind a varnode's high-level variable, which [`BitFieldContext`] supplies.
//! See `docs/decompiler-shapes.md` (DY).

use crate::decompiler::core::address::BitRange;
use crate::decompiler::core::database::SymbolId;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::union_resolve::UnionContext;

/// The symbol behind a varnode's high-level variable (`getHigh()->getSymbol()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HighSymbol {
    /// The symbol.
    pub symbol: SymbolId,
    /// The symbol's data-type (`Symbol::getType`).
    pub ty: TypeId,
    /// The offset of the varnode within the symbol (`HighVariable::getSymbolOffset`).
    pub offset: i32,
}

/// What the bitfield expressions need of the function beyond [`UnionContext`]: the symbol that
/// ties a varnode to a (partial) structure. `Funcdata` (task D13) implements it.
pub trait BitFieldContext: UnionContext {
    /// The symbol of the varnode's high-level variable, if it has one.
    ///
    /// # Errors
    /// A failure updating the high-level variable's symbol.
    fn high_symbol(&mut self, vn: VarnodeId) -> CoreResult<Option<HighSymbol>>;
}

/// A bitfield of a structure: the `const TypeBitField *` of C++, read with
/// [`TypeFactory::bit_field`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitFieldRef {
    /// The structure holding the bitfield.
    pub container: TypeId,
    /// The index of the bitfield in the structure's bitfield list.
    pub index: usize,
}

/// The bitfield of structure `st` matching exactly the given range, as a reference.
fn find_matching_bitfield(types: &TypeFactory, st: TypeId, range: &BitRange) -> Option<BitFieldRef> {
    let found = types.find_matching_bit_field(st, range)?;
    let index = types.get(st).as_struct()?.bitfields.iter().position(|b| std::ptr::eq(b, found))?;
    Some(BitFieldRef { container: st, index })
}

/// The structure(s) and bitfield of an expression manipulating a bitfield (`BitFieldExpression`).
#[derive(Clone, Copy, Debug, Default)]
pub struct BitFieldExpression {
    /// Parent structure containing the bitfield (`theStruct`).
    pub the_struct: Option<TypeId>,
    /// Formal bitfield description (`bitfield`).
    pub bitfield: Option<BitFieldRef>,
    /// Offset of the byte range into the encompassing structure.
    pub byte_range_offset: i32,
    /// Offset of the structure containing the bitfield in the encompassing structure.
    pub offset_to_bit_struct: i32,
}

impl BitFieldExpression {
    /// Is this a valid bitfield expression (`isValid`)?
    pub fn is_valid(&self) -> bool {
        self.bitfield.is_some()
    }

    /// Recover the structure(s) holding the bitfield (`getStructures`).
    ///
    /// Find the structure immediately containing the byte range described by the data-type `dt`.
    /// Then, given the least significant bit of the bitfield, find the structure immediately
    /// containing the bitfield, which may be a different structure. `init_byte_off` is the initial
    /// offset of the byte range within the data-type (may be -1), `least_bit_off` is the least
    /// significant bit of the bitfield within the byte range.
    ///
    /// # Errors
    /// A failure walking the structure's components.
    pub fn get_structures<C: UnionContext + ?Sized>(
        &mut self,
        cx: &mut C,
        dt: TypeId,
        init_byte_off: i32,
        least_bit_off: i32,
        is_big_endian: bool,
    ) -> CoreResult<()> {
        self.the_struct = None;
        self.byte_range_offset = if init_byte_off < 0 { 0 } else { init_byte_off };
        let encompass_struct;
        let dt_size = cx.types().get(dt).size();
        match cx.types().get(dt).metatype() {
            Metatype::PartialStruct => {
                let Some(partial) = cx.types().get(dt).as_partial_struct() else {
                    return Ok(());
                };
                let (struct_tmp, poff) = (partial.container, partial.offset);
                if cx.types().get(struct_tmp).metatype() != Metatype::Struct {
                    return Ok(());
                }
                self.byte_range_offset += poff;
                encompass_struct = struct_tmp;
            }
            Metatype::Struct => encompass_struct = dt,
            _ => return Ok(()),
        }
        let mut offset = self.byte_range_offset as i64;
        let least_byte = least_bit_off / 8;
        if is_big_endian {
            offset += (dt_size - least_byte - 1) as i64;
        } else {
            offset += least_byte as i64;
        }
        let mut cur = encompass_struct;
        self.offset_to_bit_struct = 0;
        loop {
            let Some((tmp_dt, newoff)) = cx.types_mut().get_sub_type(cur, offset)? else {
                break;
            };
            if cx.types().get(tmp_dt).metatype() != Metatype::Struct {
                break;
            }
            cur = tmp_dt;
            self.offset_to_bit_struct += (offset - newoff) as i32;
            offset = newoff;
        }
        self.the_struct = Some(cur);
        Ok(())
    }

    /// Recover the varnode holding the pointer to the parent structure
    /// (`recoverStructurePointer`).
    pub fn recover_structure_pointer<C: UnionContext + ?Sized>(
        &self,
        cx: &C,
        vn: VarnodeId,
        offset: i32,
    ) -> Option<VarnodeId> {
        let v = &cx.vbank()[vn];
        let struct_size = self.the_struct.map(|s| cx.types().get(s).size());
        if offset == 0 && struct_size == Some(v.size()) {
            return Some(vn);
        } else if v.is_written() {
            if let Some(ptr_sub) = v.def() {
                let o = &cx.obank()[ptr_sub];
                if o.code() == OpCode::CpuiPtrsub {
                    let in1 = o.input(1)?;
                    if cx.vbank()[in1].offset() as i32 == offset {
                        return o.input(0);
                    }
                }
            }
        }
        if offset != 0 {
            return None;
        }
        Some(vn)
    }

    /// Get the field description corresponding to the given `ZPULL` or `SPULL`
    /// (`getPullField`).
    ///
    /// # Errors
    /// A malformed op, or a failure walking the structure's components.
    pub fn get_pull_field<C: UnionContext + ?Sized>(cx: &mut C, pull: OpId) -> CoreResult<Option<BitFieldRef>> {
        let (in0, in1, in2) = pull_inputs(cx, pull)?;
        let least_bit_off = cx.vbank()[in1].offset() as i32;
        let bit_size = cx.vbank()[in2].offset() as i32;
        let (in_space, in_size) = {
            let v = &cx.vbank()[in0];
            (v.space(), v.size())
        };
        let is_big = cx.spaces().space(in_space).is_big_endian();
        let dt = cx.read_facing(in0, pull)?;
        let mut expr = BitFieldExpression::default();
        expr.get_structures(cx, dt, 0, least_bit_off, is_big)?;
        let Some(st) = expr.the_struct else {
            return Ok(None);
        };
        let range = BitRange::new(
            expr.byte_range_offset - expr.offset_to_bit_struct,
            in_size,
            least_bit_off,
            bit_size,
            is_big,
        );
        Ok(find_matching_bitfield(cx.types(), st, &range))
    }
}

fn missing() -> CoreError {
    CoreError::low("Op has a cleared input slot")
}

fn pull_inputs<C: UnionContext + ?Sized>(
    cx: &C,
    pull: OpId,
) -> CoreResult<(VarnodeId, VarnodeId, VarnodeId)> {
    let o = &cx.obank()[pull];
    Ok((
        o.input(0).ok_or_else(missing)?,
        o.input(1).ok_or_else(missing)?,
        o.input(2).ok_or_else(missing)?,
    ))
}

/// A write to a bitfield stored in an explicit varnode (`InsertExpression`).
///
/// The `INSERT` output is expected to be associated with a (partial) symbol and hold data-type
/// information.
#[derive(Clone, Copy, Debug)]
pub struct InsertExpression {
    /// The structure and bitfield recovered.
    pub expr: BitFieldExpression,
    /// The `INSERT` op.
    pub insert_op: OpId,
    /// Structure symbol represented by the `INSERT` output.
    pub symbol: Option<SymbolId>,
}

impl InsertExpression {
    /// Analyse an `INSERT` (`InsertExpression(const PcodeOp *)`).
    ///
    /// # Errors
    /// A malformed op, or a failure walking the structure's components.
    pub fn new<C: BitFieldContext + ?Sized>(cx: &mut C, insert: OpId) -> CoreResult<InsertExpression> {
        let mut res = InsertExpression { expr: BitFieldExpression::default(), insert_op: insert, symbol: None };
        let (value, in2, in3) = {
            let o = &cx.obank()[insert];
            (
                o.output().ok_or_else(|| CoreError::low("Op has no output"))?,
                o.input(2).ok_or_else(missing)?,
                o.input(3).ok_or_else(missing)?,
            )
        };
        let Some(hs) = cx.high_symbol(value)? else {
            return Ok(res);
        };
        res.symbol = Some(hs.symbol);
        let (spc, vsize) = {
            let v = &cx.vbank()[value];
            (v.space(), v.size())
        };
        let big = cx.spaces().space(spc).is_big_endian();
        let least_bit_off = cx.vbank()[in2].offset() as i32;
        let bit_size = cx.vbank()[in3].offset() as i32;
        res.expr.get_structures(cx, hs.ty, hs.offset, least_bit_off, big)?;
        let Some(st) = res.expr.the_struct else {
            return Ok(res);
        };
        let range = BitRange::new(
            res.expr.byte_range_offset - res.expr.offset_to_bit_struct,
            vsize,
            least_bit_off,
            bit_size,
            big,
        );
        res.expr.bitfield = find_matching_bitfield(cx.types(), st, &range);
        Ok(res)
    }

    /// A mask with a 1 wherever bits are inserted by the `INSERT` (`getRangeMask`).
    pub fn get_range_mask<C: UnionContext + ?Sized>(cx: &C, insert: OpId) -> CoreResult<u64> {
        let (least_bit_off, bit_size) = insert_range(cx, insert)?;
        let mut res: u64 = !0;
        if bit_size < 64 {
            res = !res.checked_shl(bit_size as u32).unwrap_or(0);
        }
        Ok(res.checked_shl(least_bit_off as u32).unwrap_or(0))
    }

    /// A mask of the least significant bits matching the size of the `INSERT` (`getLSBMask`).
    pub fn get_lsb_mask<C: UnionContext + ?Sized>(cx: &C, insert: OpId) -> CoreResult<u64> {
        let (_, bit_size) = insert_range(cx, insert)?;
        let mut res: u64 = !0;
        if bit_size < 64 {
            res = !res.checked_shl(bit_size as u32).unwrap_or(0);
        }
        Ok(res)
    }
}

/// The least significant bit and size of the bits an `INSERT` writes.
fn insert_range<C: UnionContext + ?Sized>(cx: &C, insert: OpId) -> CoreResult<(i32, i32)> {
    let o = &cx.obank()[insert];
    let lsb = o.input(2).ok_or_else(missing)?;
    let size = o.input(3).ok_or_else(missing)?;
    Ok((cx.vbank()[lsb].offset() as i32, cx.vbank()[size].offset() as i32))
}

/// A write to a bitfield through a `STORE` op (`InsertStoreExpression`).
///
/// The `INSERT` output is expected to hold data-type information. A final `STORE` must be present
/// and a `LOAD`, recovering parts of the structure that are unaffected, may be present.
#[derive(Clone, Copy, Debug)]
pub struct InsertStoreExpression {
    /// The structure and bitfield recovered.
    pub expr: BitFieldExpression,
    /// The `INSERT` op (set as soon as the stored value is written by an op).
    pub insert_op: Option<OpId>,
    /// The `LOAD` op (may be `None`).
    pub load_op: Option<OpId>,
    /// Varnode holding the pointer to the parent structure.
    pub struct_ptr: Option<VarnodeId>,
}

impl InsertStoreExpression {
    /// Analyse a `STORE` (`InsertStoreExpression(const PcodeOp *)`).
    ///
    /// # Errors
    /// A malformed op, or a failure walking the structure's components.
    pub fn new<C: UnionContext + ?Sized>(cx: &mut C, store: OpId) -> CoreResult<InsertStoreExpression> {
        let mut res = InsertStoreExpression {
            expr: BitFieldExpression::default(),
            insert_op: None,
            load_op: None,
            struct_ptr: None,
        };
        let (s0, s1, value) = {
            let o = &cx.obank()[store];
            (
                o.input(0).ok_or_else(missing)?,
                o.input(1).ok_or_else(missing)?,
                o.input(2).ok_or_else(missing)?,
            )
        };
        if !cx.vbank()[value].is_written() {
            return Ok(res);
        }
        let Some(insert_op) = cx.vbank()[value].def() else {
            return Ok(res);
        };
        res.insert_op = Some(insert_op);
        if cx.obank()[insert_op].code() != OpCode::CpuiInsert {
            return Ok(res);
        }
        let (dest, in2, in3) = {
            let o = &cx.obank()[insert_op];
            (
                o.input(0).ok_or_else(missing)?, // dest can either be a constant or LOAD
                o.input(2).ok_or_else(missing)?,
                o.input(3).ok_or_else(missing)?,
            )
        };
        if cx.vbank()[dest].is_written() {
            res.load_op = cx.vbank()[dest].def();
            match res.load_op {
                Some(l) if cx.obank()[l].code() == OpCode::CpuiLoad => {}
                _ => return Ok(res),
            }
        } else if !cx.vbank()[dest].is_constant() {
            return Ok(res);
        }
        let spc = cx.vbank()[s0].space_from_const();
        let big = cx.spaces().space(spc).is_big_endian();
        let least_bit_off = cx.vbank()[in2].offset() as i32;
        let bit_size = cx.vbank()[in3].offset() as i32;
        let dt = cx.def_facing(value)?;
        res.expr.get_structures(cx, dt, 0, least_bit_off, big)?;
        let Some(st) = res.expr.the_struct else {
            return Ok(res);
        };
        res.struct_ptr = res.expr.recover_structure_pointer(cx, s1, res.expr.byte_range_offset);
        if res.struct_ptr.is_none() {
            return Ok(res);
        }
        let vsize = cx.vbank()[value].size();
        let range = BitRange::new(
            res.expr.byte_range_offset - res.expr.offset_to_bit_struct,
            vsize,
            least_bit_off,
            bit_size,
            big,
        );
        res.expr.bitfield = find_matching_bitfield(cx.types(), st, &range);
        Ok(res)
    }
}

/// A read of a bitfield via a `ZPULL` or `SPULL` operator (`PullExpression`).
///
/// The first input to the operator must either be a (partial) symbol or be written by a `LOAD`.
#[derive(Clone, Copy, Debug)]
pub struct PullExpression {
    /// The structure and bitfield recovered.
    pub expr: BitFieldExpression,
    /// The `ZPULL` or `SPULL` op.
    pub pull_op: OpId,
    /// Symbol holding the structure and bitfield (`None` if the input is written by a `LOAD`, or
    /// has no symbol).
    pub symbol: Option<SymbolId>,
    /// `LOAD` reading bytes containing the bitfield (may be `None`).
    pub load_op: Option<OpId>,
    /// Varnode holding the pointer to the parent structure.
    pub struct_ptr: Option<VarnodeId>,
}

impl PullExpression {
    /// Analyse a `ZPULL` or `SPULL` (`PullExpression(const PcodeOp *)`).
    ///
    /// # Errors
    /// A malformed op, or a failure walking the structure's components.
    pub fn new<C: BitFieldContext + ?Sized>(cx: &mut C, pull: OpId) -> CoreResult<PullExpression> {
        let mut res = PullExpression {
            expr: BitFieldExpression::default(),
            pull_op: pull,
            symbol: None,
            load_op: None,
            struct_ptr: None,
        };
        let (in_vn, in1, in2) = pull_inputs(cx, pull)?;
        let spc;
        let dt;
        let offset;
        let def_load = cx.vbank()[in_vn]
            .def()
            .filter(|_| cx.vbank()[in_vn].is_written())
            .filter(|&d| cx.obank()[d].code() == OpCode::CpuiLoad);
        if let Some(load) = def_load {
            res.load_op = Some(load);
            let l0 = cx.obank()[load].input(0).ok_or_else(missing)?;
            spc = cx.vbank()[l0].space_from_const();
            dt = cx.read_facing(in_vn, pull)?;
            offset = 0;
        } else {
            let Some(hs) = cx.high_symbol(in_vn)? else {
                return Ok(res);
            };
            res.symbol = Some(hs.symbol);
            spc = cx.vbank()[in_vn].space();
            dt = hs.ty;
            offset = hs.offset;
        }
        let least_bit_off = cx.vbank()[in1].offset() as i32;
        let bit_size = cx.vbank()[in2].offset() as i32;
        let big = cx.spaces().space(spc).is_big_endian();
        res.expr.get_structures(cx, dt, offset, least_bit_off, big)?;
        let Some(st) = res.expr.the_struct else {
            return Ok(res);
        };
        if let Some(load) = res.load_op {
            let l1 = cx.obank()[load].input(1).ok_or_else(missing)?;
            res.struct_ptr = res.expr.recover_structure_pointer(cx, l1, res.expr.byte_range_offset);
            if res.struct_ptr.is_none() {
                return Ok(res);
            }
        }
        let range = BitRange::new(
            res.expr.byte_range_offset - res.expr.offset_to_bit_struct,
            cx.vbank()[in_vn].size(),
            least_bit_off,
            bit_size,
            big,
        );
        res.expr.bitfield = find_matching_bitfield(cx.types(), st, &range);
        Ok(res)
    }
}
