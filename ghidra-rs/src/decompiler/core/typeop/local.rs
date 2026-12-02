//! The data-type rules of an op-code's inputs and output: `getOutputLocal`, `getInputLocal`,
//! `getOutputToken` and `getInputCast`.
//!
//! Each method matches the op-code and falls through to the base-class body at the point where the
//! C++ subclass does not override (or calls `TypeOp::`/`TypeOpBinary::` explicitly).

use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::ir::{op_from_iop_offset, OpId};
use crate::decompiler::core::space::{AddrSpace, SpaceType};
use crate::decompiler::core::types::{CastStrategy, IntPromotionCode, Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::context::TypeOpContext;
use super::type_op::{TypeOp, TypeOpClass};

const UNSIGNED_EXTENSION: i32 = IntPromotionCode::UnsignedExtension.bits();
const SIGNED_EXTENSION: i32 = IntPromotionCode::SignedExtension.bits();
const NO_PROMOTION: i32 = IntPromotionCode::NoPromotion.bits();

impl TypeOp {
    // ---- the base-class bodies -----------------------------------------------------------------

    /// `TypeOp::getOutputLocal`: the unknown data-type of the output's size.
    fn base_output_local<C: TypeOpContext + ?Sized>(&self, cx: &mut C, op: OpId) -> CoreResult<TypeId> {
        let size = cx.vn(cx.output(op)?).size();
        cx.types_mut().get_base(size, Metatype::Unknown)
    }

    /// `TypeOp::getInputLocal`: the unknown data-type of the input's size.
    fn base_input_local<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
    ) -> CoreResult<TypeId> {
        let size = cx.input_size(op, slot)?;
        cx.types_mut().get_base(size, Metatype::Unknown)
    }

    /// `TypeOpBinary/Unary/Func::getOutputLocal`, or the base body for a plain op-code.
    fn class_output_local<C: TypeOpContext + ?Sized>(&self, cx: &mut C, op: OpId) -> CoreResult<TypeId> {
        if self.class == TypeOpClass::Plain {
            return self.base_output_local(cx, op);
        }
        let size = cx.vn(cx.output(op)?).size();
        cx.types_mut().get_base(size, self.metaout)
    }

    /// `TypeOpBinary/Unary/Func::getInputLocal`, or the base body for a plain op-code.
    fn class_input_local<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
    ) -> CoreResult<TypeId> {
        if self.class == TypeOpClass::Plain {
            return self.base_input_local(cx, op, slot);
        }
        let size = cx.input_size(op, slot)?;
        cx.types_mut().get_base(size, self.metain)
    }

    /// `TypeOp::getInputCast`: cast to the minimal input type, unless the input is an annotation.
    fn base_input_cast<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
        cast: &CastStrategy,
    ) -> CoreResult<Option<TypeId>> {
        let vn = cx.input(op, slot)?;
        if cx.vn(vn).is_annotation() {
            return Ok(None);
        }
        let reqtype = self.get_input_local(cx, op, slot)?;
        let curtype = cx.high_type_read_facing(vn, op)?;
        Ok(cast.cast_standard(cx.types(), reqtype, curtype, false, true))
    }

    // ---- getOutputLocal / getInputLocal ----------------------------------------------------------

    /// The minimal (or suggested) data-type of the output of `op` (`getOutputLocal`): it depends
    /// only on the op-code and the size of the output, except for calls with a locked prototype,
    /// user ops and constant-pool references.
    ///
    /// # Errors
    /// The op has no output.
    pub fn get_output_local<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
    ) -> CoreResult<TypeId> {
        match self.opcode {
            OpCode::CpuiCall => {
                let vn0 = cx.input(op, 0)?;
                if cx.spaces().space(cx.vn(vn0).space()).space_type() != SpaceType::Fspec {
                    return self.base_output_local(cx, op);
                }
                self.locked_call_output(cx, op)
            }
            OpCode::CpuiCallind => self.locked_call_output(cx, op),
            OpCode::CpuiCallother => match cx.userop_output_local(op)? {
                Some(res) => Ok(res),
                None => self.base_output_local(cx, op),
            },
            OpCode::CpuiPtradd | OpCode::CpuiPtrsub => {
                // For type propagation, treat the same as INT_ADD
                let size = cx.vn(cx.output(op)?).size();
                cx.types_mut().get_base(size, Metatype::Int)
            }
            OpCode::CpuiCpoolref => {
                let refs = self.cpool_refs(cx, op)?;
                match cx.cpool_record(&refs) {
                    None => self.base_output_local(cx, op),
                    Some(rec) if rec.instance_of => cx.types_mut().get_base(1, Metatype::Bool),
                    Some(rec) => Ok(rec.ty),
                }
            }
            _ => self.class_output_local(cx, op),
        }
    }

    /// The output type of a call whose prototype locks it, else the base type.
    fn locked_call_output<C: TypeOpContext + ?Sized>(&self, cx: &mut C, op: OpId) -> CoreResult<TypeId> {
        match cx.call_output_type(op) {
            Some(ct) if cx.types().get(ct).metatype() != Metatype::Void => Ok(ct),
            _ => self.base_output_local(cx, op),
        }
    }

    /// The offsets of inputs 1.. of a `CPOOLREF`/`NEW` (the constant-pool lookup key).
    pub(super) fn cpool_refs<C: TypeOpContext + ?Sized>(&self, cx: &C, op: OpId) -> CoreResult<Vec<u64>> {
        (1..cx.op(op).num_input()).map(|i| Ok(cx.vn(cx.input(op, i)?).offset())).collect()
    }

    /// The minimal (or suggested) data-type of input `slot` of `op` (`getInputLocal`).
    ///
    /// # Errors
    /// The slot is empty.
    pub fn get_input_local<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
    ) -> CoreResult<TypeId> {
        match self.opcode {
            OpCode::CpuiCbranch => {
                if slot == 1 {
                    let size = cx.input_size(op, 1)?;
                    return cx.types_mut().get_base(size, Metatype::Bool); // Second param is bool
                }
                // First parameter is a code pointer
                let vn0 = cx.vn(cx.input(op, 0)?);
                let (size, ws) = (vn0.size(), cx.word_size(vn0.space()));
                let td = cx.types_mut().get_type_code()?;
                cx.types_mut().get_type_pointer(size, td, ws)
            }
            OpCode::CpuiCall => {
                let vn0 = cx.input(op, 0)?;
                let spc_type = cx.spaces().space(cx.vn(vn0).space()).space_type();
                if slot == 0 || spc_type != SpaceType::Fspec {
                    return self.base_input_local(cx, op, slot);
                }
                // Its false to assume that the parameter symbol corresponds to the varnode in the
                // same slot, but this is easiest until we get giant sized parameters working
                if let Some(param) = cx.call_param(op, slot - 1) {
                    let insize = cx.input_size(op, slot)?;
                    if param.type_locked {
                        let ct = cx.types().get(param.ty);
                        // parameter may not match varnode
                        if ct.metatype() != Metatype::Void && ct.size() <= insize {
                            return Ok(param.ty);
                        }
                    } else if param.this_pointer && self.is_struct_pointer(cx, param.ty) {
                        return Ok(param.ty);
                    }
                }
                self.base_input_local(cx, op, slot)
            }
            OpCode::CpuiCallind => {
                if slot == 0 {
                    // First parameter is code pointer
                    let space = cx.op(op).addr().space;
                    let size = cx.input_size(op, 0)?;
                    let ws = cx.word_size(space);
                    let td = cx.types_mut().get_type_code()?;
                    return cx.types_mut().get_type_pointer(size, td, ws);
                }
                if let Some(param) = cx.call_param(op, slot - 1) {
                    if param.type_locked {
                        if cx.types().get(param.ty).metatype() != Metatype::Void {
                            return Ok(param.ty);
                        }
                    } else if param.this_pointer && self.is_struct_pointer(cx, param.ty) {
                        return Ok(param.ty);
                    }
                }
                self.base_input_local(cx, op, slot)
            }
            OpCode::CpuiCallother => match cx.userop_input_local(op, slot)? {
                Some(res) => Ok(res),
                None => self.base_input_local(cx, op, slot),
            },
            OpCode::CpuiReturn => {
                if slot == 0 {
                    return self.base_input_local(cx, op, slot);
                }
                // Get data-types of return input parameters
                let Some(ct) = cx.return_output_type(op) else {
                    return self.base_input_local(cx, op, slot);
                };
                let insize = cx.input_size(op, slot)?;
                let dt = cx.types().get(ct);
                if dt.metatype() == Metatype::Void || dt.size() != insize {
                    return self.base_input_local(cx, op, slot);
                }
                Ok(ct)
            }
            OpCode::CpuiIntLeft | OpCode::CpuiIntRight | OpCode::CpuiIntSright => {
                if slot == 1 {
                    let size = cx.input_size(op, 1)?;
                    return cx.types_mut().get_base_no_char(size, Metatype::Int);
                }
                self.class_input_local(cx, op, slot)
            }
            OpCode::CpuiIndirect => {
                if slot == 0 {
                    return self.base_input_local(cx, op, slot);
                }
                let iop = op_from_iop_offset(cx.vn(cx.input(op, 1)?).offset());
                let space = cx.op(iop).addr().space;
                let (size, ws) = (cx.input_size(op, 0)?, cx.word_size(space));
                // Second parameter is code pointer
                let ct = cx.types_mut().get_type_code()?;
                cx.types_mut().get_type_pointer(size, ct, ws)
            }
            OpCode::CpuiPtradd | OpCode::CpuiPtrsub | OpCode::CpuiCpoolref => {
                // For type propagation, treat the same as INT_ADD
                let size = cx.input_size(op, slot)?;
                cx.types_mut().get_base(size, Metatype::Int)
            }
            OpCode::CpuiInsert => {
                if slot <= 1 {
                    let size = cx.input_size(op, slot)?;
                    return cx.types_mut().get_base(size, Metatype::Unknown);
                }
                self.class_input_local(cx, op, slot)
            }
            OpCode::CpuiZpull | OpCode::CpuiSpull => {
                if slot == 0 {
                    let size = cx.input_size(op, slot)?;
                    return cx.types_mut().get_base(size, Metatype::Unknown);
                }
                self.class_input_local(cx, op, slot)
            }
            _ => self.class_input_local(cx, op, slot),
        }
    }

    /// Is `ty` a pointer to a structure?
    fn is_struct_pointer<C: TypeOpContext + ?Sized>(&self, cx: &C, ty: TypeId) -> bool {
        let dt = cx.types().get(ty);
        dt.metatype() == Metatype::Ptr
            && dt
                .as_pointer()
                .is_some_and(|p| cx.types().get(p.ptrto).metatype() == Metatype::Struct)
    }

    // ---- getOutputToken ---------------------------------------------------------------------------

    /// The data-type of the output that a compiler would assign to `op` (`getOutputToken`).
    ///
    /// # Errors
    /// The op has no output or a needed input slot is empty.
    pub fn get_output_token<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        cast: &CastStrategy,
    ) -> CoreResult<TypeId> {
        use OpCode::*;
        match self.opcode {
            CpuiCopy => {
                let vn = cx.input(op, 0)?;
                cx.high_type_read_facing(vn, op)
            }
            CpuiLoad => {
                let vn1 = cx.input(op, 1)?;
                let ct = cx.high_type_read_facing(vn1, op)?;
                let outsize = cx.vn(cx.output(op)?).size();
                let cdt = cx.types().get(ct);
                if cdt.metatype() == Metatype::Ptr {
                    if let Some(p) = cdt.as_pointer() {
                        if cx.types().get(p.ptrto).size() == outsize {
                            return Ok(p.ptrto);
                        }
                    }
                }
                // The input to the load is not a pointer or (more likely) points to something of
                // a different size than the output. In this case, there will have to be a cast, so
                // we assume the cast will cause the load to produce the type matching its output
                let out = cx.output(op)?;
                cx.high_type_def_facing(out)
            }
            CpuiIntAdd | CpuiIntSub | CpuiInt2comp | CpuiIntNegate | CpuiIntXor | CpuiIntAnd
            | CpuiIntOr | CpuiIntMult => cast.arithmetic_output_standard(cx, op), // arithmetic typing rules
            CpuiIntLeft | CpuiIntRight | CpuiIntSright => {
                let vn0 = cx.input(op, 0)?;
                let res1 = cx.high_type_read_facing(vn0, op)?;
                let dt = cx.types().get(res1);
                if dt.metatype() == Metatype::Bool {
                    let size = dt.size();
                    return cx.types_mut().get_base(size, Metatype::Int);
                }
                Ok(res1)
            }
            CpuiPiece => {
                let out = cx.output(op)?;
                let dt = cx.high_type_def_facing(out)?;
                let meta = cx.types().get(dt).metatype();
                if meta == Metatype::Int || meta == Metatype::Uint {
                    return Ok(dt); // PIECE casts to uint or int, based on output
                }
                // If output is unknown or pointer, treat as cast to uint
                let size = cx.vn(out).size();
                cx.types_mut().get_base(size, Metatype::Uint)
            }
            CpuiSubpiece => self.subpiece_output_token(cx, op),
            CpuiPtradd => {
                let vn0 = cx.input(op, 0)?;
                cx.high_type_read_facing(vn0, op) // Cast to the input data-type
            }
            CpuiPtrsub => {
                let vn0 = cx.input(op, 0)?;
                let ptype = cx.high_type_read_facing(vn0, op)?;
                if cx.types().get(ptype).metatype() == Metatype::Ptr {
                    let ws = cx.types().get(ptype).as_pointer().map_or(1, |p| p.wordsize);
                    let off1 = cx.vn(cx.input(op, 1)?).offset();
                    let mut offset = AddrSpace::address_to_byte(off1, ws) as i64;
                    let (mut unused_parent, mut unused_offset) = (None, 0i64);
                    let rettype = cx.types_mut().down_chain(
                        ptype,
                        &mut offset,
                        &mut unused_parent,
                        &mut unused_offset,
                        false,
                    )?;
                    if let (0, Some(rettype)) = (offset, rettype) {
                        return Ok(rettype);
                    }
                    let unknown = cx.types_mut().get_base(1, Metatype::Unknown)?;
                    let outsize = cx.vn(cx.output(op)?).size();
                    return cx.types_mut().get_type_pointer(outsize, unknown, ws);
                }
                self.get_output_local(cx, op)
            }
            CpuiSegmentop => {
                let vn2 = cx.input(op, 2)?;
                cx.high_type_read_facing(vn2, op) // Assume type of ptr portion
            }
            CpuiInsert | CpuiZpull | CpuiSpull => {
                let out = cx.output(op)?;
                cx.high_type_def_facing(out)
            }
            _ => self.get_output_local(cx, op),
        }
    }

    /// `TypeOpSubpiece::getOutputToken`.
    fn subpiece_output_token<C: TypeOpContext + ?Sized>(&self, cx: &mut C, op: OpId) -> CoreResult<TypeId> {
        let outvn = cx.output(op)?;
        let outsize = cx.vn(outvn).size();
        let vn0 = cx.input(op, 0)?;
        let ct = cx.high_type_read_facing(vn0, op)?;
        let byte_off = Self::compute_subpiece_byte_offset(cx, op)?;
        // Use artificial slot
        if let Some((fieldtype, _)) = Self::find_truncation(cx, ct, byte_off as i64, outsize, op, 1)? {
            if outsize == cx.types().get(fieldtype).size() {
                return Ok(fieldtype);
            }
        }
        let dt = cx.high_type_def_facing(outvn)?; // SUBPIECE prints as cast to whatever its output is
        if cx.types().get(dt).metatype() != Metatype::Unknown {
            return Ok(dt);
        }
        cx.types_mut().get_base(outsize, Metatype::Int) // If output is unknown, treat as cast to int
    }

    // ---- getInputCast -----------------------------------------------------------------------------

    /// The data-type `op` requires of input `slot` where a cast is needed, or `None` if the input's
    /// own data-type needs no cast (`getInputCast`).
    ///
    /// # Errors
    /// The slot is empty.
    pub fn get_input_cast<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
        cast: &CastStrategy,
    ) -> CoreResult<Option<TypeId>> {
        use OpCode::*;
        match self.opcode {
            CpuiCopy => {
                // Require input to be same type as output
                let out = cx.output(op)?;
                let reqtype = cx.high_type_def_facing(out)?;
                let vn0 = cx.input(op, 0)?;
                let curtype = cx.high_type_read_facing(vn0, op)?;
                Ok(cast.cast_standard(cx.types(), reqtype, curtype, false, true))
            }
            CpuiLoad => self.load_input_cast(cx, op, slot, cast),
            CpuiStore => self.store_input_cast(cx, op, slot, cast),
            CpuiIntEqual | CpuiIntNotequal => {
                // Input arguments should be the same type
                let vn0 = cx.input(op, 0)?;
                let vn1 = cx.input(op, 1)?;
                let mut reqtype = cx.high_type_read_facing(vn0, op)?;
                let othertype = cx.high_type_read_facing(vn1, op)?;
                if 0 > cx.types().type_order(othertype, reqtype) {
                    reqtype = othertype;
                }
                if cast.check_int_promotion_for_compare(cx, op, slot)? {
                    return Ok(Some(reqtype));
                }
                let vn = cx.input(op, slot)?;
                let othertype = cx.high_type_read_facing(vn, op)?;
                Ok(cast.cast_standard(cx.types(), reqtype, othertype, false, false))
            }
            CpuiIntSless | CpuiIntSlessequal | CpuiIntLess | CpuiIntLessequal => {
                let reqtype = self.get_input_local(cx, op, slot)?;
                if cast.check_int_promotion_for_compare(cx, op, slot)? {
                    return Ok(Some(reqtype));
                }
                let vn = cx.input(op, slot)?;
                let curtype = cx.high_type_read_facing(vn, op)?;
                let care_ptr_uint = matches!(self.opcode, CpuiIntSless | CpuiIntSlessequal);
                Ok(cast.cast_standard(cx.types(), reqtype, curtype, true, care_ptr_uint))
            }
            CpuiIntZext | CpuiIntSext => {
                let reqtype = self.get_input_local(cx, op, slot)?;
                if cast.check_int_promotion_for_extension(cx, op)? {
                    return Ok(Some(reqtype));
                }
                let vn = cx.input(op, slot)?;
                let curtype = cx.high_type_read_facing(vn, op)?;
                Ok(cast.cast_standard(cx.types(), reqtype, curtype, true, false))
            }
            CpuiIntRight if slot != 0 => self.base_input_cast(cx, op, slot, cast),
            CpuiIntSright if slot != 0 => self.base_input_cast(cx, op, slot, cast),
            CpuiIntRight => self.promoted_input_cast(cx, op, 0, cast, UNSIGNED_EXTENSION),
            CpuiIntSright => self.promoted_input_cast(cx, op, 0, cast, SIGNED_EXTENSION),
            CpuiIntDiv | CpuiIntRem => self.promoted_input_cast(cx, op, slot, cast, UNSIGNED_EXTENSION),
            CpuiIntSdiv | CpuiIntSrem => self.promoted_input_cast(cx, op, slot, cast, SIGNED_EXTENSION),
            CpuiFloatInt2float => {
                if Self::absorb_zext(cx, op)?.is_some() {
                    return Ok(None); // No cast if we are absorbing an INT_ZEXT
                }
                let vn = cx.input(op, slot)?;
                let reqtype = self.get_input_local(cx, op, slot)?;
                let curtype = cx.high_type_read_facing(vn, op)?;
                let mut care_uint_int = true;
                let v = cx.vn(vn);
                if v.size() <= 8 {
                    let mut val = v.nz_mask();
                    val >>= 8 * v.size() - 1;
                    care_uint_int = (val & 1) != 0; // If the high-bit is not set, we don't care
                }
                Ok(cast.cast_standard(cx.types(), reqtype, curtype, care_uint_int, true))
            }
            CpuiPiece | CpuiSubpiece | CpuiSegmentop | CpuiCpoolref | CpuiNew | CpuiInsert
            | CpuiZpull | CpuiSpull => Ok(None), // Never need a cast
            CpuiPtradd => {
                if slot == 0 {
                    // The operation expects the type of the VARNODE not the (possibly different)
                    // type of the HIGH
                    let vn0 = cx.input(op, 0)?;
                    let reqtype = cx.type_read_facing(vn0, op)?;
                    let curtype = cx.high_type_read_facing(vn0, op)?;
                    let Some(reqbase) = Self::ptr_to(cx, reqtype) else { return Ok(Some(reqtype)) };
                    let Some(curbase) = Self::ptr_to(cx, curtype) else { return Ok(Some(reqtype)) };
                    // Go down exactly one level
                    if cx.types().get(reqbase).align_size() == cx.types().get(curbase).align_size() {
                        return Ok(None);
                    }
                    return Ok(Some(reqtype));
                }
                self.base_input_cast(cx, op, slot, cast)
            }
            CpuiPtrsub => {
                if slot == 0 {
                    return self.ptrsub_slot0_cast(cx, op);
                }
                self.base_input_cast(cx, op, slot, cast)
            }
            _ => self.base_input_cast(cx, op, slot, cast),
        }
    }

    /// The pointed-to type if `ty` is a pointer.
    fn ptr_to<C: TypeOpContext + ?Sized>(cx: &C, ty: TypeId) -> Option<TypeId> {
        let dt = cx.types().get(ty);
        if dt.metatype() != Metatype::Ptr {
            return None;
        }
        dt.as_pointer().map(|p| p.ptrto)
    }

    /// The `getInputCast` of the integer division, remainder and right shifts: no cast if integer
    /// promotion extends the input in the way the operation expects (`expected` is the extension
    /// that must be absent for the cast to be skipped).
    fn promoted_input_cast<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
        cast: &CastStrategy,
        expected: i32,
    ) -> CoreResult<Option<TypeId>> {
        let vn = cx.input(op, slot)?;
        let reqtype = self.get_input_local(cx, op, slot)?;
        let curtype = cx.high_type_read_facing(vn, op)?;
        let promo = cast.int_promotion_type(cx, vn)?.bits();
        if promo != NO_PROMOTION && (promo & expected) == 0 {
            return Ok(Some(reqtype));
        }
        Ok(cast.cast_standard(cx.types(), reqtype, curtype, true, true))
    }

    /// `TypeOpPtrsub::getInputCast` for slot 0.
    fn ptrsub_slot0_cast<C: TypeOpContext + ?Sized>(&self, cx: &mut C, op: OpId) -> CoreResult<Option<TypeId>> {
        // The operation expects the type of the VARNODE not the (possibly different) type of the HIGH
        let vn0 = cx.input(op, 0)?;
        let reqtype = cx.type_read_facing(vn0, op)?;
        let curtype = cx.high_type_read_facing(vn0, op)?;
        if curtype == reqtype {
            return Ok(None);
        }
        let Some(mut reqbase) = Self::ptr_to(cx, reqtype) else { return Ok(Some(reqtype)) };
        let Some(mut curbase) = Self::ptr_to(cx, curtype) else { return Ok(Some(reqtype)) }; // Go down one level
        let types = cx.types();
        if types.get(curbase).metatype() == Metatype::Array
            && types.get(reqbase).metatype() == Metatype::Array
        {
            curbase = types.get(curbase).as_array().map_or(curbase, |a| a.arrayof);
            reqbase = types.get(reqbase).as_array().map_or(reqbase, |a| a.arrayof);
        }
        while let Some(td) = types.get(reqbase).typedef() {
            reqbase = td;
        }
        while let Some(td) = types.get(curbase).typedef() {
            curbase = td;
        }
        if curbase == reqbase {
            return Ok(None);
        }
        Ok(Some(reqtype))
    }

    /// `TypeOpLoad::getInputCast`.
    fn load_input_cast<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
        cast: &CastStrategy,
    ) -> CoreResult<Option<TypeId>> {
        if slot != 1 {
            return Ok(None);
        }
        let out = cx.output(op)?;
        let mut reqtype = cx.high_type_def_facing(out)?; // Cast load pointer to match output
        let invn = cx.input(op, 1)?;
        let mut curtype = cx.high_type_read_facing(invn, op)?;
        let spc = cx.vn(cx.input(op, 0)?).space_from_const();
        let ws = cx.word_size(spc);
        let insize = cx.vn(invn).size();
        // Its possible that the input type is not a pointer to the output type (or even a pointer)
        // due to cycle trimming in the type propagation algorithms
        match Self::ptr_to(cx, curtype) {
            Some(p) => curtype = p,
            None => return cx.types_mut().get_type_pointer(insize, reqtype, ws).map(Some),
        }
        if curtype != reqtype && cx.types().get(curtype).size() == cx.types().get(reqtype).size() {
            // If we have a non-standard in = ptr a out = b (a!=b) we may want to postpone casting
            // BEFORE the load in favor of casting AFTER the load
            let curmeta = cx.types().get(curtype).metatype();
            if !matches!(
                curmeta,
                Metatype::Struct | Metatype::Array | Metatype::Spacebase | Metatype::Union
            ) {
                // if the input is a pointer to a primitive type
                let v = cx.vn(invn);
                let def_is_cast = v
                    .def()
                    .is_some_and(|d| cx.op(d).code() == OpCode::CpuiCast);
                if !v.is_implied() || !v.is_written() || !def_is_cast {
                    return Ok(None); // Postpone cast to output
                }
                // If we reach here, the input is a CAST to the wrong type. We fallthru (returning
                // the proper input case) so that the bad cast can either be adjusted or we recast
            }
        }
        let Some(req) = cast.cast_standard(cx.types(), reqtype, curtype, false, true) else {
            return Ok(None);
        };
        reqtype = req;
        cx.types_mut().get_type_pointer(insize, reqtype, ws).map(Some)
    }

    /// `TypeOpStore::getInputCast`.
    fn store_input_cast<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
        cast: &CastStrategy,
    ) -> CoreResult<Option<TypeId>> {
        if slot == 0 {
            return Ok(None);
        }
        if cx.op(op).does_special_printing() {
            return Ok(None);
        }
        let pointer_vn = cx.input(op, 1)?;
        let pointer_type = cx.high_type_read_facing(pointer_vn, op)?;
        let mut pointed_to_type = pointer_type;
        let value_vn = cx.input(op, 2)?;
        let value_type = cx.high_type_read_facing(value_vn, op)?;
        let spc = cx.vn(cx.input(op, 0)?).space_from_const();
        let ws = cx.word_size(spc);
        let dest_size = match Self::ptr_to(cx, pointer_type) {
            Some(p) => {
                pointed_to_type = p;
                cx.types().get(p).size()
            }
            None => -1,
        };
        let pointer_size = cx.vn(pointer_vn).size();
        if dest_size != cx.types().get(value_type).size() {
            if slot == 1 {
                return cx.types_mut().get_type_pointer(pointer_size, value_type, ws).map(Some);
            }
            return Ok(None);
        }
        if slot == 1 {
            let pv = cx.vn(pointer_vn);
            if let Some(def) = pv.def().filter(|_| pv.is_written()) {
                if cx.op(def).code() == OpCode::CpuiCast
                    && pv.is_implied()
                    && pv.lone_descend() == Some(op)
                {
                    // CAST is already in place, test if it is casting to the right type
                    let new_type =
                        cx.types_mut().get_type_pointer(pointer_size, value_type, ws)?;
                    if pointer_type != new_type {
                        return Ok(Some(new_type));
                    }
                }
            }
            return Ok(None);
        }
        // If we reach here, cast the value, not the pointer
        Ok(cast.cast_standard(cx.types(), pointed_to_type, value_type, false, true))
    }
}
