//! The operations of `cast.cc` that read the p-code IR: integer promotion, extension casts and
//! the "mark as explicitly unsigned/long" decisions. `types::cast` holds the part that depends only
//! on data-types.
//!
//! These are the same for `CastStrategyC` and `CastStrategyJava` (the Java subclass overrides only
//! `castStandard` and `isZextCast`).

use crate::decompiler::core::address::{mostsigbit_set, signbit_negative, uintb_negate};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::types::{CastStrategy, IntPromotionCode, Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::context::TypeOpContext;
use super::type_op::TypeOpTable;

const NO_PROMOTION: i32 = IntPromotionCode::NoPromotion.bits();
const UNKNOWN_PROMOTION: i32 = IntPromotionCode::UnknownPromotion.bits();
const UNSIGNED_EXTENSION: i32 = IntPromotionCode::UnsignedExtension.bits();
const SIGNED_EXTENSION: i32 = IntPromotionCode::SignedExtension.bits();

/// Is `meta` one that an integer constant of unspecified sign is compatible with
/// (`TYPE_UINT`, `TYPE_UNKNOWN`, `TYPE_PARTIALSTRUCT`, `TYPE_PARTIALUNION`)?
fn is_unsigned_like(meta: Metatype) -> bool {
    matches!(
        meta,
        Metatype::Uint | Metatype::Unknown | Metatype::PartialStruct | Metatype::PartialUnion
    )
}

impl CastStrategy {
    /// Mark the constant in input `slot` of `op` to print as an explicitly unsigned value if the
    /// operation inherits its sign from its inputs and nothing else will force it
    /// (`markExplicitUnsigned`). Returns `true` if the varnode was marked.
    ///
    /// # Errors
    /// The slot is empty or the op has no op-code information.
    pub fn mark_explicit_unsigned<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        table: &TypeOpTable,
        op: OpId,
        slot: usize,
    ) -> CoreResult<bool> {
        let opcode = table.of(cx, op)?;
        if !opcode.inherits_sign() {
            return Ok(false);
        }
        let inherits_first_param_only = opcode.inherits_sign_first_param_only();
        if slot == 1 && inherits_first_param_only {
            return Ok(false);
        }
        let vn = cx.input(op, slot)?;
        if !cx.vn(vn).is_constant() {
            return Ok(false);
        }
        let dt = cx.high_type_read_facing(vn, op)?;
        let d = cx.types().get(dt);
        if !is_unsigned_like(d.metatype()) {
            return Ok(false);
        }
        if d.is_char_print() {
            return Ok(false);
        }
        if d.is_enum_type() {
            return Ok(false);
        }
        if cx.op(op).num_input() == 2 && !inherits_first_param_only {
            let firstvn = cx.input(op, 1 - slot)?;
            let firsttype = cx.high_type_read_facing(firstvn, op)?;
            let meta = cx.types().get(firsttype).metatype();
            if is_unsigned_like(meta) {
                return Ok(false); // Other side of the operation will force the unsigned
            }
        }
        // Check if type is going to get forced anyway
        if let Some(outvn) = cx.op(op).output() {
            if cx.vn(outvn).is_explicit() {
                return Ok(false);
            }
            if let Some(lone) = cx.vn(outvn).lone_descend() {
                if !table.of(cx, lone)?.inherits_sign() {
                    return Ok(false);
                }
            }
        }
        cx.vbank_mut()[vn].set_unsigned_print();
        Ok(true)
    }

    /// Mark the constant in input 0 of the shift `op` to print as a `long` if it is too big to be
    /// an `int` but its data-type would not make it one (`markExplicitLongSize`). Returns `true`
    /// if the varnode was marked.
    ///
    /// # Errors
    /// The slot is empty or the op has no op-code information.
    pub fn mark_explicit_long_size<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        table: &TypeOpTable,
        op: OpId,
        slot: usize,
    ) -> CoreResult<bool> {
        if !table.of(cx, op)?.is_shift_op() {
            return Ok(false);
        }
        if slot != 0 {
            return Ok(false);
        }
        let vn = cx.input(op, slot)?;
        if !cx.vn(vn).is_constant() {
            return Ok(false);
        }
        if cx.vn(vn).size() <= self.promote_size() {
            return Ok(false);
        }
        let dt = cx.high_type(vn)?;
        let meta = cx.types().get(dt).metatype();
        if meta != Metatype::Uint && meta != Metatype::Int && !is_unsigned_like(meta) {
            return Ok(false);
        }
        let size = cx.vn(vn).size();
        let mut off = cx.vn(vn).offset();
        if meta == Metatype::Int && signbit_negative(off, size) {
            off = uintb_negate(off, size);
            let bit = mostsigbit_set(off);
            if bit >= self.promote_size() * 8 - 1 {
                return Ok(false);
            }
        } else {
            let bit = mostsigbit_set(off);
            if bit >= self.promote_size() * 8 {
                return Ok(false); // If integer is big enough, it naturally becomes a long
            }
        }
        cx.vbank_mut()[vn].set_long_print();
        Ok(true)
    }

    /// Does the comparison `op` need a cast on input `slot` because of integer promotion
    /// (`checkIntPromotionForCompare`)?
    ///
    /// # Errors
    /// An input is empty.
    pub fn check_int_promotion_for_compare<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
    ) -> CoreResult<bool> {
        let vn = cx.input(op, slot)?;
        let exttype1 = self.int_promotion_type(cx, vn)?.bits();
        if exttype1 == NO_PROMOTION {
            return Ok(false);
        }
        if exttype1 == UNKNOWN_PROMOTION {
            return Ok(true); // If there is promotion and we don't know type, we need a cast
        }
        let other = cx.input(op, 1 - slot)?;
        let exttype2 = self.int_promotion_type(cx, other)?.bits();
        if (exttype1 & exttype2) != 0 {
            // If both sides share a common extension, then these bits aren't determining factor
            return Ok(false);
        }
        if exttype2 == NO_PROMOTION {
            // other side would not have integer promotion, but our side is forcing it but both
            // sides get extended in the same way
            return Ok(false);
        }
        Ok(true)
    }

    /// Does the explicit extension `op` (`INT_ZEXT`/`INT_SEXT`) need a cast on its input because of
    /// integer promotion (`checkIntPromotionForExtension`)?
    ///
    /// # Errors
    /// The input is empty.
    pub fn check_int_promotion_for_extension<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
    ) -> CoreResult<bool> {
        let vn = cx.input(op, 0)?;
        let exttype = self.int_promotion_type(cx, vn)?.bits();
        if exttype == NO_PROMOTION {
            return Ok(false);
        }
        if exttype == UNKNOWN_PROMOTION {
            return Ok(true); // If there is an extension and we don't know type, we need a cast
        }
        // Test if the promotion extension matches the explicit extension
        let code = cx.op(op).code();
        if (exttype & UNSIGNED_EXTENSION) != 0 && code == OpCode::CpuiIntZext {
            return Ok(false);
        }
        if (exttype & SIGNED_EXTENSION) != 0 && code == OpCode::CpuiIntSext {
            return Ok(false);
        }
        Ok(true) // Otherwise we need a cast before we extend
    }

    /// The kind of extension that `vn`, as read by `op`, can naturally be viewed as having
    /// (`localExtensionType`): the answer from the varnode and its immediate defining op only.
    ///
    /// # Errors
    /// A needed input is empty.
    pub fn local_extension_type<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        vn: VarnodeId,
        op: Option<OpId>,
    ) -> CoreResult<IntPromotionCode> {
        let ty = match op {
            Some(op) => cx.high_type_read_facing(vn, op)?,
            None => cx.high_type(vn)?,
        };
        let meta = cx.types().get(ty).metatype();
        let natural = if matches!(
            meta,
            Metatype::Uint
                | Metatype::Bool
                | Metatype::Unknown
                | Metatype::PartialStruct
                | Metatype::PartialUnion
        ) {
            UNSIGNED_EXTENSION
        } else if meta == Metatype::Int {
            SIGNED_EXTENSION
        } else {
            return Ok(IntPromotionCode::UnknownPromotion);
        };
        let v = cx.vn(vn);
        if v.is_constant() {
            if !signbit_negative(v.offset(), v.size()) {
                // If the high-bit is zero, it can be viewed as either extension
                return Ok(IntPromotionCode::EitherExtension);
            }
            return Ok(IntPromotionCode::from_bits(natural));
        }
        if v.is_explicit() {
            return Ok(IntPromotionCode::from_bits(natural));
        }
        if !v.is_written() {
            return Ok(IntPromotionCode::UnknownPromotion);
        }
        let Some(def) = v.def() else { return Ok(IntPromotionCode::UnknownPromotion) };
        let def_op = cx.op(def);
        if def_op.is_bool_output() {
            return Ok(IntPromotionCode::EitherExtension);
        }
        let opc = def_op.code();
        if opc == OpCode::CpuiCast || opc == OpCode::CpuiLoad || def_op.is_call() {
            return Ok(IntPromotionCode::from_bits(natural));
        }
        if opc == OpCode::CpuiIntAnd {
            // This is kind of recursing
            let tmpvn = cx.vn(cx.input(def, 1)?);
            if tmpvn.is_constant() {
                if !signbit_negative(tmpvn.offset(), tmpvn.size()) {
                    return Ok(IntPromotionCode::EitherExtension);
                }
                return Ok(IntPromotionCode::from_bits(natural));
            }
        }
        Ok(IntPromotionCode::UnknownPromotion)
    }

    /// The integer promotion that `vn` is subject to when it is read as an operand
    /// (`intPromotionType`): [`IntPromotionCode::NoPromotion`] if it is at least as big as `int` or
    /// an explicit variable, otherwise the extension its value is known to have.
    ///
    /// # Errors
    /// A needed input is empty.
    pub fn int_promotion_type<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        vn: VarnodeId,
    ) -> CoreResult<IntPromotionCode> {
        let v = cx.vn(vn);
        if v.size() >= self.promote_size() {
            return Ok(IntPromotionCode::NoPromotion);
        }
        if v.is_constant() {
            let lone = v.lone_descend();
            return self.local_extension_type(cx, vn, lone);
        }
        if v.is_explicit() {
            return Ok(IntPromotionCode::NoPromotion);
        }
        if !v.is_written() {
            return Ok(IntPromotionCode::UnknownPromotion);
        }
        let Some(op) = v.def() else { return Ok(IntPromotionCode::UnknownPromotion) };
        let local = |s: &CastStrategy, cx: &mut C, slot: usize| -> CoreResult<i32> {
            let othervn = cx.input(op, slot)?;
            Ok(s.local_extension_type(cx, othervn, Some(op))?.bits())
        };
        use OpCode::*;
        match cx.op(op).code() {
            CpuiIntAnd => {
                if local(self, cx, 1)? & UNSIGNED_EXTENSION != 0 {
                    return Ok(IntPromotionCode::UnsignedExtension);
                }
                if local(self, cx, 0)? & UNSIGNED_EXTENSION != 0 {
                    // If either side has zero extension, result has zero extension
                    return Ok(IntPromotionCode::UnsignedExtension);
                }
            }
            CpuiIntRight => {
                let val = local(self, cx, 0)?;
                if val & UNSIGNED_EXTENSION != 0 {
                    // If the input provably zero extends then the result is a zero extension (plus
                    // possibly a sign extension)
                    return Ok(IntPromotionCode::from_bits(val));
                }
            }
            CpuiIntSright => {
                let val = local(self, cx, 0)?;
                if val & SIGNED_EXTENSION != 0 {
                    // If input can be construed as a sign-extension then the result is a sign
                    // extension (plus possibly a zero extension)
                    return Ok(IntPromotionCode::from_bits(val));
                }
            }
            CpuiIntXor | CpuiIntOr | CpuiIntDiv | CpuiIntRem => {
                if local(self, cx, 0)? & UNSIGNED_EXTENSION == 0 {
                    return Ok(IntPromotionCode::UnknownPromotion);
                }
                if local(self, cx, 1)? & UNSIGNED_EXTENSION == 0 {
                    return Ok(IntPromotionCode::UnknownPromotion);
                }
                // If both sides have zero extension, result has zero extension
                return Ok(IntPromotionCode::UnsignedExtension);
            }
            CpuiIntSdiv | CpuiIntSrem => {
                if local(self, cx, 0)? & SIGNED_EXTENSION == 0 {
                    return Ok(IntPromotionCode::UnknownPromotion);
                }
                if local(self, cx, 1)? & SIGNED_EXTENSION == 0 {
                    return Ok(IntPromotionCode::UnknownPromotion);
                }
                // If both sides have sign extension, result has sign extension
                return Ok(IntPromotionCode::SignedExtension);
            }
            CpuiIntNegate | CpuiInt2comp => {
                if local(self, cx, 0)? & SIGNED_EXTENSION != 0 {
                    return Ok(IntPromotionCode::SignedExtension);
                }
            }
            CpuiIntAdd | CpuiIntSub | CpuiIntLeft | CpuiIntMult => {}
            _ => return Ok(IntPromotionCode::NoPromotion), // No integer promotion at all
        }
        Ok(IntPromotionCode::UnknownPromotion)
    }

    /// Is the extension `op` (an `INT_ZEXT`/`INT_SEXT`) read by `read_op` implied by integer
    /// promotion, so no explicit cast is needed (`isExtensionCastImplied`)?
    ///
    /// # Errors
    /// A needed input or output is missing.
    pub fn is_extension_cast_implied<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        read_op: Option<OpId>,
    ) -> CoreResult<bool> {
        let out_vn = cx.output(op)?;
        if cx.vn(out_vn).is_explicit() {
            return Ok(false);
        }
        let Some(read_op) = read_op else { return Ok(false) };
        let ty = cx.high_type_read_facing(out_vn, read_op)?;
        let metatype = cx.types().get(ty).metatype();
        use OpCode::*;
        match cx.op(read_op).code() {
            CpuiPtradd => {}
            CpuiIntAdd | CpuiIntSub | CpuiIntMult | CpuiIntDiv | CpuiIntAnd | CpuiIntOr
            | CpuiIntXor | CpuiIntEqual | CpuiIntNotequal | CpuiIntLess | CpuiIntLessequal
            | CpuiIntSless | CpuiIntSlessequal => {
                let slot = cx.op(read_op).get_slot(out_vn).unwrap_or(0);
                let other_vn = cx.input(read_op, 1 - slot)?;
                // Check if the expression involves an explicit variable of the right integer type
                let o = cx.vn(other_vn);
                if o.is_constant() {
                    // Integer tokens do not naturally indicate their size, and integers that are
                    // bigger than the promotion size are NOT naturally extended. So if the integer
                    // is bigger than the promotion size, the extension cast on the other side must
                    // be explicit
                    if o.size() > self.promote_size() {
                        return Ok(false);
                    }
                } else if !o.is_explicit() {
                    return Ok(false);
                }
                let othertype = cx.high_type_read_facing(other_vn, read_op)?;
                if cx.types().get(othertype).metatype() != metatype {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
        Ok(true) // Everything is integer promotion
    }

    /// The data-type an arithmetic op's output takes when it follows the usual typing rules
    /// (`arithmeticOutputStandard`): the most specific of the (boolean-as-integer) input types.
    ///
    /// # Errors
    /// An input is empty.
    pub fn arithmetic_output_standard<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
    ) -> CoreResult<TypeId> {
        let vn0 = cx.input(op, 0)?;
        let mut res1 = cx.high_type_read_facing(vn0, op)?;
        let d = cx.types().get(res1);
        if d.metatype() == Metatype::Bool {
            // Treat boolean as if it is cast to an integer
            let size = d.size();
            res1 = cx.types_mut().get_base(size, Metatype::Int)?;
        }
        for i in 1..cx.op(op).num_input() {
            let vn = cx.input(op, i)?;
            let res2 = cx.high_type_read_facing(vn, op)?;
            if cx.types().get(res2).metatype() == Metatype::Bool {
                continue;
            }
            if 0 > cx.types().type_order(res2, res1) {
                res1 = res2;
            }
        }
        Ok(res1)
    }
}
