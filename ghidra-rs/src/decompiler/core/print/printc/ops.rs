//! The printing of each p-code op (`PrintC::opXxx`, `opFunc`, `opTypeCast`, `opHiddenFunc`) and the
//! op-code dispatch (`TypeOp::push`).

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{call_spec_from_fspec_offset, CallSpecId};
use crate::decompiler::core::funcdata::FuncOpContext;
use crate::decompiler::core::ir::op_flags::op_flags as of;
use crate::decompiler::core::ir::{find_resolve, find_truncation, OpId, UnionContext, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::types::{DatatypeKind, Metatype, TypeField, TypeFactory, TypeId};
use crate::decompiler::core::typeop::{CPoolTag, TypeOp, TypeOpContext};
use crate::decompiler::core::userop::userop_flags;
use crate::decompiler::opcodes::op_code::OpCode;

use crate::decompiler::core::print::emit::{Emit, SyntaxHighlight};
use crate::decompiler::core::print::language::{modifiers, Atom, AtomType};

use super::tokens::*;
use super::PrintC;

/// The field `idx` of a structure or union data-type, following a partial union to the union it
/// is part of.
pub(super) fn field_of(types: &TypeFactory, ty: TypeId, idx: usize) -> Option<TypeField> {
    let dt = types.get(ty);
    match dt.kind() {
        DatatypeKind::Struct(s) => s.fields.get(idx).cloned(),
        DatatypeKind::Union(u) => u.fields.get(idx).cloned(),
        DatatypeKind::PartialUnion(p) => field_of(types, p.container, idx),
        _ => None,
    }
}

/// `Varnode::getTypeDefFacing`: the varnode's data-type, resolved at its definition if a union.
pub(super) fn type_def_facing(cx: &mut FuncOpContext<'_, '_, '_>, vn: VarnodeId) -> CoreResult<TypeId> {
    let ty = cx.vn(vn).ty();
    if !cx.types().get(ty).needs_resolution() {
        return Ok(ty);
    }
    match cx.vn(vn).def() {
        Some(def) => find_resolve(&*cx, ty, def, -1),
        None => Ok(ty),
    }
}

/// `TypeOpSubpiece::computeByteOffsetForComposite`.
fn subpiece_byte_offset(cx: &FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<i32> {
    let out_size = cx.vn(cx.output(op)?).size();
    let lsb = cx.vn(cx.input(op, 1)?).offset() as i32;
    let vn = cx.vn(cx.input(op, 0)?);
    Ok(if cx.spaces().space(vn.space()).is_big_endian() { vn.size() - out_size - lsb } else { lsb })
}

/// `isValueFlexible`: is the varnode an implied `PTRSUB` or `PTRADD` (possibly through a `COPY`)?
fn is_value_flexible(cx: &FuncOpContext<'_, '_, '_>, vn: VarnodeId) -> bool {
    let v = cx.vn(vn);
    if v.is_implied() && v.is_written() {
        let Some(def) = v.def() else { return false };
        let mut opc = cx.op(def).code();
        if opc == OpCode::CpuiCopy {
            let Some(invn) = cx.op(def).input(0) else { return false };
            let inv = cx.vn(invn);
            if !inv.is_implied() || !inv.is_written() {
                return false;
            }
            let Some(d2) = inv.def() else { return false };
            opc = cx.op(d2).code();
        }
        return opc == OpCode::CpuiPtrsub || opc == OpCode::CpuiPtradd;
    }
    false
}

impl PrintC {
    /// Push the op `op` with the printing method of its op-code, as read by `read_op`
    /// (`TypeOp::push`).
    ///
    /// # Errors
    /// The op cannot be printed.
    pub fn push_op_code(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        op: OpId,
        read_op: Option<OpId>,
    ) -> CoreResult<()> {
        use OpCode::*;
        match cx.op(op).code() {
            CpuiCopy => self.op_copy(cx, op),
            CpuiLoad => self.op_load(cx, op),
            CpuiStore => self.op_store(cx, op),
            CpuiBranch => self.op_branch(cx, op),
            CpuiCbranch => self.op_cbranch(cx, op),
            CpuiBranchind => self.op_branchind(cx, op),
            CpuiCall => self.op_call(cx, op),
            CpuiCallind => self.op_callind(cx, op),
            CpuiCallother => self.op_callother(cx, op),
            CpuiReturn => self.op_return(cx, op),
            CpuiIntEqual => self.op_binary(cx, &EQUAL, op),
            CpuiIntNotequal => self.op_binary(cx, &NOT_EQUAL, op),
            CpuiIntSless | CpuiIntLess => self.op_binary(cx, &LESS_THAN, op),
            CpuiIntSlessequal | CpuiIntLessequal => self.op_binary(cx, &LESS_EQUAL, op),
            CpuiIntZext => self.op_int_zext(cx, op, read_op),
            CpuiIntSext => self.op_int_sext(cx, op, read_op),
            CpuiIntAdd => self.op_binary(cx, &BINARY_PLUS, op),
            CpuiIntSub => self.op_binary(cx, &BINARY_MINUS, op),
            CpuiIntCarry | CpuiIntScarry | CpuiIntSborrow => self.op_func(cx, op),
            CpuiInt2comp => self.op_unary(cx, &UNARY_MINUS, op),
            CpuiIntNegate => self.op_unary(cx, &BITWISE_NOT, op),
            CpuiIntXor => self.op_binary(cx, &BITWISE_XOR, op),
            CpuiIntAnd => self.op_binary(cx, &BITWISE_AND, op),
            CpuiIntOr => self.op_binary(cx, &BITWISE_OR, op),
            CpuiIntLeft => self.op_binary(cx, &SHIFT_LEFT, op),
            CpuiIntRight => self.op_binary(cx, &SHIFT_RIGHT, op),
            CpuiIntSright => self.op_binary(cx, &SHIFT_SRIGHT, op),
            CpuiIntMult => self.op_binary(cx, &MULTIPLY, op),
            CpuiIntDiv | CpuiIntSdiv => self.op_binary(cx, &DIVIDE, op),
            CpuiIntRem | CpuiIntSrem => self.op_binary(cx, &MODULO, op),
            CpuiBoolNegate => self.op_bool_negate(cx, op),
            CpuiBoolXor => self.op_binary(cx, &BOOLEAN_XOR, op),
            CpuiBoolAnd => self.op_binary(cx, &BOOLEAN_AND, op),
            CpuiBoolOr => self.op_binary(cx, &BOOLEAN_OR, op),
            CpuiFloatEqual => self.op_binary(cx, &EQUAL, op),
            CpuiFloatNotequal => self.op_binary(cx, &NOT_EQUAL, op),
            CpuiFloatLess => self.op_binary(cx, &LESS_THAN, op),
            CpuiFloatLessequal => self.op_binary(cx, &LESS_EQUAL, op),
            CpuiFloatNan => self.op_func(cx, op),
            CpuiFloatAdd => self.op_binary(cx, &BINARY_PLUS, op),
            CpuiFloatDiv => self.op_binary(cx, &DIVIDE, op),
            CpuiFloatMult => self.op_binary(cx, &MULTIPLY, op),
            CpuiFloatSub => self.op_binary(cx, &BINARY_MINUS, op),
            CpuiFloatNeg => self.op_unary(cx, &UNARY_MINUS, op),
            CpuiFloatAbs | CpuiFloatSqrt => self.op_func(cx, op),
            CpuiFloatInt2float => self.op_float_int2float(cx, op),
            CpuiFloatFloat2float | CpuiFloatTrunc => self.op_type_cast(cx, op),
            CpuiFloatCeil | CpuiFloatFloor | CpuiFloatRound => self.op_func(cx, op),
            CpuiMultiequal | CpuiIndirect => Ok(()),
            CpuiPiece => self.op_func(cx, op),
            CpuiSubpiece => self.op_subpiece(cx, op),
            CpuiCast => self.op_type_cast(cx, op),
            CpuiPtradd => self.op_ptradd(cx, op),
            CpuiPtrsub => self.op_ptrsub(cx, op),
            CpuiSegmentop => self.op_segment_op(cx, op),
            CpuiCpoolref => self.op_cpool_ref_op(cx, op),
            CpuiNew => self.op_new_op(cx, op),
            CpuiInsert => self.op_func(cx, op),
            CpuiZpull | CpuiSpull => self.op_pull_op(cx, op),
            CpuiPopcount | CpuiLzcount => self.op_func(cx, op),
            other => Err(CoreError::low(format!("No printing method for op-code {other:?}"))),
        }
    }

    /// Push a functional expression: the name of the operator is the name of the function and the
    /// inputs are the comma separated parameters (`opFunc`).
    pub(crate) fn op_func(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        self.push_op(cx, &FUNCTION_CALL, Some(op))?;
        // Using function syntax but don't markup the name as a normal function call
        let nm = self.ops_name(cx, op)?;
        let oref = Self::op_ref(cx, Some(op));
        self.push_atom(cx, Atom::with_op(&nm, AtomType::OpToken, SyntaxHighlight::NoColor, oref))?;
        let n = cx.op(op).num_input();
        if n > 0 {
            for _ in 0..n - 1 {
                self.push_op(cx, &COMMA, Some(op))?;
            }
            // implied vn's pushed on in reverse order for efficiency
            for i in (0..n).rev() {
                let vn = cx.input(op, i)?;
                let m = self.mods();
                self.push_vn(vn, Some(op), m);
            }
        } else {
            // Push empty token for void
            self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
        }
        Ok(())
    }

    /// The operator name of the op's op-code (`getOperatorName`).
    pub(crate) fn ops_name(&self, cx: &FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<String> {
        let opc = cx.op(op).code();
        let info: &TypeOp = self
            .ops
            .get(opc)
            .ok_or_else(|| CoreError::low(format!("No op-code information for {opc:?}")))?;
        info.get_operator_name(cx, op)
    }

    /// Push the op using type-cast syntax: the data-type cast to is that of the output variable
    /// (`opTypeCast`).
    pub(crate) fn op_type_cast(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let out = cx.output(op)?;
        let dt = cx.high_type_def_facing(out)?;
        if cx.types().get(dt).is_pointer_to_array() && self.check_address_of_cast(cx, op)? {
            let in0 = cx.input(op, 0)?;
            self.push_op(cx, &ADDRESSOF, Some(op))?;
            let m = self.mods();
            self.push_vn(in0, Some(op), m);
            return Ok(());
        }
        if !self.option_nocasts {
            self.push_op(cx, &TYPECAST, Some(op))?;
            self.push_type(cx, dt)?;
        }
        let in0 = cx.input(op, 0)?;
        let m = self.mods();
        self.push_vn(in0, Some(op), m);
        Ok(())
    }

    /// Push the op as a hidden token: its input is printed without adornment, but the token makes
    /// sure an inner expression of the same associative operator is parenthesised
    /// (`opHiddenFunc`).
    pub(crate) fn op_hidden_func(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let in0 = cx.input(op, 0)?;
        self.push_op(cx, &HIDDEN, Some(op))?;
        let m = self.mods();
        self.push_vn(in0, Some(op), m);
        Ok(())
    }

    /// Determine whether a `LOAD`/`STORE` expression can use array (or field member) syntax or
    /// needs the `*` operator (`checkArrayDeref`).
    pub(crate) fn check_array_deref(&self, cx: &FuncOpContext<'_, '_, '_>, vn: VarnodeId) -> bool {
        let v = cx.vn(vn);
        if !v.is_implied() || !v.is_written() {
            return false;
        }
        let Some(mut op) = v.def() else { return false };
        if cx.op(op).code() == OpCode::CpuiSegmentop {
            let Some(vn2) = cx.op(op).input(2) else { return false };
            let v2 = cx.vn(vn2);
            if !v2.is_implied() || !v2.is_written() {
                return false;
            }
            let Some(d) = v2.def() else { return false };
            op = d;
        }
        matches!(cx.op(op).code(), OpCode::CpuiPtrsub | OpCode::CpuiPtradd)
    }

    /// Does a `ZPULL`/`SPULL`/`INSERT` use `.` (true) or `->` notation for the bitfield
    /// (`checkBitFieldMember`)?
    pub(crate) fn check_bit_field_member(
        &self,
        cx: &FuncOpContext<'_, '_, '_>,
        vn: VarnodeId,
        byte_offset: i32,
    ) -> bool {
        let mut vn = vn;
        if byte_offset != 0 {
            // Bitfield not at offset 0, a PTRSUB should be present
            let v = cx.vn(vn);
            if !v.is_written() {
                return false;
            }
            let Some(def) = v.def() else { return false };
            if cx.op(def).code() != OpCode::CpuiPtrsub {
                return false;
            }
            let Some(i0) = cx.op(def).input(0) else { return false };
            vn = i0; // Skip this PTRSUB
        }
        self.check_array_deref(cx, vn)
    }

    /// Can the `CAST` be printed as an `&` (`checkAddressOfCast`)? True if the output is a pointer
    /// to an array, the input a pointer to the array's element type, and the input's symbol an
    /// array of that size.
    pub(crate) fn check_address_of_cast(&self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<bool> {
        let out = cx.output(op)?;
        let dt0 = cx.high_type_def_facing(out)?;
        let vnin = cx.input(op, 0)?;
        let dt1 = cx.high_type_read_facing(vnin, op)?;
        let (Some(p0), Some(p1)) = (cx.types().get(dt0).as_pointer(), cx.types().get(dt1).as_pointer()) else {
            return Ok(false);
        };
        if cx.types().get(dt0).metatype() != Metatype::Ptr || cx.types().get(dt1).metatype() != Metatype::Ptr {
            return Ok(false);
        }
        let (mut base0, mut base1) = (p0.ptrto, p1.ptrto);
        if cx.types().get(base0).metatype() != Metatype::Array {
            return Ok(false);
        }
        let array_size = cx.types().get(base0).size();
        base0 = cx.types().get(base0).as_array().map_or(base0, |a| a.arrayof);
        while let Some(t) = cx.types().get(base0).typedef() {
            base0 = t;
        }
        while let Some(t) = cx.types().get(base1).typedef() {
            base1 = t;
        }
        if base0 != base1 {
            return Ok(false);
        }
        let mut symbol_type: Option<TypeId> = None;
        let high = cx.fd.require_high(vnin)?;
        let whole_symbol = cx.vn(vnin).symbol_entry().filter(|_| cx.fd.highs[high].symbol_offset() == -1);
        if let Some(entry) = whole_symbol {
            symbol_type = Some(cx.env.db.symbol(cx.env.db.entry(entry).symbol()).type_id());
        } else if cx.vn(vnin).is_written() {
            if let Some(ptrsub) = cx.vn(vnin).def() {
                if cx.op(ptrsub).code() == OpCode::CpuiPtrsub {
                    let root_in = cx.input(ptrsub, 0)?;
                    let root_type = cx.high_type_read_facing(root_in, ptrsub)?;
                    if cx.types().get(root_type).metatype() == Metatype::Ptr {
                        let root = cx.types().get(root_type).as_pointer().map(|p| p.ptrto);
                        let off = cx.vn(cx.input(ptrsub, 1)?).offset() as i64;
                        if let Some(root) = root {
                            // `getSubType` is virtual: a spacebase answers from the symbol table
                            let sub = if cx.types().get(root).metatype() == Metatype::Spacebase {
                                Some(cx.spacebase_sub_type(root, off)?)
                            } else {
                                cx.types_mut().get_sub_type(root, off)?
                            };
                            match sub {
                                Some((t, o)) => {
                                    if o != 0 {
                                        return Ok(false);
                                    }
                                    symbol_type = Some(t);
                                }
                                None => {
                                    // getSubType leaves the offset unchanged: no symbol type
                                    if off != 0 {
                                        return Ok(false);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let Some(st) = symbol_type else { return Ok(false) };
        let sd = cx.types().get(st);
        Ok(sd.metatype() == Metatype::Array && sd.size() == array_size)
    }

    fn op_copy(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let in0 = cx.input(op, 0)?;
        let m = self.mods();
        self.push_vn(in0, Some(op), m);
        Ok(())
    }

    fn op_load(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let in1 = cx.input(op, 1)?;
        let usearray = self.check_array_deref(cx, in1);
        let mut m = self.mods();
        if usearray && !self.is_set(modifiers::FORCE_POINTER) {
            m |= modifiers::PRINT_LOAD_VALUE;
        } else {
            self.push_op(cx, &DEREFERENCE, Some(op))?;
        }
        self.push_vn(in1, Some(op), m);
        Ok(())
    }

    fn op_store(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        // We assume the STORE is a statement
        let mut m = self.mods();
        self.push_op(cx, &ASSIGNMENT, Some(op))?; // This is an assignment
        let in1 = cx.input(op, 1)?;
        let usearray = self.check_array_deref(cx, in1);
        if usearray && !self.is_set(modifiers::FORCE_POINTER) {
            m |= modifiers::PRINT_STORE_VALUE;
        } else {
            self.push_op(cx, &DEREFERENCE, Some(op))?;
        }
        // implied vn's pushed on in reverse order for efficiency
        let in2 = cx.input(op, 2)?;
        let m0 = self.mods();
        self.push_vn(in2, Some(op), m0);
        self.push_vn(in1, Some(op), m);
        Ok(())
    }

    fn op_branch(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        if self.is_set(modifiers::FLAT) {
            // Assume the BRANCH is a statement
            let oref = Self::op_ref(cx, Some(op));
            self.lang.emit.tag_op(KEYWORD_GOTO, SyntaxHighlight::Keyword, oref);
            self.lang.emit.spaces(1, 0);
            let in0 = cx.input(op, 0)?;
            let m = self.mods();
            self.push_vn(in0, Some(op), m);
        }
        Ok(())
    }

    /// Print the branching condition: `if` for the first condition, `goto` if there is no block
    /// structure (`opCbranch`). It emits directly, so the RPN stack must be clear.
    fn op_cbranch(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let yesif = self.is_set(modifiers::FLAT);
        let yesparen = !self.is_set(modifiers::COMMA_SEPARATE);
        let mut booleanflip = cx.op(op).is_boolean_flip();
        let mut m = self.mods();
        let oref = Self::op_ref(cx, Some(op));
        if yesif {
            // If not printing block structure
            self.lang.emit.tag_op(KEYWORD_IF, SyntaxHighlight::Keyword, oref);
            self.lang.emit.spaces(1, 0);
            if cx.op(op).is_fallthru_true() {
                // and the fallthru is the true branch
                booleanflip = !booleanflip; // print negation of condition
                m |= modifiers::FALSEBRANCH; // and print the false (non-fallthru) branch
            }
        }
        let id = if yesparen {
            self.lang.emit.open_paren(crate::decompiler::core::print::language::OPEN_PAREN, 0)
        } else {
            self.lang.emit.open_group()
        };
        let in1 = cx.input(op, 1)?;
        if booleanflip && self.check_print_negation(cx, in1) {
            m |= modifiers::NEGATETOKEN;
            booleanflip = false;
        }
        if booleanflip {
            self.push_op(cx, &BOOLEAN_NOT, Some(op))?;
        }
        self.push_vn(in1, Some(op), m);
        // Make sure stack is clear before emitting more
        self.recurse(cx)?;
        if yesparen {
            self.lang.emit.close_paren(crate::decompiler::core::print::language::CLOSE_PAREN, id);
        } else {
            self.lang.emit.close_group(id);
        }
        if yesif {
            self.lang.emit.spaces(1, 0);
            self.lang.emit.print(KEYWORD_GOTO, SyntaxHighlight::Keyword);
            self.lang.emit.spaces(1, 0);
            let in0 = cx.input(op, 0)?;
            let m = self.mods();
            self.push_vn(in0, Some(op), m);
        }
        Ok(())
    }

    fn op_branchind(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let oref = Self::op_ref(cx, Some(op));
        self.lang.emit.tag_op(KEYWORD_SWITCH, SyntaxHighlight::Keyword, oref); // Print header for switch
        let id = self.lang.emit.open_paren(crate::decompiler::core::print::language::OPEN_PAREN, 0);
        let in0 = cx.input(op, 0)?;
        let m = self.mods();
        self.push_vn(in0, Some(op), m);
        self.recurse(cx)?;
        self.lang.emit.close_paren(crate::decompiler::core::print::language::CLOSE_PAREN, id);
        Ok(())
    }

    /// The function symbol the callee's name is resolved against (`fc->getFuncdata()->getSymbol()`).
    fn callee_symbol(
        cx: &FuncOpContext<'_, '_, '_>,
        fc: CallSpecId,
    ) -> Option<crate::decompiler::core::database::SymbolId> {
        let spec = cx.fd.call_spec(fc)?;
        spec.funcdata()?;
        let global = cx.env.db.global_scope()?;
        cx.env.db.query_function(global, spec.entry_address())
    }

    fn op_call(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        self.push_op(cx, &FUNCTION_CALL, Some(op))?;
        let callpoint = cx.input(op, 0)?;
        let oref = Self::op_ref(cx, Some(op));
        let is_fspec = {
            let v = cx.vn(callpoint);
            cx.spaces().get_space(v.space()).is_some_and(|s| s.space_type() == SpaceType::Fspec)
        };
        if !is_fspec {
            self.clear();
            return Err(CoreError::low("Missing function callspec"));
        }
        let fc = call_spec_from_fspec_offset(cx.vn(callpoint).offset());
        let (name, entry) = match cx.fd.call_spec(fc) {
            Some(spec) => (spec.name().to_string(), *spec.entry_address()),
            None => {
                self.clear();
                return Err(CoreError::low("Missing function callspec"));
            }
        };
        if name.is_empty() {
            let nm = self.generic_function_name(cx, &entry);
            self.push_atom(cx, Atom::with_vn(&nm, AtomType::FuncToken, SyntaxHighlight::FuncName, oref, None))?;
        } else {
            if let Some(sym) = Self::callee_symbol(cx, fc) {
                self.push_symbol_scope(cx, sym)?;
            }
            self.push_atom(cx, Atom::with_vn(&name, AtomType::FuncToken, SyntaxHighlight::FuncName, oref, None))?;
        }
        // Cannot hide "this" on a direct call until we print the whole thing with the proper C++
        // method invocation format. Otherwise the output gives no indication of what object has a
        // method being called.
        let n = cx.op(op).num_input();
        let count = n as i32 - 1; // Number of parameter expressions printed
        if count > 0 {
            for _ in 0..count - 1 {
                self.push_op(cx, &COMMA, Some(op))?;
            }
            // implied vn's pushed on in reverse order for efficiency
            for i in (1..n).rev() {
                let vn = cx.input(op, i)?;
                let m = self.mods();
                self.push_vn(vn, Some(op), m);
            }
        } else {
            // Push empty token for void
            self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
        }
        Ok(())
    }

    /// The slot of the `this` pointer that the print configuration hides, or -1
    /// (`getHiddenThisSlot`).
    pub(crate) fn hidden_this_slot(&self, cx: &FuncOpContext<'_, '_, '_>, op: OpId, fc: CallSpecId) -> i32 {
        let num_input = cx.op(op).num_input() as i32;
        let Some(spec) = cx.fd.call_spec(fc) else { return -1 };
        let proto = spec.proto();
        if self.is_set(modifiers::HIDE_THISPARAM) && proto.has_this_pointer() {
            let view = cx.env.view();
            let pe = view.params();
            for i in 1..num_input - 1 {
                if let Some(p) = proto.param((i - 1) as usize, &view) {
                    if p.is_this_pointer(pe) {
                        return i;
                    }
                }
            }
            if num_input >= 2 {
                if let Some(p) = proto.param((num_input - 2) as usize, &view) {
                    if p.is_this_pointer(pe) {
                        return num_input - 1;
                    }
                }
            }
        }
        -1
    }

    fn op_callind(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        self.push_op(cx, &FUNCTION_CALL, Some(op))?;
        self.push_op(cx, &DEREFERENCE, Some(op))?;
        let fc = cx
            .fd
            .get_call_specs(op, cx.env.arch.spaces())
            .ok_or_else(|| CoreError::low("Missing indirect function callspec"))?;
        let skip = self.hidden_this_slot(cx, op, fc);
        let n = cx.op(op).num_input();
        let count = n as i32 - 1 - i32::from(skip >= 0);
        if count > 1 {
            // Multiple parameters
            let in0 = cx.input(op, 0)?;
            let m = self.mods();
            self.push_vn(in0, Some(op), m);
            for _ in 0..count - 1 {
                self.push_op(cx, &COMMA, Some(op))?;
            }
            // implied vn's pushed on in reverse order for efficiency
            for i in (1..n).rev() {
                if i as i32 == skip {
                    continue;
                }
                let vn = cx.input(op, i)?;
                let m = self.mods();
                self.push_vn(vn, Some(op), m);
            }
        } else if count == 1 {
            // One parameter
            let arg = if skip == 1 { cx.input(op, 2)? } else { cx.input(op, 1)? };
            let m = self.mods();
            self.push_vn(arg, Some(op), m);
            let in0 = cx.input(op, 0)?;
            self.push_vn(in0, Some(op), m);
        } else {
            // A void function
            let in0 = cx.input(op, 0)?;
            let m = self.mods();
            self.push_vn(in0, Some(op), m);
            self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
        }
        Ok(())
    }

    fn op_callother(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let id = cx.vn(cx.input(op, 0)?).offset() as u32;
        let display = cx
            .env
            .arch
            .userops()
            .op(id)
            .ok_or_else(|| CoreError::low("Missing user-defined p-code op"))?
            .display();
        let oref = Self::op_ref(cx, Some(op));
        let n = cx.op(op).num_input();
        if display == 0 {
            // Emit using functional syntax
            let nm = self.ops_name(cx, op)?;
            self.push_op(cx, &FUNCTION_CALL, Some(op))?;
            self.push_atom(cx, Atom::with_op(&nm, AtomType::OpToken, SyntaxHighlight::FuncName, oref))?;
            if n > 1 {
                for _ in 1..n - 1 {
                    self.push_op(cx, &COMMA, Some(op))?;
                }
                // implied vn's pushed on in reverse order for efficiency
                for i in (1..n).rev() {
                    let vn = cx.input(op, i)?;
                    let m = self.mods();
                    self.push_vn(vn, Some(op), m);
                }
            } else {
                // Push empty token for void
                self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
            }
        } else if display == userop_flags::ANNOTATION_ASSIGNMENT {
            self.push_op(cx, &ASSIGNMENT, Some(op))?;
            let (in1, in2) = (cx.input(op, 1)?, cx.input(op, 2)?);
            let m = self.mods();
            self.push_vn(in2, Some(op), m);
            self.push_vn(in1, Some(op), m);
        } else if display == userop_flags::NO_OPERATOR {
            let in1 = cx.input(op, 1)?;
            let m = self.mods();
            self.push_vn(in1, Some(op), m);
        } else if display == userop_flags::DISPLAY_STRING {
            let vn = cx.output(op)?;
            let ct = cx.vn(vn).ty();
            let mut s = String::new();
            let mut printed = false;
            if cx.types().get(ct).metatype() == Metatype::Ptr {
                if let Some(target) = cx.types().get(ct).as_pointer().map(|p| p.ptrto) {
                    let addr = cx.vn(cx.input(op, 1)?).addr();
                    printed = self.print_character_constant(cx, &mut s, &addr, target)?;
                }
            }
            if !printed {
                s.clear();
                s.push_str("\"badstring\"");
            }
            self.push_atom(cx, Atom::with_vn(&s, AtomType::VarToken, SyntaxHighlight::Const, oref, Self::vn_ref(cx, Some(vn))))?;
        }
        Ok(())
    }

    /// Push an op constructing an object (`opConstructor`).
    pub(crate) fn op_constructor(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        op: OpId,
        with_new: bool,
    ) -> CoreResult<()> {
        let mut dt;
        if with_new {
            let newop = cx
                .vn(cx.input(op, 1)?)
                .def()
                .ok_or_else(|| CoreError::low("Constructor has no new op"))?;
            let outvn = cx.output(newop)?;
            self.push_op(cx, &NEW_OP, Some(newop))?;
            let (nref, vref) = (Self::op_ref(cx, Some(newop)), Self::vn_ref(cx, Some(outvn)));
            self.push_atom(cx, Atom::with_vn(KEYWORD_NEW, AtomType::OpToken, SyntaxHighlight::Keyword, nref, vref))?;
            dt = type_def_facing(cx, outvn)?;
        } else {
            let thisvn = cx.input(op, 1)?;
            dt = cx.vn(thisvn).ty();
        }
        if cx.types().get(dt).metatype() == Metatype::Ptr {
            if let Some(t) = cx.types().get(dt).as_pointer().map(|p| p.ptrto) {
                dt = t;
            }
        }
        let nm = cx.types().get(dt).display_name().to_string();
        self.push_op(cx, &FUNCTION_CALL, Some(op))?;
        let oref = Self::op_ref(cx, Some(op));
        self.push_atom(cx, Atom::with_op(&nm, AtomType::OpToken, SyntaxHighlight::FuncName, oref))?;
        // implied vn's pushed on in reverse order for efficiency
        let n = cx.op(op).num_input();
        if n > 3 {
            // Multiple (non-this) parameters
            for _ in 2..n - 1 {
                self.push_op(cx, &COMMA, Some(op))?;
            }
            for i in (2..n).rev() {
                let vn = cx.input(op, i)?;
                let m = self.mods();
                self.push_vn(vn, Some(op), m);
            }
        } else if n == 3 {
            // One parameter
            let vn = cx.input(op, 2)?;
            let m = self.mods();
            self.push_vn(vn, Some(op), m);
        } else {
            // A void function
            self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
        }
        Ok(())
    }

    fn op_return(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let oref = Self::op_ref(cx, Some(op));
        let nm = match cx.op(op).halt_type() {
            of::NORETURN | of::HALT => "halt",
            of::BADINSTRUCTION => "halt_baddata", // CPU executes bad instruction
            of::UNIMPLEMENTED => "halt_unimplemented", // instruction is unimplemented
            of::MISSING => "halt_missing", // Did not analyze this instruction
            _ => {
                // The most common case, plain return
                self.lang.emit.tag_op(KEYWORD_RETURN, SyntaxHighlight::Keyword, oref);
                if cx.op(op).num_input() > 1 {
                    self.lang.emit.spaces(1, 0);
                    let in1 = cx.input(op, 1)?;
                    let m = self.mods();
                    self.push_vn(in1, Some(op), m);
                }
                return Ok(());
            }
        };
        self.push_op(cx, &FUNCTION_CALL, Some(op))?;
        self.push_atom(cx, Atom::with_op(nm, AtomType::OpToken, SyntaxHighlight::FuncName, oref))?;
        self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))
    }

    fn op_int_zext(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        op: OpId,
        read_op: Option<OpId>,
    ) -> CoreResult<()> {
        let (out, in0) = (cx.output(op)?, cx.input(op, 0)?);
        let (o, i) = (cx.high_type_def_facing(out)?, cx.high_type_read_facing(in0, op)?);
        if self.cast.is_zext_cast(cx.types(), o, i) {
            if self.option_hide_exts && self.cast.is_extension_cast_implied(cx, op, read_op)? {
                self.op_hidden_func(cx, op)
            } else {
                self.op_type_cast(cx, op)
            }
        } else {
            self.op_func(cx, op)
        }
    }

    fn op_int_sext(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        op: OpId,
        read_op: Option<OpId>,
    ) -> CoreResult<()> {
        let (out, in0) = (cx.output(op)?, cx.input(op, 0)?);
        let (o, i) = (cx.high_type_def_facing(out)?, cx.high_type_read_facing(in0, op)?);
        if self.cast.is_sext_cast(cx.types(), o, i) {
            if self.option_hide_exts && self.cast.is_extension_cast_implied(cx, op, read_op)? {
                self.op_hidden_func(cx, op)
            } else {
                self.op_type_cast(cx, op)
            }
        } else {
            self.op_func(cx, op)
        }
    }

    /// Print the `BOOL_NEGATE`, checking for the chance to flip the next operator instead
    /// (`opBoolNegate`).
    fn op_bool_negate(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let in0 = cx.input(op, 0)?;
        if self.is_set(modifiers::NEGATETOKEN) {
            // Check if we are negated by a previous BOOL_NEGATE
            self.lang.unset_mod(modifiers::NEGATETOKEN); // If so, mark that negatetoken is consumed
            let m = self.mods();
            self.push_vn(in0, Some(op), m); // Don't print ourselves, but print our input unmodified
        } else if self.check_print_negation(cx, in0) {
            // If the next operator can be flipped
            let m = self.mods() | modifiers::NEGATETOKEN;
            self.push_vn(in0, Some(op), m); // Don't print ourselves, but print a modified input
        } else {
            self.push_op(cx, &BOOLEAN_NOT, Some(op))?; // Otherwise print ourselves
            let m = self.mods();
            self.push_vn(in0, Some(op), m); // And print our input
        }
        Ok(())
    }

    /// Can the varnode's defining operator be printed as its negation (`checkPrintNegation`)?
    pub(crate) fn check_print_negation(&self, cx: &FuncOpContext<'_, '_, '_>, vn: VarnodeId) -> bool {
        let v = cx.vn(vn);
        if !v.is_implied() || !v.is_written() {
            return false;
        }
        let Some(op) = v.def() else { return false };
        cx.op(op).code().op_code_flip() != OpCode::CpuiMax
    }

    fn op_float_int2float(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let zext = TypeOp::absorb_zext(&*cx, op)?;
        let vn0 = match zext {
            Some(z) => cx.input(z, 0)?,
            None => cx.input(op, 0)?,
        };
        let out = cx.output(op)?;
        let dt = cx.high_type_def_facing(out)?;
        if !self.option_nocasts {
            self.push_op(cx, &TYPECAST, Some(op))?;
            self.push_type(cx, dt)?;
        }
        let m = self.mods();
        self.push_vn(vn0, Some(op), m);
        Ok(())
    }

    fn op_subpiece(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        if cx.op(op).does_special_printing() {
            // Special printing means it is a field extraction
            let vn = cx.input(op, 0)?;
            let ct = cx.high_type_read_facing(vn, op)?;
            if cx.types().get(ct).is_piece_structured() {
                let mut byte_off = subpiece_byte_offset(cx, op)?;
                let out = cx.output(op)?;
                let high = cx.fd.require_high(vn)?;
                let sym = cx.fd.high_symbol(&cx.env.view(), high)?;
                if let Some(sym) = sym {
                    if cx.vn(vn).is_explicit() {
                        let sz = cx.vn(out).size();
                        let suboff = cx.fd.highs[high].symbol_offset();
                        if suboff > 0 {
                            byte_off += suboff;
                        }
                        let slot = if cx.types().get(ct).needs_resolution() { 1 } else { 0 }; // Use artificial slot for initial resolution
                        return self.push_partial_symbol(cx, sym, byte_off, sz, Some(out), Some(op), slot, true);
                    }
                }
                let sz = cx.vn(out).size();
                let found = find_truncation(&*cx, ct, byte_off as i64, sz, op, 1)?; // Use artificial slot
                if let Some((idx, 0)) = found {
                    // A formal structure field
                    if let Some(field) = field_of(cx.types(), ct, idx) {
                        self.push_op(cx, &OBJECT_MEMBER, Some(op))?;
                        let m = self.mods();
                        self.push_vn(vn, Some(op), m);
                        let (oref, cref) = (Self::op_ref(cx, Some(op)), Self::type_ref(cx, ct));
                        self.push_atom(
                            cx,
                            Atom::with_field(&field.name, AtomType::FieldToken, SyntaxHighlight::NoColor, cref, field.ident, oref),
                        )?;
                        return Ok(());
                    }
                }
                // Fall thru to functional printing
            }
        }
        let (out, in0) = (cx.output(op)?, cx.input(op, 0)?);
        let (o, i) = (cx.high_type_def_facing(out)?, cx.high_type_read_facing(in0, op)?);
        let off = cx.vn(cx.input(op, 1)?).offset() as u32;
        if self.cast.is_subpiece_cast(cx.types(), o, i, off) {
            self.op_type_cast(cx, op)
        } else {
            self.op_func(cx, op)
        }
    }

    fn op_ptradd(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let printval = self.is_set(modifiers::PRINT_LOAD_VALUE | modifiers::PRINT_STORE_VALUE);
        let m = self.mods() & !(modifiers::PRINT_LOAD_VALUE | modifiers::PRINT_STORE_VALUE);
        if printval {
            // Use array notation if we need value
            self.push_op(cx, &SUBSCRIPT, Some(op))?;
        } else {
            // just a '+'
            self.push_op(cx, &BINARY_PLUS, Some(op))?;
        }
        // implied vn's pushed on in reverse order for efficiency
        let (in0, in1) = (cx.input(op, 0)?, cx.input(op, 1)?);
        self.push_vn(in1, Some(op), m);
        self.push_vn(in0, Some(op), m);
        Ok(())
    }

    /// Push a `PTRSUB`: a field access into a structure or union, a symbol of a spacebase, or the
    /// start of an array (`opPtrsub`).
    ///
    /// The printing breaks up by the pointer's target, whether the value is wanted
    /// (`print_load_value`/`print_store_value`) and whether the value can be turned on
    /// (`valueflex`):
    ///
    /// | | val off, flex | val off, no flex | val on, flex | val on, no flex |
    /// |---|---|---|---|---|
    /// | struct | `&( ).name` | `&( )->name` | `( ).name` | `( )->name` |
    /// | spacebase | n/a | `&name` | n/a | `name` |
    /// | array | `( )` | `*( )` | `( )[0]` | `*( )[0]` |
    ///
    /// The `&` is dropped if the output type is an array.
    fn op_ptrsub(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let in0 = cx.input(op, 0)?;
        let in1_vn = cx.input(op, 1)?;
        let in1const = cx.vn(in1_vn).offset();
        let ptype = cx.high_type_read_facing(in0, op)?;
        if cx.types().get(ptype).metatype() != Metatype::Ptr {
            self.clear();
            return Err(CoreError::low("PTRSUB off of non-pointer type"));
        }
        let (ptr_to, ptr_size, ptr_wordsize) = {
            let d = cx.types().get(ptype);
            let p = d.as_pointer().ok_or_else(|| CoreError::low("PTRSUB off of non-pointer type"))?;
            (p.ptrto, d.size(), p.wordsize)
        };
        let is_ptrel = cx.types().get(ptype).is_formal_pointer_rel() && cx.types().evaluate_thru_parent(ptype, in1const);
        let (ct, ptrel_addr_off) = if is_ptrel {
            let parent = cx.types().get(ptype).as_pointer_rel().map_or(ptr_to, |r| r.parent);
            (parent, cx.types().pointer_rel_address_offset(ptype).unwrap_or(0))
        } else {
            (ptr_to, 0)
        };
        let m = self.mods() & !(modifiers::PRINT_LOAD_VALUE | modifiers::PRINT_STORE_VALUE); // Current state of mods
        let mut valueon = self.mods() & (modifiers::PRINT_LOAD_VALUE | modifiers::PRINT_STORE_VALUE) != 0;
        let flex = is_value_flexible(cx, in0);
        let ct_meta = cx.types().get(ct).metatype();
        let oref = Self::op_ref(cx, Some(op));
        if ct_meta == Metatype::Struct || ct_meta == Metatype::Union {
            let mut suboff = in1const as i32 as i64; // How far into container
            if is_ptrel {
                suboff += ptrel_addr_off as i64;
                suboff &= crate::decompiler::core::address::calc_mask(ptr_size) as i64;
                if suboff == 0 {
                    // Special case where we do not print a field
                    self.push_type_pointer_rel(cx, op)?;
                    if flex {
                        self.push_vn(in0, Some(op), m | modifiers::PRINT_LOAD_VALUE);
                    } else {
                        self.push_vn(in0, Some(op), m);
                    }
                    return Ok(());
                }
            }
            let suboff = crate::decompiler::core::space::AddrSpace::address_to_byte_int(suboff, ptr_wordsize);
            let (fieldname, fieldtype, fieldid): (String, Option<TypeId>, i32);
            if ct_meta == Metatype::Union {
                if suboff != 0 {
                    return Err(CoreError::low("PTRSUB accesses union with non-zero offset"));
                }
                let res = cx.get_union_field(ptype, op, -1);
                let Some(res) = res.filter(|r| r.field_num() >= 0) else {
                    return Err(CoreError::low("PTRSUB for union that does not resolve to a field"));
                };
                let fld = field_of(cx.types(), ct, res.field_num() as usize)
                    .ok_or_else(|| CoreError::low("PTRSUB for union that does not resolve to a field"))?;
                fieldid = fld.ident;
                fieldname = fld.name;
                fieldtype = Some(fld.ty);
            } else {
                // TYPE_STRUCT
                let found = find_truncation(&*cx, ct, suboff, 0, op, 0)?;
                match found.and_then(|(idx, _)| field_of(cx.types(), ct, idx)) {
                    None => {
                        let csize = cx.types().get(ct).size() as i64;
                        if csize <= suboff || suboff < 0 {
                            self.clear();
                            return Err(CoreError::low("PTRSUB out of bounds into struct"));
                        }
                        // Try to match the Ghidra's default field name from DataTypeComponent.getDefaultFieldName
                        fieldname = format!("field_0x{suboff:x}");
                        fieldtype = None;
                        fieldid = suboff as i32;
                    }
                    Some(fld) => {
                        fieldname = fld.name;
                        fieldtype = Some(fld.ty);
                        fieldid = fld.ident;
                    }
                }
            }
            let mut arrayvalue = false;
            // The '&' is dropped if the output type is an array
            if let Some(ft) = fieldtype {
                if cx.types().get(ft).metatype() == Metatype::Array {
                    arrayvalue = valueon; // If printing value, use [0]
                    valueon = true; // Don't print &
                }
            }
            let cref = Self::type_ref(cx, ct);
            let field_atom = Atom::with_field(&fieldname, AtomType::FieldToken, SyntaxHighlight::NoColor, cref, fieldid, oref);
            if !valueon {
                // Printing an ampersand
                self.push_op(cx, &ADDRESSOF, Some(op))?;
                if flex {
                    // EMIT  &( ).name
                    self.push_op(cx, &OBJECT_MEMBER, Some(op))?;
                    if is_ptrel {
                        self.push_type_pointer_rel(cx, op)?;
                    }
                    self.push_vn(in0, Some(op), m | modifiers::PRINT_LOAD_VALUE);
                } else {
                    // EMIT  &( )->name
                    self.push_op(cx, &POINTER_MEMBER, Some(op))?;
                    if is_ptrel {
                        self.push_type_pointer_rel(cx, op)?;
                    }
                    self.push_vn(in0, Some(op), m);
                }
                self.push_atom(cx, field_atom)?;
            } else {
                // Not printing an ampersand
                if arrayvalue {
                    self.push_op(cx, &SUBSCRIPT, Some(op))?;
                }
                if flex {
                    // EMIT  ( ).name
                    self.push_op(cx, &OBJECT_MEMBER, Some(op))?;
                    if is_ptrel {
                        self.push_type_pointer_rel(cx, op)?;
                    }
                    self.push_vn(in0, Some(op), m | modifiers::PRINT_LOAD_VALUE);
                } else {
                    // EMIT  ( )->name
                    self.push_op(cx, &POINTER_MEMBER, Some(op))?;
                    if is_ptrel {
                        self.push_type_pointer_rel(cx, op)?;
                    }
                    self.push_vn(in0, Some(op), m);
                }
                self.push_atom(cx, field_atom)?;
                if arrayvalue {
                    self.push_integer(cx, 0, 4, false, AtomType::Syntax, None, Some(op), 0)?;
                }
            }
        } else if ct_meta == Metatype::Spacebase {
            let high = cx.fd.require_high(in1_vn)?;
            let symbol = cx.fd.high_symbol(&cx.env.view(), high)?;
            let mut arrayvalue = false;
            if let Some(sym) = symbol {
                let st = cx.env.db.symbol(sym).type_id();
                let sm = cx.types().get(st).metatype();
                // The '&' is dropped if the output type is an array
                if sm == Metatype::Array {
                    arrayvalue = valueon; // If printing value, use [0]
                    valueon = true; // If printing ptr, don't use &
                } else if sm == Metatype::Code {
                    valueon = true; // If printing ptr, don't use &
                }
            }
            if !valueon {
                // EMIT  &name
                self.push_op(cx, &ADDRESSOF, Some(op))?;
            } else if arrayvalue {
                // EMIT  name
                self.push_op(cx, &SUBSCRIPT, Some(op))?;
            }
            match symbol {
                None => {
                    let (space, localframe_invalid) = {
                        let sb = cx
                            .types()
                            .get(ct)
                            .as_spacebase()
                            .ok_or_else(|| CoreError::low("Spacebase data-type expected"))?;
                        (sb.space, sb.localframe.is_invalid())
                    };
                    // Currently a constant off of a global spacebase must be a full pointer encoding
                    let sz = if localframe_invalid { -1 } else { cx.vn(in0).size() };
                    let point = cx.op(op).addr();
                    let addr = cx.env.arch.resolve_constant(space, in1const, sz, &point)?.address;
                    self.push_unnamed_location(cx, &addr, None, Some(op))?;
                }
                Some(sym) => {
                    let off = cx.fd.highs[high].symbol_offset();
                    if off == 0 {
                        self.push_symbol(cx, sym, None, Some(op))?;
                    } else {
                        // If this "value" is getting used as a storage location we can't use a cast
                        // in its description, so turn off casting when printing the partial symbol
                        self.push_partial_symbol(cx, sym, off, 0, None, Some(op), -1, false)?;
                    }
                }
            }
            if arrayvalue {
                self.push_integer(cx, 0, 4, false, AtomType::Syntax, None, Some(op), 0)?;
            }
        } else if ct_meta == Metatype::Array {
            if in1const != 0 {
                self.clear();
                return Err(CoreError::low("PTRSUB with non-zero offset into array type"));
            }
            // We are treating array as a structure and this PTRSUB(*,0) represents changing to
            // treating it as a pointer to its element type
            if !valueon {
                // Even though there is no valueon, the PTRSUB still acts as a dereference
                if flex {
                    // EMIT ( )
                    if is_ptrel {
                        self.push_type_pointer_rel(cx, op)?;
                    }
                    self.push_vn(in0, Some(op), m | modifiers::PRINT_LOAD_VALUE); // Absorb dereference into in0's defining op
                } else {
                    // EMIT  *( )
                    self.push_op(cx, &DEREFERENCE, Some(op))?;
                    if is_ptrel {
                        self.push_type_pointer_rel(cx, op)?;
                    }
                    self.push_vn(in0, Some(op), m);
                }
            } else if flex {
                // We need to show two dereferences here: one for the valueon and one for the PTRSUB
                // EMIT  ( )[0]
                self.push_op(cx, &SUBSCRIPT, Some(op))?;
                if is_ptrel {
                    self.push_type_pointer_rel(cx, op)?;
                }
                self.push_vn(in0, Some(op), m | modifiers::PRINT_LOAD_VALUE); // Absorb one dereference into in0's defining op
                self.push_integer(cx, 0, 4, false, AtomType::Syntax, None, Some(op), 0)?;
            } else {
                // EMIT  (* )[0]
                self.push_op(cx, &SUBSCRIPT, Some(op))?;
                self.push_op(cx, &DEREFERENCE, Some(op))?;
                if is_ptrel {
                    self.push_type_pointer_rel(cx, op)?;
                }
                self.push_vn(in0, Some(op), m);
                self.push_integer(cx, 0, 4, false, AtomType::Syntax, None, Some(op), 0)?;
            }
        } else {
            self.clear();
            return Err(CoreError::low("PTRSUB off of non structured pointer type"));
        }
        Ok(())
    }

    /// Push the token that marks a `PTRSUB` relative to a `TypePointerRel` (`pushTypePointerRel`).
    fn push_type_pointer_rel(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        self.push_op(cx, &FUNCTION_CALL, Some(op))?;
        let oref = Self::op_ref(cx, Some(op));
        self.push_atom(cx, Atom::with_op(TYPE_POINTER_REL_TOKEN, AtomType::OpToken, SyntaxHighlight::FuncName, oref))
    }

    /// `SEGMENTOP`: slot 0 is the space id constant, slot 1 the segment and slot 2 the pointer we
    /// are really interested in printing (`opSegmentOp`).
    fn op_segment_op(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let in2 = cx.input(op, 2)?;
        let m = self.mods();
        self.push_vn(in2, Some(op), m);
        Ok(())
    }

    fn op_cpool_ref_op(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let outvn = cx.op(op).output();
        let vn0 = cx.input(op, 0)?;
        let mut refs = Vec::new();
        for i in 1..cx.op(op).num_input() {
            refs.push(cx.vn(cx.input(op, i)?).offset());
        }
        let (oref, vref) = (Self::op_ref(cx, Some(op)), Self::vn_ref(cx, outvn));
        let Some(rec) = cx.cpool_record(&refs) else {
            return self.push_atom(cx, Atom::with_vn("UNKNOWNREF", AtomType::Syntax, SyntaxHighlight::Const, oref, vref));
        };
        match rec.tag {
            CPoolTag::StringLiteral => {
                let len = rec.byte_data.len().min(2048);
                let mut s = String::from("\"");
                self.escape_character_data(&mut s, &rec.byte_data, len, 1, false);
                if len == rec.byte_data.len() {
                    s.push('"');
                } else {
                    s.push_str("...\"");
                }
                self.push_atom(cx, Atom::with_vn(&s, AtomType::VarToken, SyntaxHighlight::Const, oref, vref))
            }
            CPoolTag::ClassReference => {
                self.push_atom(cx, Atom::with_vn(&rec.token, AtomType::VarToken, SyntaxHighlight::Type, oref, vref))
            }
            CPoolTag::InstanceOf => {
                let mut dt = rec.ty;
                while cx.types().get(dt).metatype() == Metatype::Ptr {
                    match cx.types().get(dt).as_pointer() {
                        Some(p) => dt = p.ptrto,
                        None => break,
                    }
                }
                self.push_op(cx, &FUNCTION_CALL, Some(op))?;
                self.push_atom(cx, Atom::with_vn(&rec.token, AtomType::FuncToken, SyntaxHighlight::FuncName, oref, vref))?;
                self.push_op(cx, &COMMA, None)?;
                let m = self.mods();
                self.push_vn(vn0, Some(op), m);
                let nm = cx.types().get(dt).display_name().to_string();
                self.push_atom(cx, Atom::with_vn(&nm, AtomType::Syntax, SyntaxHighlight::Type, oref, vref))
            }
            _ => {
                let mut ct = rec.ty;
                let mut color = SyntaxHighlight::Var;
                if cx.types().get(ct).metatype() == Metatype::Ptr {
                    if let Some(p) = cx.types().get(ct).as_pointer() {
                        ct = p.ptrto;
                    }
                    if cx.types().get(ct).metatype() == Metatype::Code {
                        color = SyntaxHighlight::FuncName;
                    }
                }
                if cx.vn(vn0).is_constant() {
                    // If this is NOT relative to an object reference
                    self.push_atom(cx, Atom::with_vn(&rec.token, AtomType::VarToken, color, oref, vref))
                } else {
                    self.push_op(cx, &POINTER_MEMBER, Some(op))?;
                    let m = self.mods();
                    self.push_vn(vn0, Some(op), m);
                    self.push_atom(cx, Atom::with_vn(&rec.token, AtomType::Syntax, color, oref, vref))
                }
            }
        }
    }

    fn op_new_op(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let outvn = cx.op(op).output();
        let vn0 = cx.input(op, 0)?;
        let (oref, vref) = (Self::op_ref(cx, Some(op)), Self::vn_ref(cx, outvn));
        if cx.op(op).num_input() == 2 {
            let vn1 = cx.input(op, 1)?;
            if !cx.vn(vn0).is_constant() {
                // Array allocation form
                self.push_op(cx, &NEW_OP, Some(op))?;
                self.push_atom(cx, Atom::with_vn(KEYWORD_NEW, AtomType::OpToken, SyntaxHighlight::Keyword, oref, vref))?;
                let nm = match outvn {
                    None => "<unused>".to_string(), // Its technically possible, for new result to be unused
                    Some(o) => {
                        let mut dt = type_def_facing(cx, o)?;
                        while cx.types().get(dt).metatype() == Metatype::Ptr {
                            match cx.types().get(dt).as_pointer() {
                                Some(p) => dt = p.ptrto,
                                None => break,
                            }
                        }
                        cx.types().get(dt).display_name().to_string()
                    }
                };
                self.push_op(cx, &SUBSCRIPT, Some(op))?;
                self.push_atom(cx, Atom::with_op(&nm, AtomType::OpToken, SyntaxHighlight::Type, oref))?;
                let m = self.mods();
                self.push_vn(vn1, Some(op), m);
                return Ok(());
            }
        }
        // This printing is used only if the 'new' operator doesn't feed directly into a constructor
        self.push_op(cx, &FUNCTION_CALL, Some(op))?;
        self.push_atom(cx, Atom::with_vn(KEYWORD_NEW, AtomType::OpToken, SyntaxHighlight::Keyword, oref, vref))?;
        let m = self.mods();
        self.push_vn(vn0, Some(op), m);
        Ok(())
    }

    /// `ZPULL` and `SPULL`: a bitfield read (`opZpullOp`, `opSpullOp`).
    fn op_pull_op(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        use crate::decompiler::core::ir::PullExpression;
        let expr = PullExpression::new(&mut *cx, op)?;
        let Some(bf) = expr.expr.bitfield.filter(|_| expr.expr.is_valid()) else {
            return self.op_func(cx, op); // If no other way to print it, print as functional operator
        };
        let bitfield = cx
            .types()
            .get(bf.container)
            .as_struct()
            .and_then(|s| s.bitfields.get(bf.index))
            .cloned()
            .ok_or_else(|| CoreError::low("Bitfield does not exist"))?;
        let the_struct = expr.expr.the_struct;
        let oref = Self::op_ref(cx, Some(op));
        let cref = match the_struct {
            Some(t) => Self::type_ref(cx, t),
            None => Default::default(),
        };
        let atom = Atom::with_field(&bitfield.name, AtomType::BitFieldToken, SyntaxHighlight::NoColor, cref, bitfield.ident, oref);
        if let Some(load) = expr.load_op {
            let mut m = self.mods();
            let load_in1 = cx.input(load, 1)?;
            if self.check_bit_field_member(cx, load_in1, bitfield.bits.byte_offset) {
                m |= modifiers::PRINT_LOAD_VALUE;
                self.push_op(cx, &OBJECT_MEMBER, Some(op))?;
            } else {
                self.push_op(cx, &POINTER_MEMBER, Some(op))?;
            }
            let sp = expr.struct_ptr.ok_or_else(|| CoreError::low("Bitfield load without a structure pointer"))?;
            self.push_vn(sp, Some(load), m);
            self.push_atom(cx, atom)
        } else {
            self.push_op(cx, &OBJECT_MEMBER, Some(op))?;
            let in0 = cx.input(op, 0)?;
            self.push_symbol_detail(cx, in0, Some(op), true)?;
            self.push_atom(cx, atom)
        }
    }
}
