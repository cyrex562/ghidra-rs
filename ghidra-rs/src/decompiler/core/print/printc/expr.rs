//! Whole expressions and statements: `emitExpression`, `emitStatement`, `emitInplaceOp`, the
//! constructor and bit-field statements.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::FuncOpContext;
use crate::decompiler::core::ir::{InsertExpression, InsertStoreExpression, OpId};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::opcodes::op_code::OpCode;

use crate::decompiler::core::print::emit::{Emit, SyntaxHighlight};
use crate::decompiler::core::print::language::{modifiers, Atom, AtomType};

use super::tokens::*;
use super::PrintC;

impl PrintC {
    /// Emit an in-place operator expression (`a += b`) if the op is one and its output is its
    /// first input (`emitInplaceOp`). Returns `true` if the expression was emitted.
    fn emit_inplace_op(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<bool> {
        let tok = match cx.op(op).code() {
            OpCode::CpuiIntMult => &MULTEQUAL,
            OpCode::CpuiIntDiv | OpCode::CpuiIntSdiv => &DIVEQUAL,
            OpCode::CpuiIntRem | OpCode::CpuiIntSrem => &REMEQUAL,
            OpCode::CpuiIntAdd => &PLUSEQUAL,
            OpCode::CpuiIntSub => &MINUSEQUAL,
            OpCode::CpuiIntLeft => &LEFTEQUAL,
            OpCode::CpuiIntRight | OpCode::CpuiIntSright => &RIGHTEQUAL,
            OpCode::CpuiIntAnd => &ANDEQUAL,
            OpCode::CpuiIntOr => &OREQUAL,
            OpCode::CpuiIntXor => &XOREQUAL,
            _ => return Ok(false),
        };
        let vn = cx.input(op, 0)?;
        let out = cx.output(op)?;
        if cx.fd.require_high(out)? != cx.fd.require_high(vn)? {
            return Ok(false);
        }
        self.push_op(cx, tok, Some(op))?;
        self.push_vn_explicit(cx, vn, Some(op))?;
        let in1 = cx.input(op, 1)?;
        let m = self.mods();
        self.push_vn(in1, Some(op), m);
        self.recurse(cx)?;
        Ok(true)
    }

    /// Emit the expression rooted at the op: `out = expression` for an op with an output, the bare
    /// expression otherwise (`emitExpression`).
    ///
    /// # Errors
    /// The op cannot be printed.
    pub fn emit_expression(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        if cx.op(op).does_special_printing() {
            if cx.op(op).is_call() {
                return self.emit_constructor(cx, op);
            }
            match cx.op(op).code() {
                OpCode::CpuiStore => return self.emit_bit_field_store(cx, op),
                OpCode::CpuiInsert => return self.emit_bit_field_expression(cx, op),
                OpCode::CpuiSubpiece => {} // Don't modify printing here
                _ => return Err(CoreError::low("Unsupported special printing")),
            }
        }
        if let Some(outvn) = cx.op(op).output() {
            if self.option_inplace_ops && self.emit_inplace_op(cx, op)? {
                return Ok(());
            }
            self.push_op(cx, &ASSIGNMENT, Some(op))?;
            self.push_symbol_detail(cx, outvn, Some(op), false)?;
        }
        // If STORE, print  *( ) = ( )
        // If BRANCH, print nothing
        // If CBRANCH, print condition  ( )
        // If BRANCHIND, print switch( )
        // If CALL, CALLIND, CALLOTHER  print  call
        // If RETURN,   print return ( )
        self.push_op_code(cx, op, None)?;
        self.recurse(cx)
    }

    /// Emit a whole statement rooted at the op, terminated by `;` unless the statement is part of a
    /// comma separated list (`emitStatement`).
    ///
    /// # Errors
    /// The op cannot be printed.
    pub fn emit_statement(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let oref = Self::op_ref(cx, Some(op));
        let id = self.lang.emit.begin_statement(oref);
        self.emit_expression(cx, op)?;
        self.lang.emit.end_statement(id);
        if !self.is_set(modifiers::COMMA_SEPARATE) {
            self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
        }
        Ok(())
    }

    /// Emit the assignment of a constructor call: `x = new T(...)` (`emitConstructor`).
    fn emit_constructor(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        // Printing of constructor syntax
        let newop = cx
            .vn(cx.input(op, 1)?)
            .def()
            .ok_or_else(|| CoreError::low("Constructor has no new op"))?;
        let outvn = cx.output(newop)?;
        self.push_op(cx, &ASSIGNMENT, Some(newop))?;
        self.push_symbol_detail(cx, outvn, Some(newop), false)?;
        self.op_constructor(cx, op, true)?;
        self.recurse(cx)
    }

    /// Emit a `STORE` into a bitfield as an assignment to the field (`emitBitFieldStore`).
    fn emit_bit_field_store(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let expr = InsertStoreExpression::new(&mut *cx, op)?;
        let (Some(bf), Some(insert_op), Some(struct_ptr)) = (expr.expr.bitfield, expr.insert_op, expr.struct_ptr) else {
            self.push_op_code(cx, op, None)?;
            return self.recurse(cx);
        };
        if !expr.expr.is_valid() {
            self.push_op_code(cx, op, None)?;
            return self.recurse(cx);
        }
        let bitfield = cx
            .types()
            .get(bf.container)
            .as_struct()
            .and_then(|s| s.bitfields.get(bf.index))
            .cloned()
            .ok_or_else(|| CoreError::low("Bitfield does not exist"))?;
        // We assume the STORE is a statement
        self.push_op(cx, &ASSIGNMENT, Some(op))?; // This is an assignment
        let mut m = self.mods();
        let in1 = cx.input(op, 1)?;
        if self.check_bit_field_member(cx, in1, bitfield.bits.byte_offset) {
            m |= modifiers::PRINT_STORE_VALUE;
            self.push_op(cx, &OBJECT_MEMBER, Some(insert_op))?;
        } else {
            self.push_op(cx, &POINTER_MEMBER, Some(insert_op))?;
        }
        self.push_vn(struct_ptr, Some(op), m);
        let (oref, cref) = (Self::op_ref(cx, Some(op)), Self::type_ref(cx, bf.container));
        self.push_atom(
            cx,
            Atom::with_field(&bitfield.name, AtomType::BitFieldToken, SyntaxHighlight::NoColor, cref, bitfield.ident, oref),
        )?;
        // implied vn's pushed on in reverse order for efficiency
        let value = cx.input(insert_op, 1)?;
        let m0 = self.mods();
        self.push_vn(value, Some(op), m0);
        self.recurse(cx)
    }

    /// Emit an `INSERT` into a bitfield held in a variable as an assignment to the field
    /// (`emitBitFieldExpression`).
    fn emit_bit_field_expression(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let expr = InsertExpression::new(&mut *cx, op)?;
        let (Some(bf), Some(the_struct), Some(symbol)) = (expr.expr.bitfield, expr.expr.the_struct, expr.symbol) else {
            self.op_func(cx, op)?; // If no other way to print it, print as functional operator
            return self.recurse(cx);
        };
        let bitfield = cx
            .types()
            .get(bf.container)
            .as_struct()
            .and_then(|s| s.bitfields.get(bf.index))
            .cloned()
            .ok_or_else(|| CoreError::low("Bitfield does not exist"))?;
        self.push_op(cx, &ASSIGNMENT, Some(op))?; // This is an assignment
        self.push_op(cx, &OBJECT_MEMBER, Some(expr.insert_op))?;
        let out = cx.output(op)?;
        let struct_size = cx.types().get(the_struct).size();
        self.push_partial_symbol(
            cx,
            symbol,
            expr.expr.offset_to_bit_struct,
            struct_size,
            Some(out),
            Some(op),
            -1,
            false,
        )?;
        let (oref, cref) = (Self::op_ref(cx, Some(op)), Self::type_ref(cx, the_struct));
        self.push_atom(
            cx,
            Atom::with_field(&bitfield.name, AtomType::BitFieldToken, SyntaxHighlight::NoColor, cref, bitfield.ident, oref),
        )?;
        let in1 = cx.input(op, 1)?;
        let m = self.mods();
        self.push_vn(in1, Some(op), m);
        self.recurse(cx)
    }

    /// Print the expression rooted at `op` to text in a throw-away document (the entry point the
    /// statement printer builds on and the tests use). The local scope of the function is the
    /// current scope while printing; the printer is cleared afterwards.
    ///
    /// # Errors
    /// The op cannot be printed or the emitter's groups are unbalanced.
    pub fn print_expression(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: OpId) -> CoreResult<String> {
        let scope = cx.fd.local_scope_id()?;
        self.lang.clear(); // every call prints a fresh line
        self.lang.push_scope(scope);
        let doc = self.lang.emit.begin_document();
        let func = self.lang.emit.begin_function();
        let result = self.emit_expression(cx, op);
        self.lang.emit.end_function(func);
        self.lang.emit.end_document(doc);
        self.lang.pop_scope();
        let flushed = self.lang.emit.flush();
        let text = self.lang.emit.take_text();
        if result.is_err() || flushed.is_err() {
            self.clear();
        }
        result?;
        flushed?;
        Ok(text)
    }
}
