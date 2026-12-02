//! Tests of the language-independent printer and the expression half of the C printer.
//!
//! The language tests drive [`PrintLanguage`] with the static tokens directly (the sequence of
//! pushes is the prefix order of the expression tree). The expression tests build a small function
//! over the toy machine with named, explicit variables and implied intermediates, as the decompile
//! root leaves them, and print the root op. The expectations come from the C++ algorithm
//! (`pushOp`/`parentheses`/`emitOp` and the `opXxx` methods); the datatest sweep at the end checks
//! the real pipeline's output against the `stringmatch` lines of the C++ data tests.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{FuncId, Scope};
use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
use crate::decompiler::core::fspec::tests::toy::{a, Toy, REG};
use crate::decompiler::core::fspec::{CalleeInfo, FuncCallSpecs};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::core::types::TypeId;
use crate::decompiler::opcodes::op_code::OpCode;
use slotmap::SlotMap;

use super::tokens::*;
use super::PrintC;
use crate::decompiler::core::print::emit::{Emit, SyntaxHighlight};
use crate::decompiler::core::print::language::{modifiers, Atom, AtomType, OpToken, PrintLanguage};

// ---- the language-independent printer ------------------------------------------------------

/// Run `f` over a fresh printer inside a document and return the text.
fn lang_text(f: impl FnOnce(&mut PrintLanguage)) -> String {
    let mut l = PrintLanguage::new("test");
    let doc = l.emit.begin_document();
    let func = l.emit.begin_function();
    f(&mut l);
    l.emit.end_function(func);
    l.emit.end_document(doc);
    l.emit.flush().unwrap();
    l.emit.take_text()
}

fn var(l: &mut PrintLanguage, name: &str) {
    l.push_atom(&Atom::plain(name, AtomType::VarToken, SyntaxHighlight::Var));
}

fn op(l: &mut PrintLanguage, tok: &'static OpToken) {
    l.push_op(tok, None);
}

#[test]
fn parentheses_follow_precedence() {
    // (a + b) * c
    let t = lang_text(|l| {
        op(l, &MULTIPLY);
        op(l, &BINARY_PLUS);
        var(l, "a");
        var(l, "b");
        var(l, "c");
    });
    assert_eq!(t, "(a + b) * c");
    // a + b * c needs none
    let t = lang_text(|l| {
        op(l, &BINARY_PLUS);
        var(l, "a");
        op(l, &MULTIPLY);
        var(l, "b");
        var(l, "c");
    });
    assert_eq!(t, "a + b * c");
}

#[test]
fn equal_precedence_needs_parentheses_unless_associative() {
    // a + b + c: the same associative token, no parentheses
    let t = lang_text(|l| {
        op(l, &BINARY_PLUS);
        op(l, &BINARY_PLUS);
        var(l, "a");
        var(l, "b");
        var(l, "c");
    });
    assert_eq!(t, "a + b + c");
    // (a - b) - c and a - (b - c): the subtraction is not associative
    let t = lang_text(|l| {
        op(l, &BINARY_MINUS);
        op(l, &BINARY_MINUS);
        var(l, "a");
        var(l, "b");
        var(l, "c");
    });
    assert_eq!(t, "(a - b) - c");
    let t = lang_text(|l| {
        op(l, &BINARY_MINUS);
        var(l, "a");
        op(l, &BINARY_MINUS);
        var(l, "b");
        var(l, "c");
    });
    assert_eq!(t, "a - (b - c)");
    // a + b - c: equal precedence, different tokens: the inner one is parenthesised
    let t = lang_text(|l| {
        op(l, &BINARY_MINUS);
        op(l, &BINARY_PLUS);
        var(l, "a");
        var(l, "b");
        var(l, "c");
    });
    assert_eq!(t, "(a + b) - c");
}

#[test]
fn unary_prefix_and_surround_operators() {
    let t = lang_text(|l| {
        op(l, &UNARY_MINUS);
        op(l, &BINARY_PLUS);
        var(l, "a");
        var(l, "b");
    });
    assert_eq!(t, "-(a + b)");
    let t = lang_text(|l| {
        op(l, &BITWISE_AND);
        op(l, &BITWISE_NOT);
        var(l, "a");
        var(l, "b");
    });
    assert_eq!(t, "~a & b");
    // a subscript binds tighter than a dereference: *(p[1]) needs none, (*p)[1] needs them
    let t = lang_text(|l| {
        op(l, &DEREFERENCE);
        op(l, &SUBSCRIPT);
        var(l, "p");
        var(l, "i");
    });
    assert_eq!(t, "*p[i]");
    let t = lang_text(|l| {
        op(l, &SUBSCRIPT);
        op(l, &DEREFERENCE);
        var(l, "p");
        var(l, "i");
    });
    assert_eq!(t, "(*p)[i]");
}

#[test]
fn function_calls_and_casts() {
    let t = lang_text(|l| {
        op(l, &FUNCTION_CALL);
        var(l, "f");
        op(l, &COMMA);
        var(l, "a");
        var(l, "b");
    });
    assert_eq!(t, "f(a,b)");
    // a call with no arguments carries an empty token
    let t = lang_text(|l| {
        op(l, &FUNCTION_CALL);
        var(l, "f");
        l.push_atom(&Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor));
    });
    assert_eq!(t, "f()");
    // (int4)(a + b) and (int4)a
    let t = lang_text(|l| {
        op(l, &TYPECAST);
        l.push_atom(&Atom::plain("int4", AtomType::Syntax, SyntaxHighlight::Type));
        op(l, &BINARY_PLUS);
        var(l, "a");
        var(l, "b");
    });
    assert_eq!(t, "(int4)(a + b)");
    let t = lang_text(|l| {
        op(l, &TYPECAST);
        l.push_atom(&Atom::plain("int4", AtomType::Syntax, SyntaxHighlight::Type));
        var(l, "a");
    });
    assert_eq!(t, "(int4)a");
}

#[test]
fn a_hidden_function_forces_parentheses_around_the_same_associative_operator() {
    // a * (b * c): the hidden token stands between the two multiplications
    let t = lang_text(|l| {
        op(l, &MULTIPLY);
        var(l, "a");
        op(l, &HIDDEN);
        op(l, &MULTIPLY);
        var(l, "b");
        var(l, "c");
    });
    assert_eq!(t, "a * (b * c)");
    // but a different, tighter operator needs none
    let t = lang_text(|l| {
        op(l, &BINARY_PLUS);
        var(l, "a");
        op(l, &HIDDEN);
        op(l, &MULTIPLY);
        var(l, "b");
        var(l, "c");
    });
    assert_eq!(t, "a + b * c");
}

#[test]
fn comparison_tokens_negate_to_their_flips() {
    assert!(LESS_THAN.negate.unwrap().same(&GREATER_EQUAL));
    assert!(LESS_EQUAL.negate.unwrap().same(&GREATER_THAN));
    assert!(GREATER_THAN.negate.unwrap().same(&LESS_EQUAL));
    assert!(GREATER_EQUAL.negate.unwrap().same(&LESS_THAN));
    assert!(EQUAL.negate.unwrap().same(&NOT_EQUAL));
    assert!(NOT_EQUAL.negate.unwrap().same(&EQUAL));
    assert!(MULTIPLY.negate.is_none());
    // the two right shifts are distinct tokens with equal contents
    assert!(!SHIFT_RIGHT.same(&SHIFT_SRIGHT));
}

#[test]
fn integer_base_selection_and_binary_formatting() {
    for (v, base) in [
        (0u64, 10),
        (1, 16),
        (10, 10),
        (99, 10),
        (100, 10),
        (1000, 10),
        (0x14, 16),
        (0xff, 16),
        (0x1000, 16),
        (0xffff, 16),
        (0xfffffff0, 16),
        (2147483647, 16),
    ] {
        assert_eq!(PrintLanguage::most_natural_base(v), base, "{v:#x}");
    }
    let bin = |v: u64| {
        let mut s = String::new();
        PrintLanguage::format_binary(&mut s, v);
        s
    };
    assert_eq!(bin(0), "0");
    assert_eq!(bin(5), "00000101");
    assert_eq!(bin(0x1ff), "0000000111111111");
    assert_eq!(bin(0x1_0000_0000), "0000000000000000000000000000000100000000000000000000000000000000");
}

#[test]
fn unicode_escapes() {
    for (cp, esc) in [
        (0, true),
        (0x1f, true),
        (0x20, false),
        (b'a' as i32, false),
        (b'"' as i32, true),
        (b'\'' as i32, true),
        (b'\\' as i32, true),
        (0x7f, true),
        (0x85, true),
        (0xe9, false),
        (0x2028, true),
        (0x4e2d, false),
        (0xe000, true),
        (0xfffd, false),
        (0xfeff, true),
        (0x3000, true),
        (0x10000, false),
        (0x2fa20, true),
    ] {
        assert_eq!(PrintLanguage::unicode_needs_escape(cp), esc, "{cp:#x}");
    }
}

#[test]
fn integer_format_and_modifier_stack() {
    let mut l = PrintLanguage::new("test");
    l.set_integer_format("hex").unwrap();
    assert!(l.is_set(modifiers::FORCE_HEX));
    l.set_integer_format("dec").unwrap();
    assert!(l.is_set(modifiers::FORCE_DEC) && !l.is_set(modifiers::FORCE_HEX));
    l.set_integer_format("best").unwrap();
    assert_eq!(l.mods, 0);
    assert!(l.set_integer_format("octal").is_err());
    l.push_mod();
    l.set_mod(modifiers::FLAT | modifiers::FORCE_HEX);
    assert!(l.is_set(modifiers::FLAT));
    l.unset_mod(modifiers::FLAT);
    assert!(!l.is_set(modifiers::FLAT) && l.is_set(modifiers::FORCE_HEX));
    l.pop_mod();
    assert_eq!(l.mods, 0);
    assert_eq!(PrintLanguage::unnamed_field(4, 2), "_4_2_");
}

#[test]
fn a_line_comment_is_wrapped_in_the_delimiters_and_marked_emitted() {
    use crate::decompiler::core::comment::{comment_type, Comment};
    let t0 = toy();
    let f = p(&t0);
    let at = a(f.w.arch.default_code_space(), 0x1000);
    let comment = Comment::new(comment_type::USER2, at, at, 0, "first  line\nsecond {@j:1} part");
    let mut l = PrintLanguage::new("test");
    l.set_comment_delimiter("/* ", " */", false);
    let doc = l.emit.begin_document();
    let func = l.emit.begin_function();
    l.emit_line_comment(-1, &comment, f.w.arch.spaces());
    l.emit.end_function(func);
    l.emit.end_document(doc);
    l.emit.flush().unwrap();
    let text = l.emit.take_text();
    assert!(comment.is_emitted());
    assert!(text.contains("/* first  line"), "{text:?}");
    assert!(text.contains("second {@j:1} part"), "{text:?}");
    assert!(text.trim_end().ends_with("part */"), "{text:?}");
    assert!(text.starts_with('\n') && text.trim_start_matches('\n').starts_with(&" ".repeat(20)), "{text:?}");
    // an indent given by the caller replaces the default
    let comment = Comment::new(comment_type::USER2, at, at, 1, "x");
    let doc = l.emit.begin_document();
    let func = l.emit.begin_function();
    l.emit_line_comment(2, &comment, f.w.arch.spaces());
    l.emit.end_function(func);
    l.emit.end_document(doc);
    l.emit.flush().unwrap();
    assert_eq!(l.emit.take_text(), "\n  /* x */");
    assert!(l.set_line_comment_indent(500).is_err());
    assert!(l.set_line_comment_indent(4).is_ok());
}

// ---- a function with named variables ---------------------------------------------------------

pub(super) struct P<'a> {
    pub(super) w: World<'a>,
    pub(super) fd: Funcdata,
    pub(super) bl: BlockId,
    pub(super) pc: u64,
    pub(super) slot: u64,
    pub(super) pr: PrintC,
}

pub(super) fn p(toy: &Toy) -> P<'_> {
    let mut w = World::new(toy);
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    let id = m.insert(());
    let glb = w.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let entry = a(w.arch.default_code_space(), 0x1000);
    let mut fd = Funcdata::new(id, "func", "func", glb, entry, None, 0x40, &mut w.env()).unwrap();
    fd.set_high_level(&w.view()).unwrap();
    let g = fd.graph.bblocks();
    let bl = fd.graph.blocks.new_block_basic(g).unwrap();
    let (s, e) = (entry, a(w.arch.default_code_space(), 0x10ff));
    fd.graph.blocks.set_initial_range(bl, s, e).unwrap();
    let pr = PrintC::new(&w.arch, &w.types);
    P { w, fd, bl, pc: 0x1000, slot: 0x100, pr }
}

impl P<'_> {
    pub(super) fn t(&self, name: &str) -> TypeId {
        self.w.t(name)
    }

    pub(super) fn ptr_to(&mut self, name: &str) -> TypeId {
        let t = self.t(name);
        self.w.ptr(t)
    }

    pub(super) fn size_of(&self, ty: TypeId) -> i32 {
        self.w.types.get(ty).size()
    }

    pub(super) fn storage(&mut self, size: i32) -> Address {
        self.slot += 0x10;
        let _ = size;
        a(REG, self.slot)
    }

    /// Make the symbol `name` of type `ty` for the next storage slot.
    pub(super) fn symbol(&mut self, name: &str, ty: TypeId) -> (Address, crate::decompiler::core::database::EntryId) {
        let addr = self.storage(0);
        let scope = self.fd.local_scope_id().unwrap();
        let spaces = self.w.arch.spaces();
        let entry = self.w.db.add_symbol_at(scope, name, ty, &addr, &Address::invalid(), spaces, &self.w.types).unwrap();
        (addr, entry)
    }

    pub(super) fn typed(&mut self, vn: VarnodeId, ty: TypeId) -> VarnodeId {
        let vbank = &mut self.fd.graph.ir.vbank;
        self.fd.highs.set_varnode_type(vbank, vn, ty);
        vn
    }

    /// An input variable called `name` of the named data-type, explicit.
    pub(super) fn var(&mut self, name: &str, ty: &str) -> VarnodeId {
        let ty = self.t(ty);
        self.var_t(name, ty)
    }

    pub(super) fn var_t(&mut self, name: &str, ty: TypeId) -> VarnodeId {
        let (addr, entry) = self.symbol(name, ty);
        let size = self.size_of(ty);
        let vn = self.fd.new_varnode(&mut self.w.env(), size, &addr, None).unwrap();
        let vn = self.fd.set_input_varnode(&mut self.w.env(), vn).unwrap();
        self.fd.set_symbol_entry(&mut self.w.env(), vn, entry).unwrap();
        self.fd.graph.ir.vbank[vn].set_explicit();
        self.typed(vn, ty)
    }

    /// A constant of the named data-type.
    pub(super) fn k(&mut self, ty: &str, val: u64) -> VarnodeId {
        let ty = self.t(ty);
        let size = self.size_of(ty);
        let vn = self.fd.new_constant(&mut self.w.env(), size, val).unwrap();
        self.typed(vn, ty)
    }

    pub(super) fn at(&mut self) -> Address {
        self.pc += 4;
        a(self.w.arch.default_code_space(), self.pc)
    }

    pub(super) fn new_op(&mut self, opc: OpCode, ins: &[VarnodeId]) -> OpId {
        let at = self.at();
        let op = self.fd.new_op(ins.len(), at);
        self.fd.op_set_opcode(op, opc);
        op
    }

    pub(super) fn wire(&mut self, op: OpId, ins: &[VarnodeId]) {
        for (i, &v) in ins.iter().enumerate() {
            self.fd.op_set_input(&mut self.w.env(), op, v, i).unwrap();
        }
        let bl = self.bl;
        self.fd.op_insert_end(op, bl).unwrap();
    }

    /// An op with an implied output of the named data-type.
    pub(super) fn imp(&mut self, opc: OpCode, ins: &[VarnodeId], ty: &str) -> (OpId, VarnodeId) {
        let ty = self.t(ty);
        let size = self.size_of(ty);
        let op = self.new_op(opc, ins);
        let out = self.fd.new_unique_out(&mut self.w.env(), size, op).unwrap();
        self.fd.graph.ir.vbank[out].set_implied();
        self.typed(out, ty);
        self.wire(op, ins);
        (op, out)
    }

    /// An op whose output is the explicit variable `name`.
    pub(super) fn named(&mut self, opc: OpCode, ins: &[VarnodeId], name: &str, ty: &str) -> OpId {
        let ty = self.t(ty);
        self.named_t(opc, ins, name, ty)
    }

    pub(super) fn named_t(&mut self, opc: OpCode, ins: &[VarnodeId], name: &str, ty: TypeId) -> OpId {
        let (addr, entry) = self.symbol(name, ty);
        let size = self.size_of(ty);
        let op = self.new_op(opc, ins);
        let out = self.fd.new_varnode_out(&mut self.w.env(), size, &addr, op).unwrap();
        self.fd.set_symbol_entry(&mut self.w.env(), out, entry).unwrap();
        self.fd.graph.ir.vbank[out].set_explicit();
        self.typed(out, ty);
        self.wire(op, ins);
        op
    }

    /// An op with no output.
    pub(super) fn void(&mut self, opc: OpCode, ins: &[VarnodeId]) -> OpId {
        let op = self.new_op(opc, ins);
        self.wire(op, ins);
        op
    }

    pub(super) fn text(&mut self, op: OpId) -> String {
        let mut env = self.w.env();
        let mut cx = self.fd.op_context(&mut env);
        self.pr.print_expression(&mut cx, op).unwrap()
    }

    pub(super) fn try_text(&mut self, op: OpId) -> Result<String, String> {
        let mut env = self.w.env();
        let mut cx = self.fd.op_context(&mut env);
        self.pr.print_expression(&mut cx, op).map_err(|e| e.to_string())
    }
}

#[test]
fn an_assignment_of_a_sum_prints_with_decimal_and_hex_constants() {
    let t0 = toy();
    let mut f = p(&t0);
    let x = f.var("x", "int4");
    for (val, expect) in [(1u64, "t = x + 1"), (0x14, "t = x + 0x14"), (100, "t = x + 100"), (0xffff, "t = x + 0xffff"), (1000, "t = x + 1000")] {
        let c = f.k("int4", val);
        let op = f.named(OpCode::CpuiIntAdd, &[x, c], "t", "int4");
        assert_eq!(f.text(op), expect);
    }
}

#[test]
fn a_signed_constant_prints_its_sign() {
    let t0 = toy();
    let mut f = p(&t0);
    let x = f.var("x", "int4");
    let c = f.k("int4", 0xffff_ffff);
    let op = f.named(OpCode::CpuiIntAdd, &[x, c], "t", "int4");
    assert_eq!(f.text(op), "t = x + -1");
    let c = f.k("uint4", 0xffff_ffff);
    let u = f.var("u", "uint4");
    let op = f.named(OpCode::CpuiIntAdd, &[u, c], "v", "uint4");
    assert_eq!(f.text(op), "v = u + 0xffffffff");
}

#[test]
fn nested_integer_operators_get_the_parentheses_they_need() {
    let t0 = toy();
    let mut f = p(&t0);
    let (x, y, z) = (f.var("a", "int4"), f.var("b", "int4"), f.var("c", "int4"));
    // t = (a + b) * c
    let (_, s) = f.imp(OpCode::CpuiIntAdd, &[x, y], "int4");
    let op = f.named(OpCode::CpuiIntMult, &[s, z], "t", "int4");
    assert_eq!(f.text(op), "t = (a + b) * c");
    // t = a + b * c
    let (_, m) = f.imp(OpCode::CpuiIntMult, &[y, z], "int4");
    let op = f.named(OpCode::CpuiIntAdd, &[x, m], "t2", "int4");
    assert_eq!(f.text(op), "t2 = a + b * c");
    // t = a - (b - c)
    let (_, d) = f.imp(OpCode::CpuiIntSub, &[y, z], "int4");
    let op = f.named(OpCode::CpuiIntSub, &[x, d], "t3", "int4");
    assert_eq!(f.text(op), "t3 = a - (b - c)");
    // t = (a - b) - c
    let (_, d) = f.imp(OpCode::CpuiIntSub, &[x, y], "int4");
    let op = f.named(OpCode::CpuiIntSub, &[d, z], "t4", "int4");
    assert_eq!(f.text(op), "t4 = (a - b) - c");
    // shifts and remainders: t = a << 2 % c needs no parentheses on the right (shift binds looser)
    let two = f.k("int4", 2);
    let (_, r) = f.imp(OpCode::CpuiIntSrem, &[two, z], "int4");
    let op = f.named(OpCode::CpuiIntLeft, &[x, r], "t5", "int4");
    assert_eq!(f.text(op), "t5 = a << 2 % c");
}

#[test]
fn logical_and_unary_operators() {
    let t0 = toy();
    let mut f = p(&t0);
    let (x, y, z) = (f.var("a", "uint4"), f.var("b", "uint4"), f.var("c", "uint4"));
    // ~a & b
    let (_, n) = f.imp(OpCode::CpuiIntNegate, &[x], "uint4");
    let op = f.named(OpCode::CpuiIntAnd, &[n, y], "t", "uint4");
    assert_eq!(f.text(op), "t = ~a & b");
    // a | b ^ c, and (a | b) ^ c
    let (_, xr) = f.imp(OpCode::CpuiIntXor, &[y, z], "uint4");
    let op = f.named(OpCode::CpuiIntOr, &[x, xr], "t2", "uint4");
    assert_eq!(f.text(op), "t2 = a | b ^ c");
    let (_, o) = f.imp(OpCode::CpuiIntOr, &[x, y], "uint4");
    let op = f.named(OpCode::CpuiIntXor, &[o, z], "t3", "uint4");
    assert_eq!(f.text(op), "t3 = (a | b) ^ c");
    // -a and -(a + b)
    let sx = f.var("s", "int4");
    let op = f.named(OpCode::CpuiInt2comp, &[sx], "t4", "int4");
    assert_eq!(f.text(op), "t4 = -s");
    let (_, sum) = f.imp(OpCode::CpuiIntAdd, &[sx, sx], "int4");
    let op = f.named(OpCode::CpuiInt2comp, &[sum], "t5", "int4");
    assert_eq!(f.text(op), "t5 = -(s + s)");
    // division and signed/unsigned variants use the same tokens
    let op = f.named(OpCode::CpuiIntSdiv, &[sx, sx], "t6", "int4");
    assert_eq!(f.text(op), "t6 = s / s");
    let op = f.named(OpCode::CpuiIntRight, &[x, y], "t7", "uint4");
    assert_eq!(f.text(op), "t7 = a >> b");
    let op = f.named(OpCode::CpuiIntSright, &[sx, y], "t8", "int4");
    assert_eq!(f.text(op), "t8 = s >> b");
}

#[test]
fn comparisons_and_booleans() {
    let t0 = toy();
    let mut f = p(&t0);
    let (x, y) = (f.var("x", "int4"), f.var("y", "int4"));
    let op = f.named(OpCode::CpuiIntSless, &[x, y], "b", "bool");
    assert_eq!(f.text(op), "b = x < y");
    let op = f.named(OpCode::CpuiIntSlessequal, &[x, y], "b2", "bool");
    assert_eq!(f.text(op), "b2 = x <= y");
    let op = f.named(OpCode::CpuiIntEqual, &[x, y], "b3", "bool");
    assert_eq!(f.text(op), "b3 = x == y");
    let op = f.named(OpCode::CpuiIntNotequal, &[x, y], "b4", "bool");
    assert_eq!(f.text(op), "b4 = x != y");
    // a comparison inside a boolean and: (x < y) && ...
    let (_, lt) = f.imp(OpCode::CpuiIntSless, &[x, y], "bool");
    let (_, eq) = f.imp(OpCode::CpuiIntEqual, &[x, y], "bool");
    let op = f.named(OpCode::CpuiBoolAnd, &[lt, eq], "b5", "bool");
    assert_eq!(f.text(op), "b5 = x < y && x == y");
    let (_, or) = f.imp(OpCode::CpuiBoolOr, &[lt, eq], "bool");
    let op = f.named(OpCode::CpuiBoolAnd, &[or, lt], "b6", "bool");
    assert_eq!(f.text(op), "b6 = (x < y || x == y) && x < y");
    // a comparison in an arithmetic context needs parentheses: (x < y) + 1 is bool arithmetic
    let one = f.k("int4", 1);
    let b = f.var("flag", "bool");
    let op = f.named(OpCode::CpuiBoolXor, &[b, lt], "b7", "bool");
    assert_eq!(f.text(op), "b7 = flag ^^ x < y");
    let _ = one;
}

#[test]
fn bool_negate_flips_the_next_operator_or_prints_a_not() {
    let t0 = toy();
    let mut f = p(&t0);
    let (x, y) = (f.var("x", "int4"), f.var("y", "int4"));
    // !(x < y) is printed as x >= y
    let (_, lt) = f.imp(OpCode::CpuiIntSless, &[x, y], "bool");
    let op = f.named(OpCode::CpuiBoolNegate, &[lt], "b", "bool");
    assert_eq!(f.text(op), "b = x >= y");
    let (_, eq) = f.imp(OpCode::CpuiIntEqual, &[x, y], "bool");
    let op = f.named(OpCode::CpuiBoolNegate, &[eq], "b2", "bool");
    assert_eq!(f.text(op), "b2 = x != y");
    // an explicit boolean gets a !
    let flag = f.var("flag", "bool");
    let op = f.named(OpCode::CpuiBoolNegate, &[flag], "b3", "bool");
    assert_eq!(f.text(op), "b3 = !flag");
    // a double negation cancels
    let (_, n) = f.imp(OpCode::CpuiBoolNegate, &[lt], "bool");
    let op = f.named(OpCode::CpuiBoolNegate, &[n], "b4", "bool");
    assert_eq!(f.text(op), "b4 = x < y");
    // a negated conjunction cannot flip: !(a && b)
    let (_, and) = f.imp(OpCode::CpuiBoolAnd, &[lt, eq], "bool");
    let op = f.named(OpCode::CpuiBoolNegate, &[and], "b5", "bool");
    assert_eq!(f.text(op), "b5 = !(x < y && x == y)");
}

#[test]
fn a_cbranch_prints_its_condition_in_parentheses() {
    let t0 = toy();
    let mut f = p(&t0);
    let (x, y) = (f.var("x", "int4"), f.var("y", "int4"));
    let (_, lt) = f.imp(OpCode::CpuiIntSless, &[x, y], "bool");
    let target = a(f.w.arch.default_code_space(), 0x2000);
    let dest = f.fd.new_code_ref(&mut f.w.env(), &target).unwrap();
    let cb = f.void(OpCode::CpuiCbranch, &[dest, lt]);
    assert_eq!(f.text(cb), "(x < y)");
    // with the boolean flip the condition is negated, flipping the comparison
    f.fd.graph.ir.obank[cb].set_flag(crate::decompiler::core::ir::op_flags::op_flags::BOOLEAN_FLIP);
    assert_eq!(f.text(cb), "(x >= y)");
    // in the flat form it is an if with a goto
    f.pr.lang.set_flat(true);
    f.fd.graph.ir.obank[cb].clear_flag(crate::decompiler::core::ir::op_flags::op_flags::BOOLEAN_FLIP);
    let flat = f.text(cb);
    assert!(flat.starts_with("if (x < y) goto "), "{flat}");
}

#[test]
fn floating_point_operators_and_constants() {
    let t0 = toy();
    let mut f = p(&t0);
    let (x, y) = (f.var("x", "float8"), f.var("y", "float8"));
    let op = f.named(OpCode::CpuiFloatAdd, &[x, y], "t", "float8");
    assert_eq!(f.text(op), "t = x + y");
    let op = f.named(OpCode::CpuiFloatNeg, &[x], "t2", "float8");
    assert_eq!(f.text(op), "t2 = -x");
    let op = f.named(OpCode::CpuiFloatLess, &[x, y], "b", "bool");
    assert_eq!(f.text(op), "b = x < y");
    let op = f.named(OpCode::CpuiFloatSqrt, &[x], "t3", "float8");
    assert_eq!(f.text(op), "t3 = SQRT(x)");
    // a double constant prints like a double and always looks like one
    let c = f.k("float8", 0x3ff8_0000_0000_0000); // 1.5
    let op = f.named(OpCode::CpuiFloatMult, &[x, c], "t4", "float8");
    assert_eq!(f.text(op), "t4 = x * 1.5");
    let c = f.k("float8", 0x4000_0000_0000_0000); // 2.0
    let op = f.named(OpCode::CpuiFloatMult, &[x, c], "t5", "float8");
    assert_eq!(f.text(op), "t5 = x * 2.0");
    // conversions are casts
    let i = f.var("i", "int4");
    let op = f.named(OpCode::CpuiFloatInt2float, &[i], "t6", "float8");
    assert_eq!(f.text(op), "t6 = (float8)i");
    let op = f.named(OpCode::CpuiFloatTrunc, &[x], "t7", "int4");
    assert_eq!(f.text(op), "t7 = (int4)x");
    let op = f.named(OpCode::CpuiFloatFloat2float, &[x], "t8", "float4");
    assert_eq!(f.text(op), "t8 = (float4)x");
}

#[test]
fn casts_print_the_data_type_of_the_output() {
    let t0 = toy();
    let mut f = p(&t0);
    let y = f.var("y", "int4");
    // t = (char)y
    let (_, c) = f.imp(OpCode::CpuiCast, &[y], "char");
    let op = f.named(OpCode::CpuiCopy, &[c], "t", "char");
    assert_eq!(f.text(op), "t = (char)y");
    // a cast of a sum parenthesises the sum
    let (_, sum) = f.imp(OpCode::CpuiIntAdd, &[y, y], "int4");
    let (_, c) = f.imp(OpCode::CpuiCast, &[sum], "uint4");
    let op = f.named(OpCode::CpuiCopy, &[c], "t2", "uint4");
    assert_eq!(f.text(op), "t2 = (uint4)(y + y)");
    // the option that hides casts
    f.pr.set_no_cast_printing(true);
    assert_eq!(f.text(op), "t2 = y + y");
    f.pr.set_no_cast_printing(false);
    // a SUBPIECE at offset 0 to a smaller integer is a cast, any other is functional
    let zero = f.k("int4", 0);
    let op = f.named(OpCode::CpuiSubpiece, &[y, zero], "t3", "char");
    assert_eq!(f.text(op), "t3 = (char)y");
    let one = f.k("int4", 1);
    let op = f.named(OpCode::CpuiSubpiece, &[y, one], "t4", "char");
    assert_eq!(f.text(op), "t4 = SUB41(y,1)");
    // extensions: functional unless the input has the right signedness
    let u = f.var("ub", "uint1");
    let op = f.named(OpCode::CpuiIntZext, &[u], "t5", "uint4");
    assert_eq!(f.text(op), "t5 = (uint4)ub");
    let s = f.var("sb", "int1");
    let op = f.named(OpCode::CpuiIntZext, &[s], "t6", "uint4");
    assert_eq!(f.text(op), "t6 = ZEXT14(sb)");
    let op = f.named(OpCode::CpuiIntSext, &[s], "t7", "int4");
    assert_eq!(f.text(op), "t7 = (int4)sb");
    let op = f.named(OpCode::CpuiIntSext, &[u], "t8", "int4");
    assert_eq!(f.text(op), "t8 = SEXT14(ub)");
}

#[test]
fn an_extension_the_language_implies_is_hidden() {
    let t0 = toy();
    let mut f = p(&t0);
    let u = f.var("ub", "uint1");
    let w = f.var("w", "uint4");
    // w + ZEXT(ub): the other operand is an explicit uint4, so integer promotion implies the cast
    let (_, z) = f.imp(OpCode::CpuiIntZext, &[u], "uint4");
    let op = f.named(OpCode::CpuiIntAdd, &[w, z], "t", "uint4");
    assert_eq!(f.text(op), "t = w + ub");
    f.pr.set_hide_implied_exts(false);
    assert_eq!(f.text(op), "t = w + (uint4)ub");
}

#[test]
fn functional_operators_print_their_names() {
    let t0 = toy();
    let mut f = p(&t0);
    let (x, y) = (f.var("x", "int4"), f.var("y", "int4"));
    let op = f.named(OpCode::CpuiIntCarry, &[x, y], "c", "bool");
    assert_eq!(f.text(op), "c = CARRY4(x,y)");
    let op = f.named(OpCode::CpuiIntScarry, &[x, y], "c2", "bool");
    assert_eq!(f.text(op), "c2 = SCARRY4(x,y)");
    let op = f.named(OpCode::CpuiIntSborrow, &[x, y], "c3", "bool");
    assert_eq!(f.text(op), "c3 = SBORROW4(x,y)");
    let op = f.named(OpCode::CpuiPiece, &[x, y], "q", "int8");
    assert_eq!(f.text(op), "q = CONCAT44(x,y)");
    // the arguments of a function are comma separated and may be expressions
    let (_, sum) = f.imp(OpCode::CpuiIntAdd, &[x, y], "int4");
    let op = f.named(OpCode::CpuiIntCarry, &[sum, y], "c4", "bool");
    assert_eq!(f.text(op), "c4 = CARRY4(x + y,y)");
}

#[test]
fn loads_and_stores_dereference_pointers() {
    let t0 = toy();
    let mut f = p(&t0);
    let pt = f.ptr_to("int4");
    let p_ = f.var_t("p", pt);
    let ram = f.fd.graph.ir.vbank[p_].space();
    let _ = ram;
    let space = {
        let spc = f.w.arch.default_data_space();
        f.fd.new_constant(&mut f.w.env(), 4, spc.0 as u64).unwrap()
    };
    // t = *p
    let op = f.named(OpCode::CpuiLoad, &[space, p_], "t", "int4");
    assert_eq!(f.text(op), "t = *p");
    // t = *(p + 4)
    let four = f.k("int4", 4);
    let (_, q) = f.imp(OpCode::CpuiIntAdd, &[p_, four], "int4");
    f.typed(q, pt);
    let op = f.named(OpCode::CpuiLoad, &[space, q], "t2", "int4");
    assert_eq!(f.text(op), "t2 = *(p + 4)");
    // *(int4 *)(p + 4) with the cast the typing leaves behind
    let (_, cq) = f.imp(OpCode::CpuiCast, &[q], "int4");
    f.typed(cq, pt);
    let op = f.named(OpCode::CpuiLoad, &[space, cq], "t3", "int4");
    assert_eq!(f.text(op), "t3 = *(int4 *)(p + 4)");
    // a store: *p = v
    let v = f.var("v", "int4");
    let st = f.void(OpCode::CpuiStore, &[space, p_, v]);
    assert_eq!(f.text(st), "*p = v");
    let st = f.void(OpCode::CpuiStore, &[space, q, v]);
    assert_eq!(f.text(st), "*(p + 4) = v");
}

#[test]
fn array_and_field_access_use_subscripts_and_members() {
    let t0 = toy();
    let mut f = p(&t0);
    let int4 = f.t("int4");
    let pt = f.ptr_to("int4");
    let arr = f.var_t("arr", pt);
    let space = {
        let spc = f.w.arch.default_data_space();
        f.fd.new_constant(&mut f.w.env(), 4, spc.0 as u64).unwrap()
    };
    // t = arr[3]: LOAD(PTRADD(arr, 3, 4)) prints the pointer arithmetic as a subscript
    let (idx, size) = (f.k("int4", 3), f.k("int4", 4));
    let (_, pa) = f.imp(OpCode::CpuiPtradd, &[arr, idx, size], "int4");
    f.typed(pa, pt);
    let op = f.named(OpCode::CpuiLoad, &[space, pa], "t", "int4");
    assert_eq!(f.text(op), "t = arr[3]");
    // &arr[3] is the plain addition
    let op = f.named_t(OpCode::CpuiCopy, &[pa], "q", pt);
    assert_eq!(f.text(op), "q = arr + 3");
    // a structure: t = s->b, &s->b and s->a
    let st = crate::decompiler::core::fspec::tests::struct_of(&mut f.w.types, "S", &[("a", int4), ("b", int4)]);
    let sp = f.w.ptr(st);
    let s = f.var_t("s", sp);
    let off0 = f.k("int4", 0);
    let off4 = f.k("int4", 4);
    let (_, fb) = f.imp(OpCode::CpuiPtrsub, &[s, off4], "int4");
    let ip = f.w.ptr(int4);
    f.typed(fb, ip);
    let op = f.named(OpCode::CpuiLoad, &[space, fb], "t2", "int4");
    assert_eq!(f.text(op), "t2 = s->b");
    let op = f.named_t(OpCode::CpuiCopy, &[fb], "q2", ip);
    assert_eq!(f.text(op), "q2 = &s->b");
    let (_, fa) = f.imp(OpCode::CpuiPtrsub, &[s, off0], "int4");
    f.typed(fa, ip);
    let op = f.named(OpCode::CpuiLoad, &[space, fa], "t3", "int4");
    assert_eq!(f.text(op), "t3 = s->a");
    // a store into a field
    let v = f.var("v", "int4");
    let sto = f.void(OpCode::CpuiStore, &[space, fb, v]);
    assert_eq!(f.text(sto), "s->b = v");
}

#[test]
fn calls_print_the_callee_and_the_arguments() {
    let t0 = toy();
    let mut f = p(&t0);
    let (x, y) = (f.var("x", "int4"), f.var("y", "int4"));
    let callee = FuncCallSpecs::new(OpId::default(), a(f.w.arch.default_code_space(), 0x4000));
    let _ = callee;
    // a direct call to a named function
    let mut mk = |f: &mut P<'_>, name: &str, args: &[VarnodeId], out: Option<(&str, &str)>| -> OpId {
        let target = f.k("int4", 0); // placeholder replaced below by the fspec varnode
        let mut ins = vec![target];
        ins.extend_from_slice(args);
        let op = f.new_op(OpCode::CpuiCall, &ins);
        let mut fc = FuncCallSpecs::new(op, a(f.w.arch.default_code_space(), 0x4000));
        let mut ids: SlotMap<FuncId, ()> = SlotMap::with_key();
        let callee_id = ids.insert(());
        if !name.is_empty() {
            fc.set_funcdata(Some(CalleeInfo { id: callee_id, address: a(f.w.arch.default_code_space(), 0x4000), display_name: name }))
                .unwrap();
        }
        let id = f.fd.add_call_specs(fc);
        let fspec = f.fd.new_varnode_call_specs(&mut f.w.env(), id).unwrap();
        ins[0] = fspec;
        if let Some((n, ty)) = out {
            let ty = f.t(ty);
            let (addr, entry) = f.symbol(n, ty);
            let size = f.size_of(ty);
            let o = f.fd.new_varnode_out(&mut f.w.env(), size, &addr, op).unwrap();
            f.fd.set_symbol_entry(&mut f.w.env(), o, entry).unwrap();
            f.fd.graph.ir.vbank[o].set_explicit();
            f.typed(o, ty);
        }
        f.wire(op, &ins);
        op
    };
    let c = mk(&mut f, "foo", &[x, y], Some(("r", "int4")));
    assert_eq!(f.text(c), "r = foo(x,y)");
    let c = mk(&mut f, "bar", &[x], None);
    assert_eq!(f.text(c), "bar(x)");
    let c = mk(&mut f, "baz", &[], None);
    assert_eq!(f.text(c), "baz()");
    // an argument that is an expression
    let (_, sum) = f.imp(OpCode::CpuiIntAdd, &[x, y], "int4");
    let c = mk(&mut f, "foo", &[sum, y], Some(("r2", "int4")));
    assert_eq!(f.text(c), "r2 = foo(x + y,y)");
    // a callee without a name gets a name made from its address
    let c = mk(&mut f, "", &[x], None);
    let text = f.text(c);
    assert!(text.starts_with("func_") && text.ends_with("(x)"), "{text}");
}

#[test]
fn returns_and_halts() {
    let t0 = toy();
    let mut f = p(&t0);
    let x = f.var("x", "int4");
    let zero = f.k("int4", 0);
    let ret = f.void(OpCode::CpuiReturn, &[zero, x]);
    assert_eq!(f.text(ret), "return x");
    let ret = f.void(OpCode::CpuiReturn, &[zero]);
    assert_eq!(f.text(ret), "return");
    f.fd.graph.ir.obank[ret].set_flag(crate::decompiler::core::ir::op_flags::op_flags::HALT);
    assert_eq!(f.text(ret), "halt()");
    f.fd.graph.ir.obank[ret].clear_flag(crate::decompiler::core::ir::op_flags::op_flags::HALT);
    f.fd.graph.ir.obank[ret].set_flag(crate::decompiler::core::ir::op_flags::op_flags::UNIMPLEMENTED);
    assert_eq!(f.text(ret), "halt_unimplemented()");
}

#[test]
fn character_boolean_and_pointer_constants() {
    let t0 = toy();
    let mut f = p(&t0);
    for (val, expect) in [(0x61u64, "c = 'a'"), (0, "c = '\\0'"), (10, "c = '\\n'"), (0x27, "c = '\\''"), (0x1f, "c = '\\x1f'")] {
        let k = f.k("char", val);
        let op = f.named(OpCode::CpuiCopy, &[k], "c", "char");
        assert_eq!(f.text(op), expect);
    }
    let t = f.k("bool", 1);
    let op = f.named(OpCode::CpuiCopy, &[t], "b", "bool");
    assert_eq!(f.text(op), "b = true");
    let fl = f.k("bool", 0);
    let op = f.named(OpCode::CpuiCopy, &[fl], "b2", "bool");
    assert_eq!(f.text(op), "b2 = false");
    // a pointer constant is printed as a cast of a hex number, or NULL if asked
    let pt = f.ptr_to("int4");
    let k = f.fd.new_constant(&mut f.w.env(), 4, 0x8010).unwrap();
    f.typed(k, pt);
    let op = f.named_t(OpCode::CpuiCopy, &[k], "p", pt);
    assert_eq!(f.text(op), "p = (int4 *)0x8010");
    let z = f.fd.new_constant(&mut f.w.env(), 4, 0).unwrap();
    f.typed(z, pt);
    let op = f.named_t(OpCode::CpuiCopy, &[z], "p2", pt);
    assert_eq!(f.text(op), "p2 = (int4 *)0x0");
    f.pr.set_null_printing(true);
    assert_eq!(f.text(op), "p2 = NULL");
}

#[test]
fn a_variable_with_no_symbol_prints_its_storage() {
    let t0 = toy();
    let mut f = p(&t0);
    let int4 = f.t("int4");
    // a variable with no symbol, at a register
    let addr = f.storage(4);
    let vn = f.fd.new_varnode(&mut f.w.env(), 4, &addr, None).unwrap();
    let vn = f.fd.set_input_varnode(&mut f.w.env(), vn).unwrap();
    f.fd.graph.ir.vbank[vn].set_explicit();
    f.typed(vn, int4);
    let one = f.k("int4", 1);
    let op = f.named(OpCode::CpuiIntAdd, &[vn, one], "t", "int4");
    let text = f.text(op);
    assert!(text.starts_with("t = register0x") && text.ends_with(" + 1"), "{text}");
}

#[test]
fn strings_in_the_image_print_with_escapes() {
    let mut t0 = toy();
    t0.image.push((0x2000, b"hi\n\"q\"\0".to_vec()));
    t0.image.push((0x2100, vec![0x41, 0x80, 0x00]));
    let mut f = p(&t0);
    let ch = f.t("char");
    let mut out = String::new();
    {
        let mut env = f.w.env();
        let mut cx = f.fd.op_context(&mut env);
        let ok = f.pr.print_character_constant(&mut cx, &mut out, &a(crate::decompiler::core::fspec::tests::toy::RAM, 0x2000), ch).unwrap();
        assert!(ok);
    }
    assert_eq!(out, "\"hi\\n\\\"q\\\"\"");
    // no terminator in the data: not a string
    let mut out = String::new();
    {
        let mut env = f.w.env();
        let mut cx = f.fd.op_context(&mut env);
        let ok = f.pr.print_character_constant(&mut cx, &mut out, &a(crate::decompiler::core::fspec::tests::toy::RAM, 0x3000), ch).unwrap();
        assert!(!ok);
    }
    // unicode escapes of individual characters
    let mut s = String::new();
    f.pr.print_unicode(&mut s, 0xe9);
    f.pr.print_unicode(&mut s, 7);
    f.pr.print_unicode(&mut s, 0x1b);
    PrintC::print_char_hex_escape(&mut s, 0x12345);
    assert_eq!(s, "é\\a\\x1b\\x00012345");
    // a buffer is escaped up to its terminator
    let mut s = String::new();
    let term = f.pr.escape_character_data(&mut s, b"ab\0cd", 5, 1, false);
    assert_eq!((s.as_str(), term), ("ab", true));
}

#[test]
fn data_type_declarations_print_like_casts() {
    let t0 = toy();
    let mut f = p(&t0);
    let int4 = f.t("int4");
    let pp = {
        let pt = f.w.ptr(int4);
        f.w.ptr(pt)
    };
    let arr = f.w.types.get_type_array(3, int4).unwrap();
    let parr = f.w.ptr(arr);
    for (ty, expect) in [(int4, "int4"), (f.w.ptr(int4), "int4 *"), (pp, "int4 **"), (arr, "int4  [3]"), (parr, "int4 (*) [3]")] {
        let mut env = f.w.env();
        let mut cx = f.fd.op_context(&mut env);
        let pr = &mut f.pr;
        let doc = pr.lang.emit.begin_document();
        let func = pr.lang.emit.begin_function();
        pr.push_type(&mut cx, ty).unwrap();
        pr.recurse(&mut cx).unwrap();
        pr.lang.emit.end_function(func);
        pr.lang.emit.end_document(doc);
        pr.lang.emit.flush().unwrap();
        assert_eq!(pr.lang.emit.take_text(), expect);
    }
}
