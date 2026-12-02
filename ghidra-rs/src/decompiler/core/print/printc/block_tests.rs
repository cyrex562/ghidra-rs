//! Tests of the statement and block half of the C printer, over hand-built block trees on the toy
//! machine: every block kind, labels, comments, declarations and a whole function. The expected
//! text is what `printc.cc` produces for the same tree (statements one per line, `{` on the line
//! of the keyword, `else` on its own line, two spaces per indent level).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::comment::{comment_type, CommentDatabase};
use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::fspec::tests::toy::{a, Toy};
use crate::decompiler::core::ir::{block_flags, BlockId, BlockKind, OpId, SwitchJump, VarnodeId};
use crate::decompiler::core::print::emit::{BraceStyle, Emit};
use crate::decompiler::core::print::language::modifiers;
use crate::decompiler::opcodes::op_code::OpCode;

use super::tests::{p, P};

/// A function of `n` basic blocks joined by `edges` (the first out edge of a block is its false
/// branch), structured, and mirrored by copy blocks in `fd.structure()`.
struct Tree<'a> {
    f: P<'a>,
    b: Vec<BlockId>,
}

fn tree<'a>(toy: &'a Toy, n: usize, edges: &[(usize, usize)]) -> Tree<'a> {
    let mut f = p(toy);
    let g = f.fd.graph.bblocks();
    let mut b = vec![f.bl];
    for _ in 1..n {
        b.push(f.fd.graph.blocks.new_block_basic(g).unwrap());
    }
    for &(x, y) in edges {
        f.fd.graph.blocks.add_edge(g, b[x], b[y]).unwrap();
    }
    let mut roots = Vec::new();
    f.fd.graph.blocks.structure_loops(g, &mut roots).unwrap();
    f.fd.graph.blocks.calc_forward_dominator(g, &roots).unwrap();
    let sg = f.fd.structure();
    f.fd.graph.blocks.build_copy(sg, g).unwrap();
    Tree { f, b }
}

impl Tree<'_> {
    /// The copy block of basic block `i`.
    fn c(&self, i: usize) -> BlockId {
        self.f.fd.graph.blocks[self.b[i]].copy_map().unwrap()
    }

    /// Make block `i` the one new ops are put in.
    fn at(&mut self, i: usize) -> &mut Self {
        self.f.bl = self.b[i];
        self
    }

    /// `name = value;` as an op of the current block.
    fn assign(&mut self, name: &str, value: u64) -> OpId {
        let k = self.f.k("int4", value);
        self.f.named(OpCode::CpuiCopy, &[k], name, "int4")
    }

    /// A `CBRANCH` on `x < y` with the variables of the given names.
    fn branch_lt(&mut self, x: VarnodeId, y: VarnodeId) -> OpId {
        let (_, lt) = self.f.imp(OpCode::CpuiIntSless, &[x, y], "bool");
        self.cbranch(lt)
    }

    fn cbranch(&mut self, cond: VarnodeId) -> OpId {
        let target = a(self.f.w.arch.default_code_space(), 0x2000);
        let dest = self.f.fd.new_code_ref(&mut self.f.w.env(), &target).unwrap();
        self.f.void(OpCode::CpuiCbranch, &[dest, cond])
    }

    /// `return;`
    fn ret(&mut self) -> OpId {
        let zero = self.f.k("int4", 0);
        self.f.void(OpCode::CpuiReturn, &[zero])
    }

    /// Build a block in the structure's root graph.
    fn mk<R>(&mut self, f: impl FnOnce(&mut crate::decompiler::core::ir::BlockArena, BlockId) -> R) -> R {
        let sg = self.f.fd.structure();
        f(&mut self.f.fd.graph.blocks, sg)
    }

    fn structure(&self) -> BlockId {
        self.f.fd.structure()
    }

    fn blocks(&mut self) -> &mut crate::decompiler::core::ir::BlockArena {
        &mut self.f.fd.graph.blocks
    }

    /// The text of a block as C, inside a function scope.
    fn text(&mut self, bl: BlockId) -> String {
        let P { w, fd, pr, .. } = &mut self.f;
        let scope = fd.local_scope_id().unwrap();
        pr.lang.clear();
        pr.lang.push_scope(scope);
        let doc = pr.lang.emit.begin_document();
        let func = pr.lang.emit.begin_function();
        let mut env = w.env();
        let mut cx = fd.op_context(&mut env);
        let result = pr.emit_block(&mut cx, bl);
        pr.lang.emit.end_function(func);
        pr.lang.emit.end_document(doc);
        pr.lang.pop_scope();
        pr.lang.emit.flush().unwrap();
        let text = pr.lang.emit.take_text();
        result.unwrap_or_else(|e| panic!("{e}: {text:?}"));
        text
    }

    /// Print the whole structure (the root graph of the function).
    fn all(&mut self) -> String {
        let root = self.structure();
        self.text(root)
    }
}

// ---- if ------------------------------------------------------------------------------------

#[test]
fn an_if_prints_its_condition_and_an_indented_body() {
    let toy = toy();
    let mut t = tree(&toy, 3, &[(0, 2), (0, 1), (1, 2)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(0).branch_lt(x, y);
    t.at(1).assign("a", 1);
    t.at(2).ret();
    let (c0, c1, c2) = (t.c(0), t.c(1), t.c(2));
    let ib = t.mk(|b, sg| b.new_block_if(sg, c0, c1)).unwrap();
    assert_eq!(t.text(ib), "\nif (x < y) {\n  a = 1;\n}");
    // the structuring puts the if and what follows it in a list
    let list = t.mk(|b, sg| b.new_block_list(sg, &[ib, c2])).unwrap();
    assert_eq!(t.text(list), "\nif (x < y) {\n  a = 1;\n}\nreturn;");
}

#[test]
fn an_if_else_puts_else_on_its_own_line() {
    let toy = toy();
    let mut t = tree(&toy, 4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(0).branch_lt(x, y);
    t.at(1).assign("a", 1);
    t.at(2).assign("b", 2);
    t.at(3).ret();
    let (c0, c1, c2) = (t.c(0), t.c(1), t.c(2));
    let ib = t.mk(|b, sg| b.new_block_if_else(sg, c0, c1, c2)).unwrap();
    assert_eq!(t.text(ib), "\nif (x < y) {\n  a = 1;\n}\nelse {\n  b = 2;\n}");
}

#[test]
fn an_if_in_the_else_position_prints_else_if() {
    let toy = toy();
    // B0 ? B1 : (B2 ? B3 : B4)
    let mut t = tree(&toy, 6, &[(0, 1), (0, 2), (1, 5), (2, 3), (2, 4), (3, 5), (4, 5)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(0).branch_lt(x, y);
    t.at(1).assign("a", 1);
    t.at(2).branch_lt(y, x);
    t.at(3).assign("b", 2);
    t.at(4).assign("c", 3);
    t.at(5).ret();
    let (c0, c1, c2, c3, c4) = (t.c(0), t.c(1), t.c(2), t.c(3), t.c(4));
    let inner = t.mk(|b, sg| b.new_block_if_else(sg, c2, c3, c4)).unwrap();
    let outer = t.mk(|b, sg| b.new_block_if_else(sg, c0, c1, inner)).unwrap();
    assert_eq!(
        t.text(outer),
        "\nif (x < y) {\n  a = 1;\n}\nelse if (y < x) {\n  b = 2;\n}\nelse {\n  c = 3;\n}"
    );
}

#[test]
fn the_brace_options_move_the_opening_brace() {
    let toy = toy();
    let mut t = tree(&toy, 3, &[(0, 2), (0, 1), (1, 2)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(0).branch_lt(x, y);
    t.at(1).assign("a", 1);
    t.at(2).ret();
    let (c0, c1) = (t.c(0), t.c(1));
    let ib = t.mk(|b, sg| b.new_block_if(sg, c0, c1)).unwrap();
    t.f.pr.option_brace_ifelse = BraceStyle::NextLine;
    assert_eq!(t.text(ib), "\nif (x < y)\n{\n  a = 1;\n}");
    t.f.pr.option_brace_ifelse = BraceStyle::SkipLine;
    assert_eq!(t.text(ib), "\nif (x < y)\n\n{\n  a = 1;\n}");
}

#[test]
fn an_if_with_a_goto_prints_the_goto_after_the_condition() {
    let toy = toy();
    let mut t = tree(&toy, 3, &[(0, 1), (0, 2), (1, 2)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(0).branch_lt(x, y);
    t.at(1).assign("a", 1);
    t.at(2).ret();
    let (c0, c1, c2) = (t.c(0), t.c(1), t.c(2));
    t.blocks().set_goto_branch(c0, 1).unwrap(); // the edge to B2 is unstructured
    let ib = t.mk(|b, sg| b.new_block_if_goto(sg, c0)).unwrap();
    let list = t.mk(|b, sg| b.new_block_list(sg, &[ib, c1, c2])).unwrap();
    t.blocks().mark_unstructured(list);
    let text = t.text(ib);
    assert!(text.starts_with("\nif (x < y) goto code_r0x") && text.ends_with(';'), "{text:?}");
    assert_eq!(text.matches('\n').count(), 1, "the goto is on the line of the if: {text:?}");
}

// ---- loops ---------------------------------------------------------------------------------

#[test]
fn a_while_loop_prints_the_condition_in_the_header() {
    let toy = toy();
    // B0 -> B1(cond) -> {B3 exit, B2 body}; B2 -> B1
    let mut t = tree(&toy, 4, &[(0, 1), (1, 3), (1, 2), (2, 1)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(0).assign("i", 0);
    t.at(1).branch_lt(x, y);
    t.at(2).assign("a", 1);
    t.at(3).ret();
    let (c0, c1, c2, c3) = (t.c(0), t.c(1), t.c(2), t.c(3));
    let wd = t.mk(|b, sg| b.new_block_while_do(sg, c1, c2)).unwrap();
    let list = t.mk(|b, sg| b.new_block_list(sg, &[c0, wd, c3])).unwrap();
    assert_eq!(t.text(wd), "\nwhile (x < y) {\n  a = 1;\n}");
    assert_eq!(t.text(list), "\ni = 0;\nwhile (x < y) {\n  a = 1;\n}\nreturn;");
}

#[test]
fn a_while_with_a_long_condition_block_prints_while_true_and_break() {
    let toy = toy();
    let mut t = tree(&toy, 4, &[(0, 1), (1, 3), (1, 2), (2, 1)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(1).assign("n", 5);
    t.at(1).branch_lt(x, y);
    t.at(2).assign("a", 1);
    t.at(3).ret();
    let (c1, c2) = (t.c(1), t.c(2));
    let wd = t.mk(|b, sg| b.new_block_while_do(sg, c1, c2)).unwrap();
    t.blocks().set_overflow_syntax(wd);
    assert_eq!(t.text(wd), "\nwhile( true ) {\n  n = 5;\n  if (x < y) break;\n  a = 1;\n}");
}

#[test]
fn a_do_while_prints_its_condition_after_the_body() {
    let toy = toy();
    // B0 -> B1 -> {B2 exit, B1 (loop)}
    let mut t = tree(&toy, 3, &[(0, 1), (1, 2), (1, 1)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(1).assign("a", 1);
    t.at(1).branch_lt(x, y);
    t.at(2).ret();
    let c1 = t.c(1);
    let dw = t.mk(|b, sg| b.new_block_do_while(sg, c1)).unwrap();
    assert_eq!(t.text(dw), "\ndo {\n  a = 1;\n} while (x < y);");
}

#[test]
fn an_infinite_loop_prints_while_true() {
    let toy = toy();
    let mut t = tree(&toy, 2, &[(0, 1), (1, 1)]);
    t.at(1).assign("a", 1);
    let c1 = t.c(1);
    let il = t.mk(|b, sg| b.new_block_inf_loop(sg, c1)).unwrap();
    assert_eq!(t.text(il), "\ndo {\n  a = 1;\n} while( true );");
}

#[test]
fn a_while_with_an_initializer_and_an_iterator_prints_as_a_for_loop() {
    let toy = toy();
    let mut t = tree(&toy, 4, &[(0, 1), (1, 3), (1, 2), (2, 1)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    let init = t.at(0).assign("i", 0);
    t.at(1).branch_lt(x, y);
    let body = t.at(2).assign("a", 1);
    let iter = t.at(2).assign("i", 7);
    t.at(3).ret();
    let (c1, c2) = (t.c(1), t.c(2));
    let wd = t.mk(|b, sg| b.new_block_while_do(sg, c1, c2)).unwrap();
    if let BlockKind::WhileDo { data, .. } = t.blocks()[wd].kind_mut() {
        data.initialize_op = Some(init);
        data.iterate_op = Some(iter);
    }
    t.f.fd.graph.ir.obank[init].set_flag(crate::decompiler::core::ir::pcode_op_flags::NONPRINTING);
    t.f.fd.graph.ir.obank[iter].set_flag(crate::decompiler::core::ir::pcode_op_flags::NONPRINTING);
    let _ = body;
    assert_eq!(t.text(wd), "\nfor (i = 0; x < y; i = 7) {\n  a = 1;\n}");
}

// ---- conditions, lists, gotos --------------------------------------------------------------

#[test]
fn two_conditions_print_as_one_with_a_boolean_operator() {
    let toy = toy();
    // B0 ? B1 : B2; B1 ? B3 : B2  -- B3 is the body, B2 the exit
    let mut t = tree(&toy, 4, &[(0, 2), (0, 1), (1, 2), (1, 3), (3, 2)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(0).branch_lt(x, y);
    t.at(1).branch_lt(y, x);
    t.at(3).assign("a", 1);
    t.at(2).ret();
    let (c0, c1, c3) = (t.c(0), t.c(1), t.c(3));
    let cond = t.mk(|b, sg| b.new_block_condition(sg, c0, c1)).unwrap();
    let ib = t.mk(|b, sg| b.new_block_if(sg, cond, c3)).unwrap();
    let text = t.text(ib);
    assert!(text == "\nif ((x < y) && (y < x)) {\n  a = 1;\n}" || text == "\nif ((x < y) || (y < x)) {\n  a = 1;\n}", "{text:?}");
    // a condition block is only parenthesised when it is printed as a branch, and prints just
    // the statements of its first block otherwise
    assert!(text.contains(") && (") || text.contains(") || ("));
}

#[test]
fn a_goto_block_prints_a_labelled_goto() {
    let toy = toy();
    // B0 -> B1 -> B2, with B1's out edge an unstructured goto to B2 (placed later by a list)
    let mut t = tree(&toy, 3, &[(0, 1), (1, 2)]);
    t.at(0).assign("a", 1);
    t.at(1).assign("b", 2);
    t.at(2).ret();
    let (c0, c1, c2) = (t.c(0), t.c(1), t.c(2));
    let gb = t.mk(|b, sg| b.new_block_goto(sg, c1)).unwrap();
    let list = t.mk(|b, sg| b.new_block_list(sg, &[c0, c2, gb])).unwrap();
    t.blocks().mark_unstructured(list);
    t.blocks().mark_label_bump_up(list, false);
    let text = t.text(list);
    assert!(text.contains("\na = 1;"), "{text}");
    assert!(text.contains("\ncode_r0x"), "{text}");
    assert!(text.contains(":\nreturn;"), "{text}");
    assert!(text.contains("b = 2;\ngoto code_r0x"), "{text}");
}

#[test]
fn a_loop_exit_goto_is_a_break() {
    let toy = toy();
    let mut t = tree(&toy, 4, &[(0, 1), (1, 3), (1, 2), (2, 1), (2, 3)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(1).branch_lt(x, y);
    t.at(2).branch_lt(y, x);
    t.at(3).ret();
    let (c0, c1, c2, c3) = (t.c(0), t.c(1), t.c(2), t.c(3));
    t.blocks().set_goto_branch(c2, 1).unwrap();
    let gb = t.mk(|b, sg| b.new_block_if_goto(sg, c2)).unwrap();
    let wd = t.mk(|b, sg| b.new_block_while_do(sg, c1, gb)).unwrap();
    let list = t.mk(|b, sg| b.new_block_list(sg, &[c0, wd, c3])).unwrap();
    t.blocks().scope_break(list, -1, -1);
    assert_eq!(t.blocks().if_goto_type(gb), Some(block_flags::BREAK_GOTO));
    let text = t.text(wd);
    assert!(text.contains("if (y < x) break;"), "{text}");
    assert!(text.starts_with("\nwhile (x < y) {"), "{text}");
}

// ---- switch --------------------------------------------------------------------------------

/// B0 switches to B1 (case 1), B2 (cases 2 and 3) and B3 (default); all lead to B4.
fn switch_tree(toy: &Toy) -> (Tree<'_>, BlockId) {
    let mut t = tree(toy, 5, &[(0, 1), (0, 2), (0, 3), (1, 4), (2, 4), (3, 4)]);
    let sel = t.f.var("sel", "int4");
    let branchind = t.at(0).f.void(OpCode::CpuiBranchind, &[sel]);
    t.at(1).assign("a", 1);
    t.at(2).assign("b", 2);
    t.at(3).assign("c", 3);
    t.at(4).ret();
    let cs: Vec<BlockId> = (0..4).map(|i| t.c(i)).collect();
    let jump = SwitchJump {
        block_of_index: vec![t.b[1], t.b[2], t.b[2], t.b[3]],
        labels: vec![1, 2, 3, 0],
        display_format: 0,
        indirect_op: Some(branchind),
    };
    let sw = t.mk(|b, sg| b.new_block_switch(sg, &cs, true, Some(jump))).unwrap();
    // the last case is the default
    let (_, case_basic) = {
        let d = t.blocks().switch_data(sw).unwrap();
        (d.caseblocks.len(), d.caseblocks[2].basicblock)
    };
    let _ = case_basic;
    if let BlockKind::Switch { data, .. } = t.blocks()[sw].kind_mut() {
        data.caseblocks[2].isdefault = true;
    }
    (t, sw)
}

#[test]
fn a_switch_prints_cases_at_one_indent_with_breaks() {
    let toy = toy();
    let (mut t, sw) = switch_tree(&toy);
    assert_eq!(
        t.text(sw),
        "\nswitch(sel) {\ncase 1:\n  a = 1;\n  break;\ncase 2:\ncase 3:\n  b = 2;\n  break;\ndefault:\n  c = 3;\n}"
    );
}

#[test]
fn a_switch_case_that_is_a_goto_prints_the_goto() {
    let toy = toy();
    let (mut t, sw) = switch_tree(&toy);
    if let BlockKind::Switch { data, .. } = t.blocks()[sw].kind_mut() {
        data.caseblocks[0].gototype = block_flags::GOTO_GOTO;
    }
    let text = t.text(sw);
    assert!(text.contains("case 1:\n  goto code_r0x"), "{text}");
}

// ---- function --------------------------------------------------------------------------------

#[test]
fn a_function_prints_header_declarations_and_body() {
    let toy = toy();
    let mut t = tree(&toy, 3, &[(0, 2), (0, 1), (1, 2)]);
    let (x, y) = (t.f.var("x", "int4"), t.f.var("y", "int4"));
    t.at(0).branch_lt(x, y);
    t.at(1).assign("a", 1);
    t.at(2).ret();
    let (c0, c1, c2) = (t.c(0), t.c(1), t.c(2));
    let ib = t.mk(|b, sg| b.new_block_if(sg, c0, c1)).unwrap();
    t.mk(|b, sg| b.new_block_list(sg, &[ib, c2])).unwrap();
    // an unprocessed function is refused
    {
        let P { w, fd, pr, .. } = &mut t.f;
        let mut env = w.env();
        let mut cx = fd.op_context(&mut env);
        assert!(pr.doc_function(&mut cx).is_err());
    }
    // processing started; the toy's prototype has no parameters and returns void
    t.f.fd.mark_processing_started().unwrap();
    let text = {
        let P { w, fd, pr, .. } = &mut t.f;
        let mut env = w.env();
        let mut cx = fd.op_context(&mut env);
        pr.doc_function(&mut cx).unwrap()
    };
    assert!(text.starts_with("\nvoid func(void)\n\n{\n"), "{text:?}");
    // the declarations, a blank line (indented, as the C++ line breaks are), the body
    assert!(text.contains("\n  int4 x;\n  int4 y;\n  int4 a;\n  \n  if (x < y) {\n    a = 1;\n  }\n  return;\n}\n"), "{text:?}");
    assert!(text.ends_with("}\n"), "{text:?}");
    // the signature alone
    let sig = {
        let P { w, fd, pr, .. } = &mut t.f;
        let mut env = w.env();
        let mut cx = fd.op_context(&mut env);
        pr.function_signature(&mut cx).unwrap()
    };
    assert_eq!(sig, "void func(void)");
    // the brace options of the function
    t.f.pr.option_brace_func = BraceStyle::SameLine;
    let text = {
        let P { w, fd, pr, .. } = &mut t.f;
        let mut env = w.env();
        let mut cx = fd.op_context(&mut env);
        pr.doc_function(&mut cx).unwrap()
    };
    assert!(text.starts_with("\nvoid func(void) {\n"), "{text:?}");
}

#[test]
fn comments_print_in_the_header_and_before_the_statement() {
    let toy = toy();
    let mut t = tree(&toy, 1, &[]);
    let entry = t.f.fd.address();
    let stmt = t.at(0).assign("a", 1);
    t.ret();
    let stmt_addr = t.f.fd.graph.ir.obank[stmt].addr();
    let mut db = CommentDatabase::new_internal();
    db.add_comment(comment_type::HEADER, entry, entry, "the header");
    db.add_comment(comment_type::USER2, entry, stmt_addr, "before a");
    t.f.pr.set_comments(db);
    t.f.fd.mark_processing_started().unwrap();
    let c0 = t.c(0);
    let sg = t.structure();
    let _ = (c0, sg);
    let text = {
        let P { w, fd, pr, .. } = &mut t.f;
        let mut env = w.env();
        let mut cx = fd.op_context(&mut env);
        pr.doc_function(&mut cx).unwrap()
    };
    // a header comment at the left margin, a blank line, then the declaration; an instruction
    // comment goes at the comment indent whatever the statement's own indent
    assert!(text.starts_with("\n/* the header */\n\nvoid func(void)\n\n{\n"), "{text:?}");
    assert!(text.contains("\n                    /* before a */\n  a = 1;\n  return;\n}\n"), "{text:?}");
    let _: Address = entry;
    let _ = modifiers::FLAT;
}
