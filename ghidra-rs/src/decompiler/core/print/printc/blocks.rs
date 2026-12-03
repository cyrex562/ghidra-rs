//! Control flow: the `emitBlock*` family, labels, and the `goto`/`break`/`continue` statements.
//! The virtual `FlowBlock::emit` of C++ is [`PrintC::emit_block`], a `match` on the block kind.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::FuncOpContext;
use crate::decompiler::core::ir::{block_flags, BlockId, BlockKind, BlockType, OpId};
use crate::decompiler::core::print::emit::{Emit, PendPrint, SpaceTag, SyntaxHighlight};
use crate::decompiler::core::print::language::{modifiers, AtomType, CLOSE_PAREN, OPEN_PAREN};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::core::types::TypeId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::tokens::*;
use super::PrintC;

/// What `emit_block` does for a kind of block.
enum Emitter {
    Nothing,
    Basic,
    Graph,
    Copy,
    Goto,
    /// `BlockMultiGoto::emit`: emit the one component.
    Component(BlockId),
    List,
    Condition,
    If,
    WhileDo,
    DoWhile,
    InfLoop,
    Switch,
}

impl PrintC {
    /// The first op of a block, for markup (`FlowBlock::firstOp`).
    fn first_op(cx: &FuncOpContext<'_, '_, '_>, bl: BlockId) -> Option<OpId> {
        cx.fd.graph.blocks.first_op_of(bl)
    }

    /// The last op of a block, for markup and keywords (`FlowBlock::lastOp`).
    fn last_op(cx: &FuncOpContext<'_, '_, '_>, bl: BlockId) -> Option<OpId> {
        cx.fd.graph.blocks.last_op_of(bl)
    }

    /// The `i`-th component of a structured block (`BlockGraph::getBlock`).
    fn component(cx: &FuncOpContext<'_, '_, '_>, bl: BlockId, i: usize) -> CoreResult<BlockId> {
        cx.fd
            .graph
            .blocks
            .components(bl)
            .get(i)
            .copied()
            .ok_or_else(|| CoreError::low("Block has no such component"))
    }

    /// Emit a block as structured code (`FlowBlock::emit`, dispatching to the `emitBlock*` of the
    /// block's kind).
    ///
    /// # Errors
    /// An op or declaration in the block cannot be printed.
    pub fn emit_block(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        let which = match cx.fd.graph.blocks[bl].kind() {
            BlockKind::Plain => Emitter::Nothing,
            BlockKind::Basic(_) => Emitter::Basic,
            BlockKind::Graph(_) => Emitter::Graph,
            BlockKind::Copy(_) => Emitter::Copy,
            BlockKind::Goto { .. } => Emitter::Goto,
            BlockKind::MultiGoto { list, .. } => list.first().map_or(Emitter::Nothing, |&c| Emitter::Component(c)),
            BlockKind::List(_) => Emitter::List,
            BlockKind::Condition { .. } => Emitter::Condition,
            BlockKind::If { .. } | BlockKind::IfNoExit(_) => Emitter::If,
            BlockKind::WhileDo { .. } => Emitter::WhileDo,
            BlockKind::DoWhile(_) => Emitter::DoWhile,
            BlockKind::InfLoop(_) => Emitter::InfLoop,
            BlockKind::Switch { .. } => Emitter::Switch,
        };
        match which {
            Emitter::Nothing => Ok(()),
            Emitter::Basic => self.emit_block_basic(cx, bl),
            Emitter::Graph => self.emit_block_graph(cx, bl),
            Emitter::Copy => self.emit_block_copy(cx, bl),
            Emitter::Goto => self.emit_block_goto(cx, bl),
            Emitter::Component(c) => self.emit_block(cx, c),
            Emitter::List => self.emit_block_ls(cx, bl),
            Emitter::Condition => self.emit_block_condition(cx, bl),
            Emitter::If => self.emit_block_if(cx, bl),
            Emitter::WhileDo => self.emit_block_while_do(cx, bl),
            Emitter::DoWhile => self.emit_block_do_while(cx, bl),
            Emitter::InfLoop => self.emit_block_inf_loop(cx, bl),
            Emitter::Switch => self.emit_block_switch(cx, bl),
        }
    }

    /// Emit the statements of a basic block: every op that is not implied, one per line, or comma
    /// separated inside a condition (`emitBlockBasic`).
    pub fn emit_block_basic(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bb: BlockId) -> CoreResult<()> {
        let index = cx.fd.graph.blocks[bb].index();
        self.commsorter.setup_block_list(index);
        self.emit_label_statement(cx, bb)?; // Print label (for flat prints)
        if self.is_set(modifiers::ONLY_BRANCH) {
            if let Some(inst) = Self::last_op(cx, bb) {
                if cx.op(inst).is_branch() {
                    self.emit_expression(cx, inst)?; // Only print branch instruction
                }
            }
            return Ok(());
        }
        let ops: Vec<OpId> = cx.fd.graph.blocks.iter_ops(bb, &cx.fd.graph.ir.obank).collect();
        let mut separator = false;
        for inst in ops {
            let o = cx.op(inst);
            if o.not_printed() {
                continue;
            }
            if o.is_branch() {
                if self.is_set(modifiers::NO_BRANCH) {
                    continue;
                }
                // A straight branch is always printed by the block classes
                if o.code() == OpCode::CpuiBranch {
                    continue;
                }
            }
            if let Some(vn) = o.output() {
                if cx.vn(vn).is_implied() {
                    continue;
                }
            }
            if separator {
                if self.is_set(modifiers::COMMA_SEPARATE) {
                    self.lang.emit.print(COMMA_STR, SyntaxHighlight::NoColor);
                    self.lang.emit.spaces(1, 0);
                } else {
                    self.emit_comment_group(cx, Some(inst))?;
                    self.lang.emit.tag_line();
                }
            } else if !self.is_set(modifiers::COMMA_SEPARATE) {
                self.emit_comment_group(cx, Some(inst))?;
                self.lang.emit.tag_line();
            }
            self.emit_statement(cx, inst)?;
            separator = true;
        }
        // If we are printing flat structure and there is no longer a normal fallthru, print a goto
        if self.is_set(modifiers::FLAT) && self.is_set(modifiers::NOFALLTHRU) {
            if let Some(inst) = Self::last_op(cx, bb) {
                self.lang.emit.tag_line();
                let id = self.lang.emit.begin_statement(Self::op_ref(cx, Some(inst)));
                self.lang.emit.print(KEYWORD_GOTO, SyntaxHighlight::Keyword);
                self.lang.emit.spaces(1, 0);
                let (size_out, out0, out1) = {
                    let b = &cx.fd.graph.blocks[bb];
                    (
                        b.size_out(),
                        b.out_edges().first().map(|e| e.point),
                        b.out_edges().get(1).map(|e| e.point),
                    )
                };
                let target = if size_out == 2 {
                    if cx.op(inst).is_fallthru_true() {
                        out1
                    } else {
                        out0
                    }
                } else {
                    out0
                };
                if let Some(t) = target {
                    self.emit_label(cx, t)?;
                }
                self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
                self.lang.emit.end_statement(id);
            }
        }
        self.emit_comment_group(cx, None) // Any remaining comments
    }

    /// Emit each component of a graph block in order (`emitBlockGraph`).
    pub fn emit_block_graph(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        let list = cx.fd.graph.blocks.components(bl).to_vec();
        for sub in list {
            let id = self.lang.emit.begin_block(cx.fd.graph.blocks[sub].index());
            self.emit_block(cx, sub)?;
            self.lang.emit.end_block(id);
        }
        Ok(())
    }

    /// Emit the block a copy block mirrors, with its label if it is the target of a goto
    /// (`emitBlockCopy`).
    pub fn emit_block_copy(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        self.emit_any_label_statement(cx, bl)?;
        if let Some(sub) = cx.fd.graph.blocks.sub_block(bl, 0) {
            self.emit_block(cx, sub)?;
        }
        Ok(())
    }

    /// Emit a block that ends in an unstructured branch: the block without its branch, then the
    /// `goto`/`break`/`continue` unless the target is the next block printed (`emitBlockGoto`).
    pub fn emit_block_goto(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        let sub = Self::component(cx, bl, 0)?;
        self.lang.push_mod();
        self.lang.set_mod(modifiers::NO_BRANCH);
        let result = self.emit_block(cx, sub);
        self.lang.pop_mod();
        result?;
        // Make sure we don't print goto, if it is the next block to be printed
        if cx.fd.graph.blocks.goto_prints(bl) {
            let target = cx.fd.graph.blocks.goto_target(bl);
            let gototype = cx.fd.graph.blocks.goto_type(bl).unwrap_or(block_flags::GOTO_GOTO);
            self.lang.emit.tag_line();
            self.emit_goto_statement(cx, sub, target, gototype)?;
        }
        Ok(())
    }

    /// Emit a sequence of blocks (`emitBlockLs`).
    pub fn emit_block_ls(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        let list = cx.fd.graph.blocks.components(bl).to_vec();
        if self.is_set(modifiers::ONLY_BRANCH) {
            if let Some(&last) = list.last() {
                self.emit_block(cx, last)?;
            }
            return Ok(());
        }
        let size = list.len();
        if size == 0 {
            return Ok(());
        }
        let mut i = 0;
        let mut subbl = list[i];
        i += 1;
        let id1 = self.lang.emit.begin_block(cx.fd.graph.blocks[subbl].index());
        if i == size {
            self.emit_block(cx, subbl)?;
            self.lang.emit.end_block(id1);
            return Ok(());
        }
        self.lang.push_mod();
        if !self.is_set(modifiers::FLAT) {
            self.lang.set_mod(modifiers::NO_BRANCH);
        }
        let result = (|| -> CoreResult<()> {
            let (blocks, obank) = (&cx.fd.graph.blocks, &cx.fd.graph.ir.obank);
            let next = blocks.next_in_flow(subbl, obank);
            if Some(list[i]) != next {
                self.lang.push_mod();
                self.lang.set_mod(modifiers::NOFALLTHRU);
                let r = self.emit_block(cx, subbl);
                self.lang.pop_mod();
                r?;
            } else {
                self.emit_block(cx, subbl)?;
            }
            self.lang.emit.end_block(id1);
            while i < size - 1 {
                subbl = list[i];
                i += 1;
                let id2 = self.lang.emit.begin_block(cx.fd.graph.blocks[subbl].index());
                let next = cx.fd.graph.blocks.next_in_flow(subbl, &cx.fd.graph.ir.obank);
                if Some(list[i]) != next {
                    self.lang.push_mod();
                    self.lang.set_mod(modifiers::NOFALLTHRU);
                    let r = self.emit_block(cx, subbl);
                    self.lang.pop_mod();
                    r?;
                } else {
                    self.emit_block(cx, subbl)?;
                }
                self.lang.emit.end_block(id2);
            }
            Ok(())
        })();
        self.lang.pop_mod();
        result?;
        subbl = list[i]; // The final block
        let id3 = self.lang.emit.begin_block(cx.fd.graph.blocks[subbl].index());
        self.emit_block(cx, subbl)?; // Pass original no_branch state
        self.lang.emit.end_block(id3);
        Ok(())
    }

    /// Emit the two conditions of a `&&` or `||` block (`emitBlockCondition`).
    pub fn emit_block_condition(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        // FIXME in C++: get rid of parens and properly emit && and ||
        let (first, second) = (Self::component(cx, bl, 0)?, Self::component(cx, bl, 1)?);
        if self.is_set(modifiers::NO_BRANCH) {
            let id = self.lang.emit.begin_block(cx.fd.graph.blocks[first].index());
            self.emit_block(cx, first)?;
            self.lang.emit.end_block(id);
            return Ok(());
        }
        if self.is_set(modifiers::ONLY_BRANCH) || self.is_set(modifiers::COMMA_SEPARATE) {
            let id = self.lang.emit.open_paren(OPEN_PAREN, 0);
            self.emit_block(cx, first)?;
            self.lang.push_mod();
            self.lang.unset_mod(modifiers::ONLY_BRANCH);
            // Notice comma_separate placed only on second block
            self.lang.set_mod(modifiers::COMMA_SEPARATE);
            // Set up OpToken so it is emitted as if on the stack
            let tok = if cx.fd.graph.blocks.condition_opcode(bl) == Some(OpCode::CpuiBoolAnd) {
                &BOOLEAN_AND
            } else {
                &BOOLEAN_OR
            };
            self.lang.emit_free_op(tok);
            let id2 = self.lang.emit.open_paren(OPEN_PAREN, 0);
            let result = self.emit_block(cx, second);
            self.lang.emit.close_paren(CLOSE_PAREN, id2);
            self.lang.pop_mod();
            result?;
            self.lang.emit.close_paren(CLOSE_PAREN, id);
        }
        Ok(())
    }

    /// Emit an if or if/else block (`emitBlockIf`), merging `else` and `if` into `else if` through
    /// the pending brace.
    pub fn emit_block_if(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        let ticket = if self.is_set(modifiers::PENDING_BRACE) {
            Some(self.lang.emit.set_pending_print(PendPrint::Brace {
                brace: OPEN_CURLY.to_string(),
                style: self.option_brace_ifelse,
            }))
        } else {
            None
        };
        // if block never prints final branch so no_branch and only_branch don't matter and
        // shouldn't be passed automatically to the subblocks
        self.lang.push_mod();
        self.lang.unset_mod(modifiers::NO_BRANCH | modifiers::ONLY_BRANCH | modifiers::PENDING_BRACE);
        let result = self.emit_block_if_body(cx, bl, ticket);
        self.lang.pop_mod();
        result?;
        if let Some(t) = ticket {
            let id = self.lang.emit.take_indent_id(t);
            if id >= 0 {
                self.lang.emit.close_brace_indent(CLOSE_CURLY, id);
            }
        }
        Ok(())
    }

    fn emit_block_if_body(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        bl: BlockId,
        ticket: Option<crate::decompiler::core::print::emit::PendTicket>,
    ) -> CoreResult<()> {
        let list = cx.fd.graph.blocks.components(bl).to_vec();
        let cond_block = *list.first().ok_or_else(|| CoreError::low("If block has no condition"))?;
        let no_exit = cx.fd.graph.blocks[bl].block_type() == BlockType::IfNoExit;
        self.lang.push_mod();
        self.lang.set_mod(modifiers::NO_BRANCH);
        let r = self.emit_block(cx, cond_block);
        self.lang.pop_mod();
        r?;
        self.emit_comment_block_tree(cx, Some(cond_block))?;
        if ticket.is_some_and(|t| self.lang.emit.has_pending_print(t)) {
            // If we issued a brace but it did not emit
            self.lang.emit.cancel_pending_print(); // Cancel the brace in order to have "else if" syntax
            self.lang.emit.spaces(1, 0);
        } else {
            self.lang.emit.tag_line(); // Otherwise start the "if" on a new line
        }
        let op = Self::last_op(cx, cond_block);
        let oref = Self::op_ref(cx, op);
        self.lang.emit.tag_op(KEYWORD_IF, SyntaxHighlight::Keyword, oref);
        self.lang.emit.spaces(1, 0);
        self.lang.push_mod();
        self.lang.set_mod(modifiers::ONLY_BRANCH);
        let r = self.emit_block(cx, cond_block);
        self.lang.pop_mod();
        r?;
        if let Some(target) = cx.fd.graph.blocks.if_goto_target(bl) {
            self.lang.emit.spaces(1, 0);
            let gototype = cx.fd.graph.blocks.if_goto_type(bl).unwrap_or(block_flags::GOTO_GOTO);
            self.emit_goto_statement(cx, cond_block, Some(target), gototype)?;
        } else {
            self.lang.set_mod(modifiers::NO_BRANCH);
            let id = self.lang.emit.open_brace_indent(OPEN_CURLY, self.option_brace_ifelse);
            let then_block = *list.get(1).ok_or_else(|| CoreError::low("If block has no body"))?;
            let id1 = self.lang.emit.begin_block(cx.fd.graph.blocks[then_block].index());
            self.emit_block(cx, then_block)?;
            self.lang.emit.end_block(id1);
            self.lang.emit.close_brace_indent(CLOSE_CURLY, id);
            if list.len() == 3 && !no_exit {
                self.lang.emit.tag_line();
                self.lang.emit.print(KEYWORD_ELSE, SyntaxHighlight::Keyword);
                let else_block = list[2];
                if cx.fd.graph.blocks[else_block].block_type() == BlockType::If {
                    // Attempt to merge the "else" and "if" syntax
                    self.lang.set_mod(modifiers::PENDING_BRACE);
                    let id2 = self.lang.emit.begin_block(cx.fd.graph.blocks[else_block].index());
                    self.emit_block(cx, else_block)?;
                    self.lang.emit.end_block(id2);
                } else {
                    let id2 = self.lang.emit.open_brace_indent(OPEN_CURLY, self.option_brace_ifelse);
                    let id3 = self.lang.emit.begin_block(cx.fd.graph.blocks[else_block].index());
                    self.emit_block(cx, else_block)?;
                    self.lang.emit.end_block(id3);
                    self.lang.emit.close_brace_indent(CLOSE_CURLY, id2);
                }
            } else if no_exit {
                // Since the first body does not exit, we don't need an "else" and curly braces for
                // the body on the alternate path
                let follow_block = *list.get(2).ok_or_else(|| CoreError::low("If (no exit) block has no second body"))?;
                let id2 = self.lang.emit.begin_block(cx.fd.graph.blocks[follow_block].index());
                self.emit_block(cx, follow_block)?;
                self.lang.emit.end_block(id2);
            }
        }
        Ok(())
    }

    /// Emit a while-do block that has an initializer and an iterator as a `for` loop
    /// (`emitForLoop`).
    pub fn emit_for_loop(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        self.lang.push_mod();
        self.lang.unset_mod(modifiers::NO_BRANCH | modifiers::ONLY_BRANCH);
        let result = self.emit_for_loop_body(cx, bl);
        self.lang.pop_mod();
        result
    }

    fn emit_for_loop_body(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        self.emit_any_label_statement(cx, bl)?;
        let cond_block = Self::component(cx, bl, 0)?;
        self.emit_comment_block_tree(cx, Some(cond_block))?;
        self.lang.emit.tag_line();
        let oref = Self::op_ref(cx, Self::last_op(cx, cond_block));
        self.lang.emit.tag_op(KEYWORD_FOR, SyntaxHighlight::Keyword, oref);
        self.lang.emit.spaces(1, 0);
        let id1 = self.lang.emit.open_paren(OPEN_PAREN, 0);
        self.lang.push_mod();
        self.lang.set_mod(modifiers::COMMA_SEPARATE);
        let data = cx.fd.graph.blocks.while_do_data(bl).copied().unwrap_or_default();
        let inner = (|| -> CoreResult<()> {
            if let Some(op) = data.initialize_op {
                // Emit the (optional) initializer statement
                let id3 = self.lang.emit.begin_statement(Self::op_ref(cx, Some(op)));
                self.emit_expression(cx, op)?;
                self.lang.emit.end_statement(id3);
            }
            self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
            self.lang.emit.spaces(1, 0);
            self.emit_block(cx, cond_block)?; // Emit the conditional statement
            self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
            self.lang.emit.spaces(1, 0);
            let op = data.iterate_op.ok_or_else(|| CoreError::low("For loop has no iterate statement"))?;
            let id4 = self.lang.emit.begin_statement(Self::op_ref(cx, Some(op))); // Emit the iterator statement
            self.emit_expression(cx, op)?;
            self.lang.emit.end_statement(id4);
            Ok(())
        })();
        self.lang.pop_mod();
        inner?;
        self.lang.emit.close_paren(CLOSE_PAREN, id1);
        let indent = self.lang.emit.open_brace_indent(OPEN_CURLY, self.option_brace_loop);
        self.lang.set_mod(modifiers::NO_BRANCH); // Dont print goto at bottom of clause
        let body = Self::component(cx, bl, 1)?;
        let id2 = self.lang.emit.begin_block(cx.fd.graph.blocks[body].index());
        self.emit_block(cx, body)?;
        self.lang.emit.end_block(id2);
        self.lang.emit.close_brace_indent(CLOSE_CURLY, indent);
        Ok(())
    }

    /// Emit a while-do block, as `while(cond) {` or, when the condition block is too complicated,
    /// `while( true ) { ...; if (cond) break; ...` (`emitBlockWhileDo`).
    pub fn emit_block_while_do(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        if cx.fd.graph.blocks.while_do_data(bl).is_some_and(|d| d.iterate_op.is_some()) {
            return self.emit_for_loop(cx, bl);
        }
        // whiledo block NEVER prints final branch
        self.lang.push_mod();
        self.lang.unset_mod(modifiers::NO_BRANCH | modifiers::ONLY_BRANCH);
        let result = self.emit_while_do_body(cx, bl);
        self.lang.pop_mod();
        result
    }

    fn emit_while_do_body(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        self.emit_any_label_statement(cx, bl)?;
        let cond_block = Self::component(cx, bl, 0)?;
        let op = Self::last_op(cx, cond_block);
        let oref = Self::op_ref(cx, op);
        let indent;
        if cx.fd.graph.blocks.has_overflow_syntax(bl) {
            // Print conditional block as
            //     while( true ) {
            //       conditionbody ...
            //       if (conditionalbranch) break;
            self.lang.emit.tag_line();
            self.lang.emit.tag_op(KEYWORD_WHILE, SyntaxHighlight::Keyword, oref);
            let id1 = self.lang.emit.open_paren(OPEN_PAREN, 0);
            self.lang.emit.spaces(1, 0);
            self.lang.emit.print(KEYWORD_TRUE, SyntaxHighlight::Const);
            self.lang.emit.spaces(1, 0);
            self.lang.emit.close_paren(CLOSE_PAREN, id1);
            indent = self.lang.emit.open_brace_indent(OPEN_CURLY, self.option_brace_loop);
            self.lang.push_mod();
            self.lang.set_mod(modifiers::NO_BRANCH);
            let r = self.emit_block(cx, cond_block);
            self.lang.pop_mod();
            r?;
            self.emit_comment_block_tree(cx, Some(cond_block))?;
            self.lang.emit.tag_line();
            self.lang.emit.tag_op(KEYWORD_IF, SyntaxHighlight::Keyword, oref);
            self.lang.emit.spaces(1, 0);
            self.lang.push_mod();
            self.lang.set_mod(modifiers::ONLY_BRANCH);
            let r = self.emit_block(cx, cond_block);
            self.lang.pop_mod();
            r?;
            self.lang.emit.spaces(1, 0);
            self.emit_goto_statement(cx, cond_block, None, block_flags::BREAK_GOTO)?;
        } else {
            // Print conditional block "normally" as
            //     while(condition) {
            self.emit_comment_block_tree(cx, Some(cond_block))?;
            self.lang.emit.tag_line();
            self.lang.emit.tag_op(KEYWORD_WHILE, SyntaxHighlight::Keyword, oref);
            self.lang.emit.spaces(1, 0);
            let id1 = self.lang.emit.open_paren(OPEN_PAREN, 0);
            self.lang.push_mod();
            self.lang.set_mod(modifiers::COMMA_SEPARATE);
            let r = self.emit_block(cx, cond_block);
            self.lang.pop_mod();
            r?;
            self.lang.emit.close_paren(CLOSE_PAREN, id1);
            indent = self.lang.emit.open_brace_indent(OPEN_CURLY, self.option_brace_loop);
        }
        self.lang.set_mod(modifiers::NO_BRANCH); // Dont print goto at bottom of clause
        let body = Self::component(cx, bl, 1)?;
        let id2 = self.lang.emit.begin_block(cx.fd.graph.blocks[body].index());
        self.emit_block(cx, body)?;
        self.lang.emit.end_block(id2);
        self.lang.emit.close_brace_indent(CLOSE_CURLY, indent);
        Ok(())
    }

    /// Emit a do-while block (`emitBlockDoWhile`).
    pub fn emit_block_do_while(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        // dowhile block NEVER prints final branch
        self.lang.push_mod();
        self.lang.unset_mod(modifiers::NO_BRANCH | modifiers::ONLY_BRANCH);
        let result = (|| -> CoreResult<()> {
            self.emit_any_label_statement(cx, bl)?;
            self.lang.emit.tag_line();
            self.lang.emit.print(KEYWORD_DO, SyntaxHighlight::Keyword);
            let id = self.lang.emit.open_brace_indent(OPEN_CURLY, self.option_brace_loop);
            let body = Self::component(cx, bl, 0)?;
            self.lang.push_mod();
            let id2 = self.lang.emit.begin_block(cx.fd.graph.blocks[body].index());
            self.lang.set_mod(modifiers::NO_BRANCH);
            let r = self.emit_block(cx, body);
            self.lang.emit.end_block(id2);
            self.lang.pop_mod();
            r?;
            self.lang.emit.close_brace_indent(CLOSE_CURLY, id);
            self.lang.emit.spaces(1, 0);
            let oref = Self::op_ref(cx, Self::last_op(cx, body));
            self.lang.emit.tag_op(KEYWORD_WHILE, SyntaxHighlight::Keyword, oref);
            self.lang.emit.spaces(1, 0);
            self.lang.set_mod(modifiers::ONLY_BRANCH);
            self.emit_block(cx, body)?;
            self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
            Ok(())
        })();
        self.lang.pop_mod();
        result
    }

    /// Emit an infinite loop, `do { ... } while( true );` (`emitBlockInfLoop`).
    pub fn emit_block_inf_loop(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        self.lang.push_mod();
        self.lang.unset_mod(modifiers::NO_BRANCH | modifiers::ONLY_BRANCH);
        let result = (|| -> CoreResult<()> {
            self.emit_any_label_statement(cx, bl)?;
            self.lang.emit.tag_line();
            self.lang.emit.print(KEYWORD_DO, SyntaxHighlight::Keyword);
            let id = self.lang.emit.open_brace_indent(OPEN_CURLY, self.option_brace_loop);
            let body = Self::component(cx, bl, 0)?;
            let id1 = self.lang.emit.begin_block(cx.fd.graph.blocks[body].index());
            self.emit_block(cx, body)?;
            self.lang.emit.end_block(id1);
            self.lang.emit.close_brace_indent(CLOSE_CURLY, id);
            self.lang.emit.spaces(1, 0);
            let oref = Self::op_ref(cx, Self::last_op(cx, body));
            self.lang.emit.tag_op(KEYWORD_WHILE, SyntaxHighlight::Keyword, oref);
            let id2 = self.lang.emit.open_paren(OPEN_PAREN, 0);
            self.lang.emit.spaces(1, 0);
            self.lang.emit.print(KEYWORD_TRUE, SyntaxHighlight::Const);
            self.lang.emit.spaces(1, 0);
            self.lang.emit.close_paren(CLOSE_PAREN, id2);
            self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
            Ok(())
        })();
        self.lang.pop_mod();
        result
    }

    /// The data-type of the variable a switch selects on (`BlockSwitch::getSwitchType`): the
    /// input of its `BRANCHIND` as that op reads it. `None` for a switch with no jump table.
    fn switch_type(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<Option<TypeId>> {
        let Some(op) = cx.fd.graph.blocks.switch_data(bl).and_then(|d| d.jump.as_ref()).and_then(|j| j.indirect_op) else {
            return Ok(None);
        };
        let vn = cx.input(op, 0)?;
        Ok(Some(Self::high_type_read(cx, vn, Some(op))?))
    }

    /// Emit the `case` and `default` labels of one case block of a switch (`emitSwitchCase`).
    pub fn emit_switch_case(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, casenum: usize, switchbl: BlockId) -> CoreResult<()> {
        let ct = self.switch_type(cx, switchbl)?;
        let casebl = cx
            .fd
            .graph
            .blocks
            .case_block(switchbl, casenum)
            .ok_or_else(|| CoreError::low("No such case block"))?;
        let op = Self::first_op(cx, casebl);
        let oref = Self::op_ref(cx, op);
        if cx.fd.graph.blocks.is_default_case(switchbl, casenum) {
            let val = cx.fd.graph.blocks.case_label(switchbl, casenum, 0).unwrap_or(0);
            self.lang.emit.tag_line();
            self.lang.emit.tag_case_label(KEYWORD_DEFAULT, SyntaxHighlight::Keyword, oref, val);
            self.lang.emit.print(COLON, SyntaxHighlight::NoColor);
        } else {
            let num = cx.fd.graph.blocks.num_case_labels(switchbl, casenum);
            let Some(ct) = ct else { return Ok(()) };
            let mut display_format = cx.fd.graph.blocks.switch_display_format(switchbl);
            if display_format == 0 {
                display_format = cx.types().get(ct).display_format();
            }
            for i in 0..num {
                let val = cx.fd.graph.blocks.case_label(switchbl, casenum, i).unwrap_or(0);
                self.lang.emit.tag_line();
                self.lang.emit.print(KEYWORD_CASE, SyntaxHighlight::Keyword);
                self.lang.emit.spaces(1, 0);
                self.push_constant(cx, val, ct, AtomType::CaseToken, None, op, display_format)?;
                self.recurse(cx)?;
                self.lang.emit.print(COLON, SyntaxHighlight::NoColor);
            }
        }
        Ok(())
    }

    /// Emit a switch block: the selector, then each case at one more indent, with `break`
    /// statements for cases that leave the switch (`emitBlockSwitch`).
    pub fn emit_block_switch(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        self.lang.push_mod();
        self.lang.unset_mod(modifiers::NO_BRANCH | modifiers::ONLY_BRANCH);
        let result = self.emit_switch_body(cx, bl);
        self.lang.pop_mod();
        result
    }

    fn emit_switch_body(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        let switch_block = Self::component(cx, bl, 0)?;
        self.lang.push_mod();
        self.lang.set_mod(modifiers::NO_BRANCH);
        let r = self.emit_block(cx, switch_block);
        self.lang.pop_mod();
        r?;
        self.lang.emit.tag_line();
        self.lang.push_mod();
        self.lang.set_mod(modifiers::ONLY_BRANCH | modifiers::COMMA_SEPARATE);
        let r = self.emit_block(cx, switch_block);
        self.lang.pop_mod();
        r?;
        self.lang.emit.open_brace(OPEN_CURLY, self.option_brace_switch);
        let ncases = cx.fd.graph.blocks.num_case_blocks(bl);
        for i in 0..ncases {
            self.emit_switch_case(cx, i, bl)?;
            let id = self.lang.emit.start_indent();
            let gototype = cx.fd.graph.blocks.case_goto_type(bl, i);
            let case_block = cx.fd.graph.blocks.case_block(bl, i).ok_or_else(|| CoreError::low("No such case block"))?;
            if gototype != 0 {
                self.lang.emit.tag_line();
                self.emit_goto_statement(cx, switch_block, Some(case_block), gototype)?;
            } else {
                let id2 = self.lang.emit.begin_block(cx.fd.graph.blocks[case_block].index());
                self.emit_block(cx, case_block)?;
                if cx.fd.graph.blocks.is_case_exit(bl, i) && i != ncases - 1 {
                    // Blocks that formally exit the switch need an explicit break statement
                    self.lang.emit.tag_line();
                    self.emit_goto_statement(cx, case_block, None, block_flags::BREAK_GOTO)?;
                }
                self.lang.emit.end_block(id2);
            }
            self.lang.emit.stop_indent(id);
        }
        self.lang.emit.tag_line();
        self.lang.emit.print(CLOSE_CURLY, SyntaxHighlight::NoColor);
        Ok(())
    }

    /// Emit a statement representing an unstructured branch from `bl` to `exp_bl`: `goto` with a
    /// label, `break` or `continue` (`emitGotoStatement`).
    pub fn emit_goto_statement(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        bl: BlockId,
        exp_bl: Option<BlockId>,
        gototype: u32,
    ) -> CoreResult<()> {
        let oref = Self::op_ref(cx, Self::last_op(cx, bl));
        let id = self.lang.emit.begin_statement(oref);
        match gototype {
            block_flags::BREAK_GOTO => self.lang.emit.print(KEYWORD_BREAK, SyntaxHighlight::Keyword),
            block_flags::CONTINUE_GOTO => self.lang.emit.print(KEYWORD_CONTINUE, SyntaxHighlight::Keyword),
            block_flags::GOTO_GOTO => {
                self.lang.emit.print(KEYWORD_GOTO, SyntaxHighlight::Keyword);
                self.lang.emit.spaces(1, 0);
                if let Some(target) = exp_bl {
                    self.emit_label(cx, target)?;
                }
            }
            _ => {}
        }
        self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
        self.lang.emit.end_statement(id);
        Ok(())
    }

    /// Emit the label of a block as a single token: a code label registered at the entry address
    /// or a generated `code_<address>` (`emitLabel`).
    pub fn emit_label(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        let blocks = &cx.fd.graph.blocks;
        let Some(front) = blocks.get_front_leaf(bl) else { return Ok(()) };
        let bb = blocks
            .sub_block(front, 0)
            .ok_or_else(|| CoreError::low("Copy block has no basic block"))?;
        let addr = blocks.entry_addr(bb, &cx.fd.graph.ir.obank);
        let spc = SpaceTag::of(cx.env.arch.spaces().space(addr.space));
        let off = addr.offset;
        let flags = &blocks[bb];
        if !flags.has_special_label() && flags.block_type() == BlockType::Basic {
            if let Some(scope) = cx.fd.scope_local() {
                if let Some(sym) = cx.env.fetch_code_label(scope, &addr)? {
                    let name = cx.env.db.symbol(sym).display_name().to_string();
                    self.lang.emit.tag_label(&name, SyntaxHighlight::NoColor, &spc, off);
                    return Ok(());
                }
            }
        }
        let spaces = cx.env.arch.spaces();
        let mut lb = String::new();
        if flags.is_joined() {
            lb.push_str("joined_");
        } else if flags.is_duplicated() {
            lb.push_str("dup_");
        } else {
            lb.push_str("code_");
        }
        lb.push(addr.shortcut(spaces));
        addr.print_raw(spaces, &mut lb).map_err(|_| CoreError::low("Failed to print an address"))?;
        self.lang.emit.tag_label(&lb, SyntaxHighlight::NoColor, &spc, off);
        Ok(())
    }

    /// If the block is the destination of a `goto`, emit its label followed by `:`
    /// (`emitLabelStatement`).
    pub fn emit_label_statement(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        if self.is_set(modifiers::ONLY_BRANCH) {
            return Ok(());
        }
        if self.is_set(modifiers::FLAT) {
            // Printing flat version
            if !cx.fd.graph.blocks.is_jump_target(bl) {
                return Ok(()); // Print all jump targets
            }
        } else {
            // Printing structured version: only labels that have unstructured jump to them
            if !cx.fd.graph.blocks[bl].is_unstructured_target() {
                return Ok(());
            }
            if cx.fd.graph.blocks[bl].block_type() != BlockType::Copy {
                return Ok(());
            }
        }
        self.lang.emit.tag_line_indent(0);
        self.emit_label(cx, bl)?;
        self.lang.emit.print(COLON, SyntaxHighlight::NoColor);
        Ok(())
    }

    /// Emit the label of any kind of block, found through the entry basic block
    /// (`emitAnyLabelStatement`).
    pub fn emit_any_label_statement(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, bl: BlockId) -> CoreResult<()> {
        if cx.fd.graph.blocks[bl].is_label_bump_up() {
            return Ok(()); // Label printed by someone else
        }
        let Some(front) = cx.fd.graph.blocks.get_front_leaf(bl) else { return Ok(()) };
        self.emit_label_statement(cx, front)
    }
}
