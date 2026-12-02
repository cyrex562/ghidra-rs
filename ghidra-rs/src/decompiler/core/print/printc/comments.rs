//! Comments in the C output: the sorter's view of a function (`Funcdata` as a [`CommentContext`])
//! and the three emitters `emitCommentGroup`, `emitCommentBlockTree` and `emitCommentFuncHeader`.

use crate::decompiler::core::comment::{
    comment_type, header_kind, Comment, CommentContext, CommentDatabase, CommentOp, OpsNear,
};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncOpContext, Funcdata};
use crate::decompiler::core::ir::{BlockId, BlockKind, BlockType, OpId};

use crate::decompiler::core::print::emit::Emit;

use super::PrintC;

impl Funcdata {
    /// The sorter's description of an op: where it is and whether its block holds `addr`.
    fn comment_op(&self, op: OpId, addr: &Address) -> CommentOp {
        let o = &self.graph.ir.obank[op];
        let block = o.parent();
        CommentOp {
            addr: o.addr(),
            order: o.order(),
            block: block.map(|b| self.graph.blocks[b].index()),
            block_contains: block.is_some_and(|b| self.graph.blocks.contains_addr(b, *addr)),
        }
    }
}

impl CommentContext for Funcdata {
    fn function_address(&self) -> Address {
        self.address()
    }

    fn ops_near(&self, addr: &Address) -> OpsNear {
        let obank = &self.graph.ir.obank;
        let mut from = obank.iter_from_addr(*addr);
        let at_or_after = from.next();
        let before = match at_or_after {
            // the op just before the first op at or after the address in the op tree
            Some(first) => obank.iter_all().take_while(|&o| o != first).last(),
            None => obank.iter_all().last(),
        };
        OpsNear {
            at_or_after: at_or_after.map(|o| self.comment_op(o, addr)),
            before: before.map(|o| self.comment_op(o, addr)),
        }
    }
}

impl PrintC {
    /// The comments the printer may emit (`Architecture::commentdb`).
    pub fn comments(&self) -> &CommentDatabase {
        &self.commentdb
    }

    /// Replace the comments the printer may emit. A function prints no comments until its
    /// comments are given here.
    pub fn set_comments(&mut self, db: CommentDatabase) {
        self.commentdb = db;
    }

    /// Collect any comment lines the sorter has associated with a statement rooted at a given op
    /// (`None` for whatever remains of the block) and emit them using the comment delimiters
    /// (`emitCommentGroup`).
    pub(crate) fn emit_comment_group(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, op: Option<OpId>) -> CoreResult<()> {
        let landmark = match op {
            Some(o) => {
                let parent = cx.fd.graph.ir.obank[o]
                    .parent()
                    .ok_or_else(|| CoreError::low("Op has no parent block"))?;
                Some((cx.fd.graph.blocks[parent].index(), cx.fd.graph.ir.obank[o].order()))
            }
            None => None,
        };
        self.commsorter.setup_op_list(landmark);
        while self.commsorter.has_next() {
            let Some(key) = self.commsorter.next_comment() else { break };
            let Some(comm) = self.commentdb.get(&key) else { continue };
            if comm.is_emitted() || (self.lang.instr_comment_type & comm.comment_type()) == 0 {
                continue;
            }
            let comm = comm.clone();
            self.emit_line_comment(cx, -1, &comm);
            if let Some(original) = self.commentdb.get(&key) {
                original.set_emitted(true);
            }
        }
        Ok(())
    }

    /// Print a comment as a single line with the language's delimiters (`emitLineComment`).
    pub(crate) fn emit_line_comment(&mut self, cx: &FuncOpContext<'_, '_, '_>, indent: i32, comm: &Comment) {
        self.lang.emit_line_comment(indent, comm, cx.env.arch.spaces());
    }

    /// Print the comments of every basic block in the subtree: where statements of several blocks
    /// go on one line, a normal comment would land in the middle of that line
    /// (`emitCommentBlockTree`).
    pub(crate) fn emit_comment_block_tree(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        bl: Option<BlockId>,
    ) -> CoreResult<()> {
        let Some(mut bl) = bl else { return Ok(()) };
        let mut btype = cx.fd.graph.blocks[bl].block_type();
        if btype == BlockType::Copy {
            let Some(sub) = cx.fd.graph.blocks.sub_block(bl, 0) else { return Ok(()) };
            bl = sub;
            btype = cx.fd.graph.blocks[bl].block_type();
        }
        if btype == BlockType::Plain {
            return Ok(());
        }
        if btype != BlockType::Basic {
            let subs: Vec<BlockId> = match cx.fd.graph.blocks[bl].kind() {
                BlockKind::Copy(_) | BlockKind::Plain | BlockKind::Basic(_) => Vec::new(),
                k => k.list().cloned().unwrap_or_default(),
            };
            for sub in subs {
                self.emit_comment_block_tree(cx, Some(sub))?;
            }
            return Ok(());
        }
        let index = cx.fd.graph.blocks[bl].index();
        self.commsorter.setup_block_list(index);
        self.emit_comment_group(cx, None) // Emit any comments for the block
    }

    /// Collect all comment lines marked as header comments for the function and emit them
    /// (`emitCommentFuncHeader`).
    pub(crate) fn emit_comment_func_header(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<()> {
        let mut extralinebreak = false;
        self.commsorter.setup_header(header_kind::BASIC);
        while self.commsorter.has_next() {
            let Some(key) = self.commsorter.next_comment() else { break };
            let Some(comm) = self.commentdb.get(&key) else { continue };
            if comm.is_emitted() || (self.lang.head_comment_type & comm.comment_type()) == 0 {
                continue;
            }
            let comm = comm.clone();
            self.emit_line_comment(cx, 0, &comm);
            if let Some(original) = self.commentdb.get(&key) {
                original.set_emitted(true);
            }
            extralinebreak = true;
        }
        let entry = cx.fd.address();
        if self.option_unplaced {
            if extralinebreak {
                self.lang.emit.tag_line();
            }
            extralinebreak = false;
            self.commsorter.setup_header(header_kind::UNPLACED);
            while self.commsorter.has_next() {
                let Some(key) = self.commsorter.next_comment() else { break };
                let Some(comm) = self.commentdb.get(&key) else { continue };
                if comm.is_emitted() {
                    continue;
                }
                let comm = comm.clone();
                if !extralinebreak {
                    let label = Comment::new(
                        comment_type::WARNINGHEADER,
                        entry,
                        entry,
                        0,
                        "Comments that could not be placed in the function body:",
                    );
                    self.emit_line_comment(cx, 0, &label);
                    extralinebreak = true;
                }
                self.emit_line_comment(cx, 1, &comm);
                if let Some(original) = self.commentdb.get(&key) {
                    original.set_emitted(true);
                }
            }
        }
        if self.option_nocasts {
            if extralinebreak {
                self.lang.emit.tag_line();
            }
            let comm = Comment::new(
                comment_type::WARNINGHEADER,
                entry,
                entry,
                0,
                "DISPLAY WARNING: Type casts are NOT being printed",
            );
            self.emit_line_comment(cx, 0, &comm);
            extralinebreak = true;
        }
        if extralinebreak {
            self.lang.emit.tag_line(); // Extra linebreak if comment exists
        }
        Ok(())
    }
}
