//! Comments attached to code, the database holding them and the sorter that places them in the
//! printed function (`comment.hh/.cc`, `comment_ghidra.hh/.cc`).
//!
//! See `docs/decompiler-shapes.md`, section C1: the two database classes are one
//! [`CommentDatabase`] with a [`CommentBacking`], comments are addressed by [`CommentKey`] instead
//! of pointer, and the sorter reads the function through the small [`CommentContext`] trait.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{ATTRIB_CONTENT, ATTRIB_TYPE, ELEM_COMMENT, ELEM_COMMENTDB, ELEM_TEXT};

use super::address::Address;
use super::arch::DecompilerProgram;
use super::error::{CoreError, CoreResult};
use super::space_manager::{AddrSpaceManager, RegisterLookup};

/// The property bits of a comment (`Comment::comment_type`).
pub mod comment_type {
    /// The first user defined property (an end-of-line comment).
    pub const USER1: u32 = 1;
    /// The second user defined property (a comment before the code).
    pub const USER2: u32 = 2;
    /// The third user defined property (a comment after the code).
    pub const USER3: u32 = 4;
    /// The comment should be displayed in the function header.
    pub const HEADER: u32 = 8;
    /// The comment is auto-generated to alert the user.
    pub const WARNING: u32 = 16;
    /// The comment is auto-generated and should be in the header.
    pub const WARNINGHEADER: u32 = 32;
}

/// A comment attached to an address inside a function (`Comment`).
#[derive(Debug)]
pub struct Comment {
    type_: u32,
    uniq: i32,
    funcaddr: Address,
    addr: Address,
    text: String,
    emitted: AtomicBool,
}

impl Clone for Comment {
    fn clone(&self) -> Self {
        Comment {
            type_: self.type_,
            uniq: self.uniq,
            funcaddr: self.funcaddr,
            addr: self.addr,
            text: self.text.clone(),
            emitted: AtomicBool::new(self.is_emitted()),
        }
    }
}

impl Comment {
    /// Construct a comment: `tp` is the set of properties (0 for none), `fad` the address of the
    /// function containing the comment, `ad` the address of the instruction it belongs to, `uq`
    /// the sub-identifier that keeps comments at one address distinct, `txt` the body.
    pub fn new(tp: u32, fad: Address, ad: Address, uq: i32, txt: impl Into<String>) -> Self {
        Comment {
            type_: tp,
            uniq: uq,
            funcaddr: fad,
            addr: ad,
            text: txt.into(),
            emitted: AtomicBool::new(false),
        }
    }

    /// Mark that the comment has (or has not) been emitted (`setEmitted`).
    pub fn set_emitted(&self, val: bool) {
        self.emitted.store(val, Ordering::Relaxed);
    }

    /// Has the comment already been emitted (`isEmitted`)?
    pub fn is_emitted(&self) -> bool {
        self.emitted.load(Ordering::Relaxed)
    }

    /// The properties of the comment (`getType`).
    pub fn comment_type(&self) -> u32 {
        self.type_
    }

    /// The address of the function containing the comment (`getFuncAddr`).
    pub fn func_addr(&self) -> Address {
        self.funcaddr
    }

    /// The address the comment is attached to (`getAddr`).
    pub fn addr(&self) -> Address {
        self.addr
    }

    /// The sub-sorting index (`getUniq`).
    pub fn uniq(&self) -> i32 {
        self.uniq
    }

    /// The body of the comment (`getText`).
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The key that identifies the comment in a database.
    pub fn key(&self) -> CommentKey {
        CommentKey {
            func: self.funcaddr,
            addr: self.addr,
            uniq: self.uniq,
        }
    }

    /// Encode the comment as a `<comment>` element (`encode`).
    ///
    /// # Errors
    /// An unknown comment property, or a failure of the encoder.
    pub fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        let tpname = Comment::decode_comment_type(self.type_)?;
        encoder.open_element(ELEM_COMMENT)?;
        encoder.write_string(ATTRIB_TYPE, tpname)?;
        self.funcaddr.encode(encoder, mgr)?;
        self.addr.encode(encoder, mgr)?;
        encoder.open_element(ELEM_TEXT)?;
        encoder.write_string(ATTRIB_CONTENT, &self.text)?;
        encoder.close_element(ELEM_TEXT)?;
        encoder.close_element(ELEM_COMMENT)?;
        Ok(())
    }

    /// Decode a `<comment>` element (`decode`). The comment is not yet part of a database, so its
    /// `uniq` is 0.
    ///
    /// # Errors
    /// A malformed element or an unknown comment property.
    pub fn decode(decoder: &dyn Decoder, mgr: &mut AddrSpaceManager, regs: &dyn RegisterLookup) -> CoreResult<Comment> {
        let elem_id = decoder.open_element_with_id(ELEM_COMMENT)?;
        let type_ = Comment::encode_comment_type(&decoder.read_string_with_id(ATTRIB_TYPE)?)?;
        let funcaddr = Address::decode(decoder, mgr, regs)?;
        let addr = Address::decode(decoder, mgr, regs)?;
        let mut text = String::new();
        let sub_id = decoder.peek_element()?;
        if sub_id != 0 {
            decoder.open_element()?;
            text = decoder.read_string_with_id(ATTRIB_CONTENT)?;
            decoder.close_element(sub_id)?;
        }
        decoder.close_element(elem_id)?;
        Ok(Comment::new(type_, funcaddr, addr, 0, text))
    }

    /// Convert the name of a single comment property to the property (`encodeCommentType`).
    ///
    /// # Errors
    /// The name is not a property.
    pub fn encode_comment_type(name: &str) -> CoreResult<u32> {
        match name {
            "user1" => Ok(comment_type::USER1),
            "user2" => Ok(comment_type::USER2),
            "user3" => Ok(comment_type::USER3),
            "header" => Ok(comment_type::HEADER),
            "warning" => Ok(comment_type::WARNING),
            "warningheader" => Ok(comment_type::WARNINGHEADER),
            _ => Err(CoreError::low(format!("Unknown comment type: {name}"))),
        }
    }

    /// Convert a single comment property to its name (`decodeCommentType`).
    ///
    /// # Errors
    /// The value is not exactly one property.
    pub fn decode_comment_type(val: u32) -> CoreResult<&'static str> {
        match val {
            comment_type::USER1 => Ok("user1"),
            comment_type::USER2 => Ok("user2"),
            comment_type::USER3 => Ok("user3"),
            comment_type::HEADER => Ok("header"),
            comment_type::WARNING => Ok("warning"),
            comment_type::WARNINGHEADER => Ok("warningheader"),
            _ => Err(CoreError::low("Unknown comment type")),
        }
    }
}

/// Identifies a comment in a [`CommentDatabase`]. The derived order is `CommentOrder`: by
/// function address, then address, then `uniq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CommentKey {
    /// Address of the function containing the comment.
    pub func: Address,
    /// Address the comment is attached to.
    pub addr: Address,
    /// Sub-identifier distinguishing comments at the same address.
    pub uniq: i32,
}

/// One comment as the program reports it (the content of a `<comment>` element of
/// `DecompileCallback.getComments`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramComment {
    /// The property bits ([`comment_type`]).
    pub comment_type: u32,
    /// The entry point of the function the comment belongs to.
    pub func: Address,
    /// The address the comment is attached to.
    pub addr: Address,
    /// The text of the comment.
    pub text: String,
}

/// Where the comments of a [`CommentDatabase`] come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommentBacking {
    /// A standalone container (`CommentDatabaseInternal`).
    Internal,
    /// A cache of the comments the program has for the current function
    /// (`CommentDatabaseGhidra`). The cache is filled once per function by
    /// [`CommentDatabase::fill_cache`] and must be cleared between functions.
    Program {
        /// Have the comments of the current function been fetched?
        filled: bool,
    },
}

/// A container of comments, sorted by function and address (`CommentDatabase`,
/// `CommentDatabaseInternal`, `CommentDatabaseGhidra`).
#[derive(Clone, Debug)]
pub struct CommentDatabase {
    comments: BTreeMap<CommentKey, Comment>,
    backing: CommentBacking,
}

impl CommentDatabase {
    /// An empty standalone database (`CommentDatabaseInternal`).
    pub fn new_internal() -> Self {
        CommentDatabase {
            comments: BTreeMap::new(),
            backing: CommentBacking::Internal,
        }
    }

    /// An empty database that gets its comments from the program (`CommentDatabaseGhidra`).
    pub fn new_program() -> Self {
        CommentDatabase {
            comments: BTreeMap::new(),
            backing: CommentBacking::Program { filled: false },
        }
    }

    /// Where the comments come from.
    pub fn backing(&self) -> CommentBacking {
        self.backing
    }

    /// The number of comments held.
    pub fn len(&self) -> usize {
        self.comments.len()
    }

    /// Does the database hold no comments?
    pub fn is_empty(&self) -> bool {
        self.comments.is_empty()
    }

    /// Remove every comment (`clear`). A program-backed database will fetch again.
    pub fn clear(&mut self) {
        self.comments.clear();
        if let CommentBacking::Program { filled } = &mut self.backing {
            *filled = false;
        }
    }

    /// Fetch the comments of the function at `fad` from the program, once (`fillCache`):
    /// `filter` is the set of comment kinds being printed (the header and instruction comment
    /// options of the printer, as the bitmask `DecompileCallback.getComments` takes: 1 end of line,
    /// 2 before, 4 after, 8 plate). Does nothing for a standalone database or when the function's
    /// comments were already fetched. A zero filter fetches nothing.
    ///
    /// # Errors
    /// The failure of the program query. The cache still counts as filled, as in C++.
    pub fn fill_cache(&mut self, program: &dyn DecompilerProgram, fad: &Address, filter: u32) -> CoreResult<()> {
        match &mut self.backing {
            CommentBacking::Internal => return Ok(()),
            CommentBacking::Program { filled } => {
                if *filled {
                    return Ok(());
                }
                *filled = true;
            }
        }
        if filter == 0 {
            return Ok(());
        }
        for c in program.function_comments(fad, filter)? {
            self.add_comment(c.comment_type, c.func, c.addr, c.text);
        }
        Ok(())
    }

    /// Remove every comment of the function at `fad` that has any of the properties `tp`
    /// (`clearType`).
    pub fn clear_type(&mut self, fad: &Address, tp: u32) {
        let doomed: Vec<CommentKey> = self
            .comments_of(fad)
            .filter(|(_, c)| c.comment_type() & tp != 0)
            .map(|(k, _)| *k)
            .collect();
        for k in doomed {
            self.comments.remove(&k);
        }
    }

    /// Add a comment (`addComment`). Comments at one address of one function are kept in the order
    /// they were added. Returns the key of the new comment. A program-backed database only
    /// caches it (the decompiler adds just its own `warning` comments this way).
    pub fn add_comment(&mut self, tp: u32, fad: Address, ad: Address, txt: impl Into<String>) -> CommentKey {
        let probe = CommentKey {
            func: fad,
            addr: ad,
            uniq: 65535,
        };
        // the last element less than the probe; failing that, the first element (which then is
        // not less than it)
        let candidate = self
            .comments
            .range(..probe)
            .next_back()
            .or_else(|| self.comments.iter().next())
            .map(|(k, _)| *k);
        let mut uniq = 0;
        if let Some(c) = candidate {
            if c.addr == ad && c.func == fad {
                uniq = c.uniq + 1;
            }
        }
        let comment = Comment::new(tp, fad, ad, uniq, txt);
        let key = comment.key();
        self.comments.insert(key, comment);
        key
    }

    /// Add a comment unless the same text is already attached to the address (`addCommentNoDuplicate`).
    /// Returns `true` if the comment was added.
    pub fn add_comment_no_duplicate(&mut self, tp: u32, fad: Address, ad: Address, txt: &str) -> bool {
        let probe = CommentKey {
            func: fad,
            addr: ad,
            uniq: 65535,
        };
        let mut uniq = 0;
        for (key, comment) in self.comments.range(..probe).rev() {
            if key.addr == ad && key.func == fad {
                if comment.text() == txt {
                    return false; // matching text, do not store it
                }
                if uniq == 0 {
                    uniq = key.uniq + 1;
                }
            } else {
                break;
            }
        }
        let comment = Comment::new(tp, fad, ad, uniq, txt);
        self.comments.insert(comment.key(), comment);
        true
    }

    /// Remove one comment (`deleteComment`).
    ///
    /// # Errors
    /// A program-backed database cannot delete.
    pub fn delete_comment(&mut self, key: &CommentKey) -> CoreResult<()> {
        if matches!(self.backing, CommentBacking::Program { .. }) {
            return Err(CoreError::low("deleteComment unimplemented"));
        }
        self.comments.remove(key);
        Ok(())
    }

    /// The comment with the given key.
    pub fn get(&self, key: &CommentKey) -> Option<&Comment> {
        self.comments.get(key)
    }

    /// The comments of the function at `fad`, in order (`beginComment` to `endComment`). A
    /// program-backed database must have been filled first.
    pub fn comments_of(&self, fad: &Address) -> impl Iterator<Item = (&CommentKey, &Comment)> {
        let begin = CommentKey {
            func: *fad,
            addr: Address::minimal(),
            uniq: 0,
        };
        let end = CommentKey {
            func: *fad,
            addr: Address::maximal(),
            uniq: 65535,
        };
        self.comments.range(begin..end)
    }

    /// Every comment, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&CommentKey, &Comment)> {
        self.comments.iter()
    }

    /// Encode every comment in a `<commentdb>` element (`encode`).
    ///
    /// # Errors
    /// A program-backed database cannot encode; also any failure of the encoder.
    pub fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        if matches!(self.backing, CommentBacking::Program { .. }) {
            return Err(CoreError::low("commentdb::encode unimplemented"));
        }
        encoder.open_element(ELEM_COMMENTDB)?;
        for comment in self.comments.values() {
            comment.encode(encoder, mgr)?;
        }
        encoder.close_element(ELEM_COMMENTDB)?;
        Ok(())
    }

    /// Add the comments of a `<commentdb>` element (`decode`).
    ///
    /// # Errors
    /// A program-backed database cannot decode; also a malformed element.
    pub fn decode(&mut self, decoder: &dyn Decoder, mgr: &mut AddrSpaceManager, regs: &dyn RegisterLookup) -> CoreResult<()> {
        if matches!(self.backing, CommentBacking::Program { .. }) {
            return Err(CoreError::low("CommentDatabaseGhidra::decode unimplemented"));
        }
        let elem_id = decoder.open_element_with_id(ELEM_COMMENTDB)?;
        while decoder.peek_element()? != 0 {
            let com = Comment::decode(decoder, mgr, regs)?;
            self.add_comment(com.comment_type(), com.func_addr(), com.addr(), com.text);
        }
        decoder.close_element(elem_id)?;
        Ok(())
    }
}

/// Which basic header comments to walk (`CommentSorter::header_basic` / `header_unplaced`).
pub mod header_kind {
    /// Basic header comments.
    pub const BASIC: u32 = 0;
    /// Comments that cannot be placed in the code flow.
    pub const UNPLACED: u32 = 1;
}

/// A p-code op as the comment sorter sees it (`PcodeOp` and its `BlockBasic` parent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommentOp {
    /// The address of the op (`getAddr`).
    pub addr: Address,
    /// The order of the op within its block (`getSeqNum().getOrder()`).
    pub order: u32,
    /// The index of the block holding the op (`getParent()->getIndex()`); `None` for a dead op
    /// (no parent block), which the sorter reports as an error.
    pub block: Option<i32>,
    /// Does that block contain the address of the comment being placed (`block->contains`)?
    pub block_contains: bool,
}

/// The ops around an address (what `findPosition` reads from `Funcdata::beginOp`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpsNear {
    /// The op at the lowest address greater than or equal to the address (`beginOp(addr)`), if any.
    pub at_or_after: Option<CommentOp>,
    /// The op just before that one in the function's op tree: the last op if `at_or_after` is
    /// `None`; `None` if there is no earlier op.
    pub before: Option<CommentOp>,
}

/// What the comment sorter needs to know about the function being printed. `Funcdata` provides it.
pub trait CommentContext {
    /// The entry address of the function (`getAddress`).
    fn function_address(&self) -> Address;
    /// The ops around `addr`, with `block_contains` evaluated for `addr`. Both fields `None` means
    /// the function has no ops at all.
    fn ops_near(&self, addr: &Address) -> OpsNear;
}

/// Sorting key of a comment within its function (`CommentSorter::Subsort`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Subsort {
    /// The basic block index, or -1 for a function header.
    index: i32,
    /// The order within the basic block (or the header kind).
    order: u32,
    /// A final count that guarantees a unique sorting.
    pos: u32,
}

impl Subsort {
    fn header(kind: u32) -> (i32, u32) {
        (-1, kind)
    }
}

/// Collects the comments of one function and hands them out in the order they are printed
/// (`CommentSorter`).
#[derive(Debug, Default)]
pub struct CommentSorter {
    commmap: Vec<(Subsort, CommentKey)>,
    start: usize,
    stop: usize,
    opstop: usize,
    display_unplaced_comments: bool,
}

impl CommentSorter {
    /// An empty sorter.
    pub fn new() -> Self {
        Self::default()
    }

    fn lower_bound(&self, key: Subsort) -> usize {
        self.commmap.partition_point(|(s, _)| *s < key)
    }

    fn upper_bound(&self, key: Subsort) -> usize {
        self.commmap.partition_point(|(s, _)| *s <= key)
    }

    /// Figure out the position of a comment and make its key (`findPosition`): the (index, order)
    /// pair it sorts under, or `None` if it cannot be placed.
    fn find_position(&self, comm: &Comment, ctx: &impl CommentContext) -> CoreResult<Option<(i32, u32)>> {
        if comm.comment_type() == 0 {
            return Ok(None);
        }
        let fad = ctx.function_address();
        if comm.comment_type() & (comment_type::HEADER | comment_type::WARNINGHEADER) != 0 && comm.addr() == fad {
            // a header comment at the address of the beginning of the function
            return Ok(Some(Subsort::header(header_kind::BASIC)));
        }
        // Try to find the block containing the comment: the op at the lowest address >= the
        // comment's address
        let near = ctx.ops_near(&comm.addr());
        let mut backup: Option<(i32, u32)> = None;
        if let Some(op) = near.at_or_after {
            let block = op.block.ok_or_else(|| CoreError::low("Dead op reaching CommentSorter"))?;
            if op.block_contains {
                // associate the comment with this op
                return Ok(Some((block, op.order)));
            }
            if comm.addr() == op.addr {
                backup = Some((block, op.order));
            }
        }
        if let Some(op) = near.before {
            let block = op.block.ok_or_else(|| CoreError::low("Dead op reaching CommentSorter"))?;
            if op.block_contains {
                // treat the comment as being in this block at the very end
                return Ok(Some((block, 0xffff_ffff)));
            }
        }
        if let Some(pos) = backup {
            // the op may have migrated from its original basic block: the address matches
            // exactly, so hang the comment on it
            return Ok(Some(pos));
        }
        if near.at_or_after.is_none() && near.before.is_none() {
            // no ops at all: the beginning of the first block
            return Ok(Some((0, 0)));
        }
        if self.display_unplaced_comments {
            return Ok(Some(Subsort::header(header_kind::UNPLACED)));
        }
        Ok(None) // the basic block containing the comment has been excised
    }

    /// Collect and sort the comments of the function (`setupFunctionList`). `tp` is the set of
    /// comment properties being printed; with none, nothing is collected (it filters nothing
    /// else, as in C++). `db` must already hold the function's comments. Every collected comment
    /// is marked not emitted.
    ///
    /// # Errors
    /// A comment that falls in a dead op.
    pub fn setup_function_list(
        &mut self,
        tp: u32,
        ctx: &impl CommentContext,
        db: &CommentDatabase,
        display_unplaced: bool,
    ) -> CoreResult<()> {
        self.commmap.clear();
        self.start = 0;
        self.stop = 0;
        self.opstop = 0;
        self.display_unplaced_comments = display_unplaced;
        if tp == 0 {
            return Ok(());
        }
        let fad = ctx.function_address();
        let mut pos = 0u32;
        for (key, comm) in db.comments_of(&fad) {
            if let Some((index, order)) = self.find_position(comm, ctx)? {
                comm.set_emitted(false);
                self.commmap.push((Subsort { index, order, pos }, *key));
                pos += 1; // advance the uniqueness counter
            }
        }
        self.commmap.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(())
    }

    /// Establish a p-code landmark within the current set of comments (`setupOpList`): the
    /// comments of the block up to the statement rooted at the op, given as the index of its block
    /// and its order. `None` picks up whatever remains in the block.
    pub fn setup_op_list(&mut self, op: Option<(i32, u32)>) {
        match op {
            None => self.opstop = self.stop,
            Some((index, order)) => {
                self.opstop = self.upper_bound(Subsort {
                    index,
                    order,
                    pos: 0xffff_ffff,
                });
            }
        }
    }

    /// Prepare to walk the comments of a single basic block (`setupBlockList`).
    pub fn setup_block_list(&mut self, block_index: i32) {
        self.start = self.lower_bound(Subsort {
            index: block_index,
            order: 0,
            pos: 0,
        });
        self.stop = self.upper_bound(Subsort {
            index: block_index,
            order: 0xffff_ffff,
            pos: 0xffff_ffff,
        });
    }

    /// Prepare to walk the header comments of the given [`header_kind`] (`setupHeader`).
    pub fn setup_header(&mut self, header_type: u32) {
        self.start = self.lower_bound(Subsort {
            index: -1,
            order: header_type,
            pos: 0,
        });
        self.opstop = self.upper_bound(Subsort {
            index: -1,
            order: header_type,
            pos: 0xffff_ffff,
        });
    }

    /// Are there more comments to emit in the current set (`hasNext`)?
    pub fn has_next(&self) -> bool {
        self.start < self.opstop
    }

    /// The next comment (`getNext`): look it up in the database with [`CommentDatabase::get`].
    pub fn next_comment(&mut self) -> Option<CommentKey> {
        if !self.has_next() {
            return None;
        }
        let key = self.commmap[self.start].1;
        self.start += 1;
        Some(key)
    }
}

#[cfg(test)]
#[path = "comment_tests.rs"]
mod tests;
