//! `EmitPrettyPrint`: the line-breaking emitter that wraps a plain or markup emitter.
//!
//! The algorithm is Oppen's pretty printing algorithm as `prettyprint.cc` implements it: tokens
//! are queued, begin/end delimiters and breakable white space are tracked on a second queue of
//! references, and tokens are released to the low-level emitter once the printing group they
//! belong to is known to fit on the line or a line break has been placed in it.

use crate::decompiler::core::error::{CoreError, CoreResult};

use super::circular_queue::CircularQueue;
use super::emit::{
    DatatypeRef, Emit, EmitState, OpRef, SpaceTag, SyntaxHighlight, VarnodeRef,
};
use super::emit_markup::EmitMarkup;
use super::emit::EmitNoMarkup;
use super::token_split::{PrintClass, TagType, TokenSplit, FORCED_BREAK};

/// The emitter an [`EmitPrettyPrint`] sends its finished tokens to: either of the two simple ones.
#[derive(Debug)]
enum LowLevel {
    Markup(EmitMarkup),
    NoMarkup(EmitNoMarkup),
}

macro_rules! delegate {
    ($self:ident, $m:ident ( $($a:expr),* )) => {
        match $self {
            LowLevel::Markup(e) => e.$m($($a),*),
            LowLevel::NoMarkup(e) => e.$m($($a),*),
        }
    };
}

impl Emit for LowLevel {
    fn state(&self) -> &EmitState {
        delegate!(self, state())
    }
    fn state_mut(&mut self) -> &mut EmitState {
        delegate!(self, state_mut())
    }
    fn begin_document(&mut self) -> i32 {
        delegate!(self, begin_document())
    }
    fn end_document(&mut self, id: i32) {
        delegate!(self, end_document(id))
    }
    fn begin_function(&mut self) -> i32 {
        delegate!(self, begin_function())
    }
    fn end_function(&mut self, id: i32) {
        delegate!(self, end_function(id))
    }
    fn begin_block(&mut self, block_index: i32) -> i32 {
        delegate!(self, begin_block(block_index))
    }
    fn end_block(&mut self, id: i32) {
        delegate!(self, end_block(id))
    }
    fn tag_line(&mut self) {
        delegate!(self, tag_line())
    }
    fn tag_line_indent(&mut self, indent: i32) {
        delegate!(self, tag_line_indent(indent))
    }
    fn begin_return_type(&mut self, vn: Option<VarnodeRef>) -> i32 {
        delegate!(self, begin_return_type(vn))
    }
    fn end_return_type(&mut self, id: i32) {
        delegate!(self, end_return_type(id))
    }
    fn begin_var_decl(&mut self, symbol_id: u64) -> i32 {
        delegate!(self, begin_var_decl(symbol_id))
    }
    fn end_var_decl(&mut self, id: i32) {
        delegate!(self, end_var_decl(id))
    }
    fn begin_statement(&mut self, op: Option<OpRef>) -> i32 {
        delegate!(self, begin_statement(op))
    }
    fn end_statement(&mut self, id: i32) {
        delegate!(self, end_statement(id))
    }
    fn begin_func_proto(&mut self) -> i32 {
        delegate!(self, begin_func_proto())
    }
    fn end_func_proto(&mut self, id: i32) {
        delegate!(self, end_func_proto(id))
    }
    fn tag_variable(&mut self, name: &str, hl: SyntaxHighlight, vn: Option<VarnodeRef>, op: Option<OpRef>) {
        delegate!(self, tag_variable(name, hl, vn, op))
    }
    fn tag_op(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>) {
        delegate!(self, tag_op(name, hl, op))
    }
    fn tag_func_name(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>) {
        delegate!(self, tag_func_name(name, hl, op))
    }
    fn tag_type(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef) {
        delegate!(self, tag_type(name, hl, ct))
    }
    fn tag_field(&mut self, name: &str, hl: SyntaxHighlight, ct: Option<&DatatypeRef>, off: i32, op: Option<OpRef>) {
        delegate!(self, tag_field(name, hl, ct, off, op))
    }
    fn tag_bit_field(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef, id: i32, op: Option<OpRef>) {
        delegate!(self, tag_bit_field(name, hl, ct, id, op))
    }
    fn tag_comment(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64) {
        delegate!(self, tag_comment(name, hl, spc, off))
    }
    fn tag_label(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64) {
        delegate!(self, tag_label(name, hl, spc, off))
    }
    fn tag_case_label(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>, value: u64) {
        delegate!(self, tag_case_label(name, hl, op, value))
    }
    fn print(&mut self, data: &str, hl: SyntaxHighlight) {
        delegate!(self, print(data, hl))
    }
    fn open_paren(&mut self, paren: &str, id: i32) -> i32 {
        delegate!(self, open_paren(paren, id))
    }
    fn close_paren(&mut self, paren: &str, id: i32) {
        delegate!(self, close_paren(paren, id))
    }
    fn take_output(&mut self) -> Vec<u8> {
        delegate!(self, take_output())
    }
    fn emits_markup(&self) -> bool {
        delegate!(self, emits_markup())
    }
    fn set_packed_output(&mut self, val: bool) {
        delegate!(self, set_packed_output(val))
    }
}

/// The part of the pretty printer that releases tokens: the low-level emitter and the layout state
/// that `print(tok)` changes. Kept apart from the queues so that a token borrowed from a queue can
/// be printed without copying it.
#[derive(Debug)]
struct Sink {
    lowlevel: LowLevel,
    /// Space available for the currently active nesting levels.
    indentstack: Vec<i32>,
    /// Space remaining in the current line.
    spaceremain: i32,
    /// Maximum number of characters allowed in a line.
    maxlinesize: i32,
    /// `true` in the middle of a comment.
    commentmode: bool,
    /// Used to fill comments if line breaks are forced.
    commentfill: String,
    /// First failure raised while releasing tokens.
    error: Option<CoreError>,
}

impl Sink {
    fn fail(&mut self, msg: &str) {
        if self.error.is_none() {
            self.error = Some(CoreError::low(msg));
        }
    }

    fn emit_token(&mut self, tok: &TokenSplit) {
        if let Err(e) = tok.emit_to(&mut self.lowlevel) {
            if self.error.is_none() {
                self.error = Some(e);
            }
        }
    }

    /// The innermost indent level (`indentstack.back()`). C++ reads it unguarded; outside every
    /// group the whole line is available.
    fn innermost(&self) -> i32 {
        self.indentstack.last().copied().unwrap_or(self.maxlinesize)
    }

    fn pop_level(&mut self) {
        if self.indentstack.pop().is_none() {
            self.fail("indent error");
        }
    }

    fn fill_comment(&mut self) {
        if self.commentmode && !self.commentfill.is_empty() {
            let fill = std::mem::take(&mut self.commentfill);
            self.lowlevel.print(&fill, SyntaxHighlight::Comment);
            self.spaceremain -= fill.len() as i32;
            self.commentfill = fill;
        }
    }

    /// (Permanently) adjust the current indent levels to guarantee a minimum amount of space and
    /// issue a line break (`overflow`): at least half the line is available for the next token.
    fn overflow(&mut self) {
        let half = self.maxlinesize / 2;
        for level in self.indentstack.iter_mut().rev() {
            if *level < half {
                *level = half;
            } else {
                break;
            }
        }
        let newspaceremain = self.innermost();
        if newspaceremain == self.spaceremain {
            return; // line breaking does not give any additional space
        }
        if self.commentmode && newspaceremain == self.spaceremain + self.commentfill.len() as i32 {
            return; // line breaking does not give any additional space
        }
        self.spaceremain = newspaceremain;
        self.lowlevel.tag_line_indent(self.maxlinesize - self.spaceremain);
        self.fill_comment();
    }

    /// Send the given token to the low-level emitter, adjusting the indent stack as the token
    /// requires (`print(const TokenSplit &)`).
    fn print_token(&mut self, tok: &TokenSplit) {
        match tok.class() {
            PrintClass::Ignore => self.emit_token(tok),
            PrintClass::BeginIndent => {
                let val = self.innermost() - tok.indent_bump();
                self.indentstack.push(val);
            }
            PrintClass::BeginComment => {
                self.commentmode = true;
                self.emit_token(tok);
                self.indentstack.push(self.spaceremain);
            }
            PrintClass::Begin => {
                self.emit_token(tok);
                self.indentstack.push(self.spaceremain);
            }
            PrintClass::EndIndent => self.pop_level(),
            PrintClass::EndComment => {
                self.commentmode = false;
                self.emit_token(tok);
                self.pop_level();
            }
            PrintClass::End => {
                self.emit_token(tok);
                self.pop_level();
            }
            PrintClass::TokenString => {
                if tok.size() > self.spaceremain {
                    self.overflow();
                }
                self.emit_token(tok);
                self.spaceremain -= tok.size();
            }
            PrintClass::TokenBreak => {
                if tok.size() > self.spaceremain {
                    if tok.tag() == TagType::LineT {
                        // absolute indent
                        self.spaceremain = self.maxlinesize - tok.indent_bump();
                    } else {
                        // relative indent
                        let val = self.innermost() - tok.indent_bump();
                        // If creating a line break doesn't save that much, don't do the line break
                        if tok.num_spaces() <= self.spaceremain && val - self.spaceremain < 10 {
                            self.lowlevel.spaces(tok.num_spaces(), 0);
                            self.spaceremain -= tok.num_spaces();
                            return;
                        }
                        match self.indentstack.last_mut() {
                            Some(top) => *top = val,
                            None => self.indentstack.push(val),
                        }
                        self.spaceremain = val;
                    }
                    self.lowlevel.tag_line_indent(self.maxlinesize - self.spaceremain);
                    self.fill_comment();
                } else {
                    self.lowlevel.spaces(tok.num_spaces(), 0);
                    self.spaceremain -= tok.num_spaces();
                }
            }
        }
    }
}

/// An emitter that breaks lines to fit a maximum width (`EmitPrettyPrint`).
///
/// Output is released as printing groups are completed, so wrap everything in a document or
/// function group (or call [`flush`](Emit::flush), which releases whatever is queued and fails if
/// a group is still open).
#[derive(Debug)]
pub struct EmitPrettyPrint {
    state: EmitState,
    sink: Sink,
    /// Number of characters committed from the current line.
    leftotal: i32,
    /// Number of characters yet to be committed from the current line.
    rightotal: i32,
    /// `true` if a break is needed before the next token.
    needbreak: bool,
    /// References to the current open and white space tokens.
    scanqueue: CircularQueue<i32>,
    /// The full stream of tokens.
    tokqueue: CircularQueue<TokenSplit>,
    /// Source of the ids that pair begin and end tokens.
    countbase: i32,
    /// Rewrites the text of identifier tokens (see [`set_name_transform`](Self::set_name_transform)).
    name_transform: Option<fn(&str) -> String>,
}

/// The default maximum line size.
const DEFAULT_LINE_SIZE: i32 = 100;

impl Default for EmitPrettyPrint {
    fn default() -> Self {
        Self::new()
    }
}

impl EmitPrettyPrint {
    /// Construct a pretty printer without markup and with the default line size of 100.
    pub fn new() -> Self {
        let size = DEFAULT_LINE_SIZE;
        EmitPrettyPrint {
            state: EmitState::default(),
            sink: Sink {
                lowlevel: LowLevel::NoMarkup(EmitNoMarkup::new()),
                indentstack: Vec::new(),
                spaceremain: size,
                maxlinesize: size,
                commentmode: false,
                commentfill: String::new(),
                error: None,
            },
            leftotal: 1,
            rightotal: 1,
            needbreak: false,
            scanqueue: CircularQueue::new(3 * size as usize),
            tokqueue: CircularQueue::new(3 * size as usize),
            countbase: 0,
            name_transform: None,
        }
    }

    /// Rewrite the text of every function-name, variable, type, field and label token, other than
    /// a constant, with `f` before it is queued. C++ prints names as the program has them; Java's
    /// `PrettyPrinter` (what `DecompiledFunction.getC()` is) passes them through its
    /// `NameTransformer` (`IllegalCharCppTransformer`), which makes a name legal for C by replacing
    /// each illegal character with `_`. The transform must keep the length of the name, as that
    /// one does, since line breaking has counted the name.
    pub fn set_name_transform(&mut self, f: Option<fn(&str) -> String>) {
        self.name_transform = f;
    }

    fn cleaned(&self, name: &str, hl: SyntaxHighlight) -> Option<String> {
        match self.name_transform {
            Some(f) if hl != SyntaxHighlight::Const => Some(f(name)),
            _ => None,
        }
    }

    fn fresh_id(&mut self) -> i32 {
        let id = self.countbase;
        self.countbase += 1;
        id
    }

    fn push_token(&mut self) -> &mut TokenSplit {
        let tok = self.tokqueue.push();
        *tok = TokenSplit::default();
        tok
    }

    /// Increase the number of tokens that can be in the queue simultaneously (`expand`). Called
    /// automatically when the buffers are full; the queued tokens are preserved and the references
    /// into the queue are recalculated.
    fn expand(&mut self) {
        let max = self.tokqueue.max();
        let left = self.tokqueue.bottomref();
        self.tokqueue.expand(200);
        // Expanding puts the leftmost element at reference 0, so the references must be adjusted
        for i in 0..max {
            let r = self.scanqueue.get_mut(i);
            *r = ((*r as usize + max - left) % max) as i32;
        }
        // The number of elements in scanqueue is never more than the number in tokqueue, so if
        // both keep the same maximum scanqueue cannot overflow first
        self.scanqueue.expand(200);
    }

    /// Release the tokens that have been fully committed to the low-level emitter and purge them
    /// from the queue (`advanceleft`). A group delimiter initially has a negative size, meaning
    /// the group is uncommitted and may still need line breaks.
    fn advance_left(&mut self) {
        let mut l = self.tokqueue.bottom().size();
        while l >= 0 {
            let (class, spaces) = {
                let tok = self.tokqueue.bottom();
                self.sink.print_token(tok);
                (tok.class(), tok.num_spaces())
            };
            match class {
                PrintClass::TokenBreak => self.leftotal += spaces,
                PrintClass::TokenString => self.leftotal += l,
                _ => {}
            }
            self.tokqueue.pop_bottom();
            if self.tokqueue.empty() {
                break;
            }
            l = self.tokqueue.bottom().size();
        }
    }

    /// Process the token just added at the top of the queue (`scan`): give it a size, update the
    /// queue of open references and breaks, and decide where line breaks must go if the line is
    /// going to overflow.
    fn scan(&mut self) {
        if self.tokqueue.empty() {
            // the queue overflowed
            self.expand();
        }
        // The reference is created after the possible expansion
        let topref = self.tokqueue.topref();
        let class = self.tokqueue.top().class();
        match class {
            PrintClass::BeginComment | PrintClass::Begin => {
                if self.scanqueue.empty() {
                    self.leftotal = 1;
                    self.rightotal = 1;
                }
                let neg = -self.rightotal;
                self.tokqueue.top_mut().set_size(neg);
                *self.scanqueue.push() = topref as i32;
            }
            PrintClass::EndComment | PrintClass::End => {
                self.tokqueue.top_mut().set_size(0);
                if !self.scanqueue.empty() {
                    let r = *self.scanqueue.pop() as usize;
                    let rightotal = self.rightotal;
                    let rt = self.tokqueue.get_mut(r);
                    rt.set_size(rt.size() + rightotal);
                    let ref_is_break = rt.class() == PrintClass::TokenBreak;
                    if ref_is_break && !self.scanqueue.empty() {
                        let r2 = *self.scanqueue.pop() as usize;
                        let rt2 = self.tokqueue.get_mut(r2);
                        rt2.set_size(rt2.size() + rightotal);
                    }
                    if self.scanqueue.empty() {
                        self.advance_left();
                    }
                }
            }
            PrintClass::TokenBreak => {
                if self.scanqueue.empty() {
                    self.leftotal = 1;
                    self.rightotal = 1;
                } else {
                    let r = *self.scanqueue.get(self.scanqueue.topref()) as usize;
                    let rightotal = self.rightotal;
                    let rt = self.tokqueue.get_mut(r);
                    if rt.class() == PrintClass::TokenBreak {
                        rt.set_size(rt.size() + rightotal);
                        self.scanqueue.pop();
                    }
                }
                let neg = -self.rightotal;
                let tok = self.tokqueue.top_mut();
                tok.set_size(neg);
                let spaces = tok.num_spaces();
                *self.scanqueue.push() = topref as i32;
                self.rightotal += spaces;
            }
            PrintClass::BeginIndent | PrintClass::EndIndent | PrintClass::Ignore => {
                self.tokqueue.top_mut().set_size(0);
            }
            PrintClass::TokenString => {
                if !self.scanqueue.empty() {
                    self.rightotal += self.tokqueue.top().size();
                    while self.rightotal - self.leftotal > self.sink.spaceremain {
                        let r = *self.scanqueue.pop_bottom() as usize;
                        self.tokqueue.get_mut(r).set_size(FORCED_BREAK);
                        self.advance_left();
                        if self.scanqueue.empty() {
                            break;
                        }
                    }
                }
            }
        }
    }

    /// Make sure there is white space after the last content token before a start token
    /// (`checkstart`).
    fn check_start(&mut self) {
        if self.needbreak {
            self.push_token().spaces(0, 0);
            self.scan();
        }
        self.needbreak = false;
    }

    /// Make sure there is white space after the last content token before a content token
    /// (`checkstring`).
    fn check_string(&mut self) {
        if self.needbreak {
            self.push_token().spaces(0, 0);
            self.scan();
        }
        self.needbreak = true;
    }

    /// Make sure there is some content in the current group before an end token (`checkend`).
    fn check_end(&mut self) {
        if !self.needbreak {
            self.push_token().print("", SyntaxHighlight::NoColor);
            self.scan();
        }
        self.needbreak = true;
    }

    /// Make sure there is some content after the last line break before a line break token
    /// (`checkbreak`).
    fn check_break(&mut self) {
        if !self.needbreak {
            self.push_token().print("", SyntaxHighlight::NoColor);
            self.scan();
        }
        self.needbreak = false;
    }

    /// Set the line size without validating it (the validated entry point is
    /// [`Emit::set_max_line_size`]).
    fn apply_max_line_size(&mut self, val: i32) {
        self.sink.maxlinesize = val;
        self.scanqueue.set_max(3 * val as usize);
        self.tokqueue.set_max(3 * val as usize);
        self.sink.spaceremain = val;
        self.clear();
    }

    /// The text written so far, for callers that want a `String` (the output of a non-markup
    /// pretty printer is always valid UTF-8 when the tokens are).
    pub fn take_text(&mut self) -> String {
        String::from_utf8_lossy(&self.take_output()).into_owned()
    }
}

impl Emit for EmitPrettyPrint {
    fn state(&self) -> &EmitState {
        &self.state
    }
    fn state_mut(&mut self) -> &mut EmitState {
        &mut self.state
    }

    fn begin_document(&mut self) -> i32 {
        self.check_start();
        let id = self.fresh_id();
        self.push_token().begin_document(id);
        self.scan();
        id
    }
    fn end_document(&mut self, id: i32) {
        self.check_end();
        self.push_token().end_document(id);
        self.scan();
    }
    fn begin_function(&mut self) -> i32 {
        self.check_start();
        let id = self.fresh_id();
        self.push_token().begin_function(id);
        self.scan();
        id
    }
    fn end_function(&mut self, id: i32) {
        self.check_end();
        self.push_token().end_function(id);
        self.scan();
    }
    fn begin_block(&mut self, block_index: i32) -> i32 {
        let id = self.fresh_id();
        self.push_token().begin_block(block_index, id);
        self.scan();
        id
    }
    fn end_block(&mut self, id: i32) {
        self.push_token().end_block(id);
        self.scan();
    }
    fn tag_line(&mut self) {
        self.emit_pending();
        self.check_break();
        self.push_token().tag_line();
        self.scan();
    }
    fn tag_line_indent(&mut self, indent: i32) {
        self.emit_pending();
        self.check_break();
        self.push_token().tag_line_indent(indent);
        self.scan();
    }
    fn begin_return_type(&mut self, vn: Option<VarnodeRef>) -> i32 {
        self.check_start();
        let id = self.fresh_id();
        self.push_token().begin_return_type(vn, id);
        self.scan();
        id
    }
    fn end_return_type(&mut self, id: i32) {
        self.check_end();
        self.push_token().end_return_type(id);
        self.scan();
    }
    fn begin_var_decl(&mut self, symbol_id: u64) -> i32 {
        self.check_start();
        let id = self.fresh_id();
        self.push_token().begin_var_decl(symbol_id, id);
        self.scan();
        id
    }
    fn end_var_decl(&mut self, id: i32) {
        self.check_end();
        self.push_token().end_var_decl(id);
        self.scan();
    }
    fn begin_statement(&mut self, op: Option<OpRef>) -> i32 {
        self.check_start();
        let id = self.fresh_id();
        self.push_token().begin_statement(op, id);
        self.scan();
        id
    }
    fn end_statement(&mut self, id: i32) {
        self.check_end();
        self.push_token().end_statement(id);
        self.scan();
    }
    fn begin_func_proto(&mut self) -> i32 {
        self.check_start();
        let id = self.fresh_id();
        self.push_token().begin_func_proto(id);
        self.scan();
        id
    }
    fn end_func_proto(&mut self, id: i32) {
        self.check_end();
        self.push_token().end_func_proto(id);
        self.scan();
    }
    fn tag_variable(&mut self, name: &str, hl: SyntaxHighlight, vn: Option<VarnodeRef>, op: Option<OpRef>) {
        self.check_string();
        let cleaned = self.cleaned(name, hl);
        self.push_token().tag_variable(cleaned.as_deref().unwrap_or(name), hl, vn, op);
        self.scan();
    }
    fn tag_op(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>) {
        self.check_string();
        self.push_token().tag_op(name, hl, op);
        self.scan();
    }
    fn tag_func_name(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>) {
        self.check_string();
        let cleaned = self.cleaned(name, hl);
        self.push_token().tag_func_name(cleaned.as_deref().unwrap_or(name), hl, op);
        self.scan();
    }
    fn tag_type(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef) {
        self.check_string();
        let cleaned = self.cleaned(name, hl);
        self.push_token().tag_type(cleaned.as_deref().unwrap_or(name), hl, ct);
        self.scan();
    }
    fn tag_field(&mut self, name: &str, hl: SyntaxHighlight, ct: Option<&DatatypeRef>, off: i32, op: Option<OpRef>) {
        self.check_string();
        let cleaned = self.cleaned(name, hl);
        self.push_token().tag_field(cleaned.as_deref().unwrap_or(name), hl, ct, off, op);
        self.scan();
    }
    fn tag_bit_field(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef, id: i32, op: Option<OpRef>) {
        self.check_string();
        self.push_token().tag_bit_field(name, hl, ct, id, op);
        self.scan();
    }
    fn tag_comment(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64) {
        self.check_string();
        self.push_token().tag_comment(name, hl, spc, off);
        self.scan();
    }
    fn tag_label(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64) {
        self.check_string();
        let cleaned = self.cleaned(name, hl);
        self.push_token().tag_label(cleaned.as_deref().unwrap_or(name), hl, spc, off);
        self.scan();
    }
    fn tag_case_label(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>, value: u64) {
        self.check_string();
        self.push_token().tag_case_label(name, hl, op, value);
        self.scan();
    }
    fn print(&mut self, data: &str, hl: SyntaxHighlight) {
        self.check_string();
        self.push_token().print(data, hl);
        self.scan();
    }
    fn open_paren(&mut self, paren: &str, _id: i32) -> i32 {
        let id = self.open_group(); // an open paren automatically opens a group
        self.push_token().open_paren(paren, id);
        self.scan();
        self.needbreak = true;
        id
    }
    fn close_paren(&mut self, paren: &str, id: i32) {
        self.check_string();
        self.push_token().close_paren(paren, id);
        self.scan();
        self.close_group(id);
    }
    fn open_group(&mut self) -> i32 {
        self.check_start();
        let id = self.fresh_id();
        self.push_token().open_group(id);
        self.scan();
        id
    }
    fn close_group(&mut self, id: i32) {
        self.check_end();
        self.push_token().close_group(id);
        self.scan();
    }
    fn start_comment(&mut self) -> i32 {
        self.check_start();
        let id = self.fresh_id();
        self.push_token().start_comment(id);
        self.scan();
        id
    }
    fn stop_comment(&mut self, id: i32) {
        self.check_end();
        self.push_token().stop_comment(id);
        self.scan();
    }
    fn clear(&mut self) {
        self.state.reset();
        self.sink.lowlevel.clear();
        self.sink.indentstack.clear();
        self.scanqueue.clear();
        self.tokqueue.clear();
        self.leftotal = 1;
        self.rightotal = 1;
        self.needbreak = false;
        self.sink.commentmode = false;
        self.sink.spaceremain = self.sink.maxlinesize;
    }
    fn spaces(&mut self, num: i32, bump: i32) {
        self.check_break();
        self.push_token().spaces(num, bump);
        self.scan();
    }
    fn start_indent(&mut self) -> i32 {
        let id = self.fresh_id();
        let bump = self.state.indent_increment;
        self.push_token().start_indent(bump, id);
        self.scan();
        id
    }
    fn stop_indent(&mut self, id: i32) {
        self.push_token().stop_indent(id);
        self.scan();
    }
    fn flush(&mut self) -> CoreResult<()> {
        while !self.tokqueue.empty() {
            let tok = self.tokqueue.pop_bottom();
            if tok.size() < 0 {
                return Err(CoreError::low("Cannot flush pretty printer. Missing group end"));
            }
            self.sink.print_token(tok);
        }
        self.needbreak = false;
        if let Some(e) = self.sink.error.take() {
            return Err(e);
        }
        if let Some(e) = self.state.error.take() {
            return Err(e);
        }
        self.sink.lowlevel.flush()
    }
    fn set_max_line_size(&mut self, val: i32) -> CoreResult<()> {
        if !(20..=10000).contains(&val) {
            return Err(CoreError::low("Bad maximum line size"));
        }
        self.apply_max_line_size(val);
        Ok(())
    }
    fn max_line_size(&self) -> i32 {
        self.sink.maxlinesize
    }
    fn set_comment_fill(&mut self, fill: &str) {
        self.sink.commentfill = fill.to_string();
    }
    fn reset_defaults(&mut self) {
        self.sink.lowlevel.reset_defaults();
        self.state.indent_increment = 2;
        self.apply_max_line_size(DEFAULT_LINE_SIZE);
    }
    fn set_markup(&mut self, val: bool) {
        let carry = self.sink.lowlevel.take_output();
        self.sink.lowlevel = if val {
            LowLevel::Markup(EmitMarkup::with_output(carry))
        } else {
            LowLevel::NoMarkup(EmitNoMarkup::with_output(carry))
        };
    }
    fn set_packed_output(&mut self, val: bool) {
        self.sink.lowlevel.set_packed_output(val);
    }
    fn take_output(&mut self) -> Vec<u8> {
        self.sink.lowlevel.take_output()
    }
    fn emits_markup(&self) -> bool {
        self.sink.lowlevel.emits_markup()
    }
}
