//! The `Emit` interface of `prettyprint.hh` and its two simple implementers.
//!
//! See `docs/decompiler-shapes.md`, section C1, for the shape decisions: [`Emit`] is a trait with
//! exactly three implementers ([`EmitNoMarkup`], [`EmitMarkup`](super::emit_markup::EmitMarkup) and
//! [`EmitPrettyPrint`](super::pretty_print::EmitPrettyPrint)), tokens carry plain numbers instead of
//! pointers into the function being printed, and each emitter owns its output.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::types::Datatype;
use crate::program::model::pcode::ids::AttributeId;

/// Marshaling attribute `blockref` (C++ `ATTRIB_BLOCKREF`).
pub const ATTRIB_BLOCKREF: AttributeId = AttributeId::new("blockref", 2000);
/// Marshaling attribute `close` (C++ `ATTRIB_CLOSE`).
pub const ATTRIB_CLOSE: AttributeId = AttributeId::new("close", 2001);
/// Marshaling attribute `indent` (C++ `ATTRIB_INDENT`).
pub const ATTRIB_INDENT: AttributeId = AttributeId::new("indent", 2002);
/// Marshaling attribute `open` (C++ `ATTRIB_OPEN`).
pub const ATTRIB_OPEN: AttributeId = AttributeId::new("open", 2003);
/// Marshaling attribute `opref` (C++ `ATTRIB_OPREF`).
pub const ATTRIB_OPREF: AttributeId = AttributeId::new("opref", 2004);
/// Marshaling attribute `varref` (C++ `ATTRIB_VARREF`).
pub const ATTRIB_VARREF: AttributeId = AttributeId::new("varref", 2005);

/// The create index of a varnode (`Varnode::getCreateIndex`), as markup refers to it.
pub type VarnodeRef = u32;
/// The time of a p-code op (`PcodeOp::getTime`, the `uniq` of its sequence number), as markup refers
/// to it.
pub type OpRef = u32;

/// The part of a data-type that markup records (`getName`, `getUnsizedId`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DatatypeRef {
    /// The name of the data-type.
    pub name: String,
    /// The type id with any variable-length size adjustment removed (`getUnsizedId`); 0 if none.
    pub unsized_id: u64,
}

impl DatatypeRef {
    /// Capture the markup-relevant part of a data-type.
    pub fn of(ct: &Datatype) -> Self {
        DatatypeRef {
            name: ct.name().to_string(),
            unsized_id: ct.unsized_id(),
        }
    }
}

/// The part of an address space that markup records (the index and name `write_space_indexed`
/// writes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpaceTag {
    /// The index of the space in its manager.
    pub index: i32,
    /// The name of the space.
    pub name: String,
}

impl SpaceTag {
    /// Capture the markup-relevant part of an address space.
    pub fn of(spc: &AddrSpace) -> Self {
        SpaceTag {
            index: spc.index().0 as i32,
            name: spc.name().to_string(),
        }
    }
}

/// Possible syntax highlights (`Emit::syntax_highlight`). The numeric values are what markup
/// writes as the `color` attribute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SyntaxHighlight {
    /// Keyword in the high-level language.
    Keyword = 0,
    /// Comments.
    Comment = 1,
    /// Data-type identifiers.
    Type = 2,
    /// Function identifiers.
    FuncName = 3,
    /// Local variable identifiers.
    Var = 4,
    /// Constant values.
    Const = 5,
    /// Function parameters.
    Param = 6,
    /// Global variable identifiers.
    Global = 7,
    /// Un-highlighted.
    #[default]
    NoColor = 8,
    /// A warning or error state.
    Error = 9,
    /// A token with special/highlighted meaning.
    Special = 10,
}

impl SyntaxHighlight {
    /// The marshalled value of the highlight.
    pub fn value(self) -> u32 {
        self as u32
    }
}

/// Where the opening brace of a block goes (`Emit::brace_style`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BraceStyle {
    /// On the same line as the `if`/`do`/`while`/`for`/`switch`.
    #[default]
    SameLine = 0,
    /// On the next line.
    NextLine = 1,
    /// Two lines down.
    SkipLine = 2,
}

/// A print command that is deferred until the next line break (`PendPrint`). The only one the
/// decompiler issues is the opening brace of a block (`PendingBrace`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendPrint {
    /// Emit an opening brace, indenting after it, in the given style.
    Brace {
        /// The text of the brace (`PrintC::OPEN_CURLY`).
        brace: String,
        /// Where to put it.
        style: BraceStyle,
    },
}

/// Identifies a [`PendPrint`] set on an emitter, standing in for the pointer identity of the C++
/// `hasPendingPrint` / `getIndentId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PendTicket(u32);

/// The state of the base class `Emit` that every implementer carries.
#[derive(Debug)]
pub struct EmitState {
    pub(crate) indent_level: i32,
    pub(crate) paren_level: i32,
    pub(crate) indent_increment: i32,
    pending: Option<(PendTicket, PendPrint)>,
    fired: Vec<(PendTicket, i32)>,
    next_ticket: u32,
    pub(crate) error: Option<CoreError>,
}

impl Default for EmitState {
    fn default() -> Self {
        EmitState {
            indent_level: 0,
            paren_level: 0,
            indent_increment: 2,
            pending: None,
            fired: Vec::new(),
            next_ticket: 0,
            error: None,
        }
    }
}

impl EmitState {
    /// The part of `Emit::clear` every implementer shares: no parentheses, no indent, no pending
    /// command.
    pub(crate) fn reset(&mut self) {
        self.paren_level = 0;
        self.indent_level = 0;
        self.pending = None;
        self.fired.clear();
    }

    /// Remember the first failure that happened where it could not be reported.
    pub(crate) fn record(&mut self, result: CoreResult<()>) {
        if let Err(e) = result {
            if self.error.is_none() {
                self.error = Some(e);
            }
        }
    }
}

/// Emit a sequence of tokens as source code, with optional markup (`Emit`).
///
/// Methods taking a `hl` colour and a name are the "tag" calls: the token's text, how to colour it
/// and which part of the function it stands for. The `begin*`/`end*` pairs bracket structure and
/// return an id to hand back to the matching `end*`. Output accumulates inside the emitter and is
/// retrieved with [`take_output`](Emit::take_output).
pub trait Emit {
    /// The state of the base class.
    fn state(&self) -> &EmitState;
    /// The state of the base class, mutably.
    fn state_mut(&mut self) -> &mut EmitState;

    /// Begin a whole document of source code (`beginDocument`).
    fn begin_document(&mut self) -> i32;
    /// End a document (`endDocument`).
    fn end_document(&mut self, id: i32);
    /// Begin a source code unit for a function (`beginFunction`).
    fn begin_function(&mut self) -> i32;
    /// End a function (`endFunction`).
    fn end_function(&mut self, id: i32);
    /// Begin a control-flow element, a block with the given index (`beginBlock`).
    fn begin_block(&mut self, block_index: i32) -> i32;
    /// End a control-flow element (`endBlock`).
    fn end_block(&mut self, id: i32);
    /// Tell the emitter that a new line is desired at the current indent level (`tagLine`).
    fn tag_line(&mut self);
    /// Tell the emitter that a new line is desired with `indent` spaces of indent (`tagLine`).
    fn tag_line_indent(&mut self, indent: i32);
    /// Begin a return type declaration for the varnode with the given create index
    /// (`beginReturnType`).
    fn begin_return_type(&mut self, vn: Option<VarnodeRef>) -> i32;
    /// End a return type declaration (`endReturnType`).
    fn end_return_type(&mut self, id: i32);
    /// Begin a variable declaration for the symbol with the given id (`beginVarDecl`).
    fn begin_var_decl(&mut self, symbol_id: u64) -> i32;
    /// End a variable declaration (`endVarDecl`).
    fn end_var_decl(&mut self, id: i32);
    /// Begin a source code statement, rooted at the p-code op with the given time
    /// (`beginStatement`).
    fn begin_statement(&mut self, op: Option<OpRef>) -> i32;
    /// End a statement (`endStatement`).
    fn end_statement(&mut self, id: i32);
    /// Begin a function prototype declaration (`beginFuncProto`).
    fn begin_func_proto(&mut self) -> i32;
    /// End a function prototype declaration (`endFuncProto`).
    fn end_func_proto(&mut self, id: i32);
    /// Emit a variable identifier (`tagVariable`).
    fn tag_variable(&mut self, name: &str, hl: SyntaxHighlight, vn: Option<VarnodeRef>, op: Option<OpRef>);
    /// Emit an operation symbol (`tagOp`).
    fn tag_op(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>);
    /// Emit a function identifier (`tagFuncName`).
    fn tag_func_name(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>);
    /// Emit a data-type identifier (`tagType`).
    fn tag_type(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef);
    /// Emit a field name of a structured data-type (`tagField`): `off` is the offset of the field
    /// within `ct`.
    fn tag_field(&mut self, name: &str, hl: SyntaxHighlight, ct: Option<&DatatypeRef>, off: i32, op: Option<OpRef>);
    /// Emit a bitfield name of a structured data-type (`tagBitField`): `id` identifies the bitfield
    /// within `ct`.
    fn tag_bit_field(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef, id: i32, op: Option<OpRef>);
    /// Emit a comment string as part of a comment block (`tagComment`).
    fn tag_comment(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64);
    /// Emit a code label identifier (`tagLabel`).
    fn tag_label(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64);
    /// Emit a case label (`tagCaseLabel`).
    fn tag_case_label(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>, value: u64);
    /// Emit other (more general) syntax to the stream (`print`).
    fn print(&mut self, data: &str, hl: SyntaxHighlight);
    /// Emit an open parenthesis (`openParen`); `id` is written into the markup.
    fn open_paren(&mut self, paren: &str, id: i32) -> i32;
    /// Emit a close parenthesis (`closeParen`).
    fn close_paren(&mut self, paren: &str, id: i32);

    /// The output written since the last call (the C++ output stream). Taking the output of an XML
    /// markup emitter resets its writer, so do it between documents.
    fn take_output(&mut self) -> Vec<u8>;
    /// Does the emitter produce mark-up (`emitsMarkup`)?
    fn emits_markup(&self) -> bool;

    /// Start a group of things that are meant to print on the same line (`openGroup`).
    fn open_group(&mut self) -> i32 {
        0
    }
    /// End a group of things that are meant to print on the same line (`closeGroup`).
    fn close_group(&mut self, _id: i32) {}
    /// Reset the emitter to its initial state: no pending print, no indentation or parentheses
    /// (`clear`).
    fn clear(&mut self) {
        self.state_mut().reset();
    }
    /// Turn mark-up on or off (`setMarkup`). Only the pretty printer can switch.
    fn set_markup(&mut self, _val: bool) {}
    /// Choose packed (default) or XML mark-up (`setPackedOutput`).
    fn set_packed_output(&mut self, _val: bool) {}
    /// Emit a sequence of space characters (`spaces`); `bump` is the indent if the spaces force a
    /// line break.
    fn spaces(&mut self, num: i32, _bump: i32) {
        let text = " ".repeat(num.max(0) as usize);
        self.print(&text, SyntaxHighlight::NoColor);
    }
    /// Start a new indented section of the output (`startIndent`).
    fn start_indent(&mut self) -> i32 {
        let inc = self.state().indent_increment;
        self.state_mut().indent_level += inc;
        0
    }
    /// End an indented section (`stopIndent`).
    fn stop_indent(&mut self, _id: i32) {
        let inc = self.state().indent_increment;
        self.state_mut().indent_level -= inc;
    }
    /// Start a comment block (`startComment`).
    fn start_comment(&mut self) -> i32 {
        0
    }
    /// End a comment block (`stopComment`).
    fn stop_comment(&mut self, _id: i32) {}
    /// Make sure everything is emitted (`flush`).
    ///
    /// # Errors
    /// Any failure recorded while printing, and (for the pretty printer) a group that was begun
    /// but never ended.
    fn flush(&mut self) -> CoreResult<()> {
        match self.state_mut().error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    /// Set the maximum number of characters in a line (`setMaxLineSize`).
    ///
    /// # Errors
    /// The pretty printer refuses a size outside 20..=10000.
    fn set_max_line_size(&mut self, _mls: i32) -> CoreResult<()> {
        Ok(())
    }
    /// The maximum line size, or -1 if the emitter does not break lines (`getMaxLineSize`).
    fn max_line_size(&self) -> i32 {
        -1
    }
    /// Set the characters that start every line of a comment that is broken over lines
    /// (`setCommentFill`).
    fn set_comment_fill(&mut self, _fill: &str) {}
    /// Reset the options of the emitter to their defaults (`resetDefaults`).
    fn reset_defaults(&mut self) {
        self.state_mut().indent_increment = 2;
    }

    /// The current depth of parentheses (`getParenLevel`).
    fn paren_level(&self) -> i32 {
        self.state().paren_level
    }
    /// The number of characters of indent per level of nesting (`getIndentIncrement`).
    fn indent_increment(&self) -> i32 {
        self.state().indent_increment
    }
    /// Set the number of characters of indent per level of nesting (`setIndentIncrement`).
    fn set_indent_increment(&mut self, val: i32) {
        self.state_mut().indent_increment = val;
    }

    /// Defer a print command until the next line break (`setPendingPrint`). The returned ticket
    /// identifies it for [`has_pending_print`](Emit::has_pending_print) and
    /// [`take_indent_id`](Emit::take_indent_id).
    fn set_pending_print(&mut self, pend: PendPrint) -> PendTicket {
        let st = self.state_mut();
        let ticket = PendTicket(st.next_ticket);
        st.next_ticket += 1;
        st.pending = Some((ticket, pend));
        ticket
    }
    /// Cancel the pending print command, if any (`cancelPendingPrint`).
    fn cancel_pending_print(&mut self) {
        self.state_mut().pending = None;
    }
    /// Is the command with this ticket still waiting to be emitted (`hasPendingPrint`)?
    fn has_pending_print(&self, ticket: PendTicket) -> bool {
        matches!(&self.state().pending, Some((t, _)) if *t == ticket)
    }
    /// The indent id the command with this ticket produced when it was finally emitted
    /// (`PendingBrace::getIndentId`), or -1 if it was cancelled or has not run. Reading it
    /// forgets it.
    fn take_indent_id(&mut self, ticket: PendTicket) -> i32 {
        let fired = &mut self.state_mut().fired;
        match fired.iter().position(|(t, _)| *t == ticket) {
            Some(i) => fired.remove(i).1,
            None => -1,
        }
    }
    /// Run the pending print command, if there is one (`emitPending`).
    fn emit_pending(&mut self) {
        if let Some((ticket, pend)) = self.state_mut().pending.take() {
            match pend {
                PendPrint::Brace { brace, style } => {
                    let id = self.open_brace_indent(&brace, style);
                    self.state_mut().fired.push((ticket, id));
                }
            }
        }
    }
    /// Emit an opening brace in the given style, then start an indented section
    /// (`openBraceIndent`). Returns the id to give [`close_brace_indent`](Emit::close_brace_indent).
    fn open_brace_indent(&mut self, brace: &str, style: BraceStyle) -> i32 {
        match style {
            BraceStyle::SameLine => self.spaces(1, 0),
            BraceStyle::SkipLine => {
                self.tag_line();
                self.tag_line();
            }
            BraceStyle::NextLine => self.tag_line(),
        }
        let id = self.start_indent();
        self.print(brace, SyntaxHighlight::NoColor);
        id
    }
    /// Emit an opening brace in the given style (`openBrace`).
    fn open_brace(&mut self, brace: &str, style: BraceStyle) {
        match style {
            BraceStyle::SameLine => self.spaces(1, 0),
            BraceStyle::SkipLine => {
                self.tag_line();
                self.tag_line();
            }
            BraceStyle::NextLine => self.tag_line(),
        }
        self.print(brace, SyntaxHighlight::NoColor);
    }
    /// End an indented section and emit its closing brace on a line of its own
    /// (`closeBraceIndent`).
    fn close_brace_indent(&mut self, brace: &str, id: i32) {
        self.stop_indent(id);
        self.tag_line();
        self.print(brace, SyntaxHighlight::NoColor);
    }
}

/// An emitter that writes the plain text of the tokens and nothing else (`EmitNoMarkup`).
#[derive(Debug, Default)]
pub struct EmitNoMarkup {
    state: EmitState,
    out: Vec<u8>,
}

impl EmitNoMarkup {
    /// Construct an emitter with an empty output.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an emitter whose output starts with `carry`.
    pub fn with_output(carry: Vec<u8>) -> Self {
        EmitNoMarkup {
            state: EmitState::default(),
            out: carry,
        }
    }

    fn write(&mut self, text: &str) {
        self.out.extend_from_slice(text.as_bytes());
    }

    fn line(&mut self, indent: i32) {
        self.out.push(b'\n');
        self.out.extend(std::iter::repeat(b' ').take(indent.max(0) as usize));
    }
}

impl Emit for EmitNoMarkup {
    fn state(&self) -> &EmitState {
        &self.state
    }
    fn state_mut(&mut self) -> &mut EmitState {
        &mut self.state
    }
    fn begin_document(&mut self) -> i32 {
        0
    }
    fn end_document(&mut self, _id: i32) {}
    fn begin_function(&mut self) -> i32 {
        0
    }
    fn end_function(&mut self, _id: i32) {}
    fn begin_block(&mut self, _block_index: i32) -> i32 {
        0
    }
    fn end_block(&mut self, _id: i32) {}
    fn tag_line(&mut self) {
        let indent = self.state.indent_level;
        self.line(indent);
    }
    fn tag_line_indent(&mut self, indent: i32) {
        self.line(indent);
    }
    fn begin_return_type(&mut self, _vn: Option<VarnodeRef>) -> i32 {
        0
    }
    fn end_return_type(&mut self, _id: i32) {}
    fn begin_var_decl(&mut self, _symbol_id: u64) -> i32 {
        0
    }
    fn end_var_decl(&mut self, _id: i32) {}
    fn begin_statement(&mut self, _op: Option<OpRef>) -> i32 {
        0
    }
    fn end_statement(&mut self, _id: i32) {}
    fn begin_func_proto(&mut self) -> i32 {
        0
    }
    fn end_func_proto(&mut self, _id: i32) {}
    fn tag_variable(&mut self, name: &str, _hl: SyntaxHighlight, _vn: Option<VarnodeRef>, _op: Option<OpRef>) {
        self.write(name);
    }
    fn tag_op(&mut self, name: &str, _hl: SyntaxHighlight, _op: Option<OpRef>) {
        self.write(name);
    }
    fn tag_func_name(&mut self, name: &str, _hl: SyntaxHighlight, _op: Option<OpRef>) {
        self.write(name);
    }
    fn tag_type(&mut self, name: &str, _hl: SyntaxHighlight, _ct: &DatatypeRef) {
        self.write(name);
    }
    fn tag_field(&mut self, name: &str, _hl: SyntaxHighlight, _ct: Option<&DatatypeRef>, _off: i32, _op: Option<OpRef>) {
        self.write(name);
    }
    fn tag_bit_field(&mut self, name: &str, _hl: SyntaxHighlight, _ct: &DatatypeRef, _id: i32, _op: Option<OpRef>) {
        self.write(name);
    }
    fn tag_comment(&mut self, name: &str, _hl: SyntaxHighlight, _spc: &SpaceTag, _off: u64) {
        self.write(name);
    }
    fn tag_label(&mut self, name: &str, _hl: SyntaxHighlight, _spc: &SpaceTag, _off: u64) {
        self.write(name);
    }
    fn tag_case_label(&mut self, name: &str, _hl: SyntaxHighlight, _op: Option<OpRef>, _value: u64) {
        self.write(name);
    }
    fn print(&mut self, data: &str, _hl: SyntaxHighlight) {
        self.write(data);
    }
    fn open_paren(&mut self, paren: &str, id: i32) -> i32 {
        self.write(paren);
        self.state.paren_level += 1;
        id
    }
    fn close_paren(&mut self, paren: &str, _id: i32) {
        self.write(paren);
        self.state.paren_level -= 1;
    }
    fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
    fn emits_markup(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(e: &mut impl Emit) -> String {
        String::from_utf8(e.take_output()).unwrap()
    }

    #[test]
    fn highlight_values_are_the_marshalled_colours() {
        assert_eq!(SyntaxHighlight::Keyword.value(), 0);
        assert_eq!(SyntaxHighlight::Comment.value(), 1);
        assert_eq!(SyntaxHighlight::NoColor.value(), 8);
        assert_eq!(SyntaxHighlight::Special.value(), 10);
        assert_eq!(BraceStyle::SkipLine as i32, 2);
    }

    #[test]
    fn no_markup_writes_plain_text_with_indent_levels() {
        let mut e = EmitNoMarkup::new();
        e.print("if", SyntaxHighlight::Keyword);
        e.spaces(1, 0);
        let id = e.open_paren("(", 0);
        assert_eq!(id, 0);
        assert_eq!(e.paren_level(), 1);
        e.tag_variable("x", SyntaxHighlight::Var, Some(4), Some(9));
        e.close_paren(")", id);
        assert_eq!(e.paren_level(), 0);
        let ind = e.start_indent();
        e.tag_line();
        e.tag_op("=", SyntaxHighlight::NoColor, None);
        e.stop_indent(ind);
        e.tag_line();
        assert_eq!(text(&mut e), "if (x)\n  =\n");
        assert!(!e.emits_markup());
    }

    #[test]
    fn indent_increment_is_configurable_and_reset() {
        let mut e = EmitNoMarkup::new();
        assert_eq!(e.indent_increment(), 2);
        e.set_indent_increment(4);
        let id = e.start_indent();
        e.tag_line();
        e.stop_indent(id);
        assert_eq!(text(&mut e), "\n    ");
        e.reset_defaults();
        assert_eq!(e.indent_increment(), 2);
        assert_eq!(e.max_line_size(), -1);
    }

    #[test]
    fn spaces_over_ten_are_written_in_full() {
        let mut e = EmitNoMarkup::new();
        e.spaces(0, 0);
        e.spaces(13, 0);
        assert_eq!(text(&mut e), " ".repeat(13));
    }

    #[test]
    fn brace_styles_place_the_brace() {
        let mut e = EmitNoMarkup::new();
        let id = e.open_brace_indent("{", BraceStyle::SameLine);
        e.tag_line();
        e.print("a;", SyntaxHighlight::NoColor);
        e.close_brace_indent("}", id);
        assert_eq!(text(&mut e), " {\n  a;\n}");

        let id = e.open_brace_indent("{", BraceStyle::NextLine);
        e.close_brace_indent("}", id);
        assert_eq!(text(&mut e), "\n{\n}");

        let id = e.open_brace_indent("{", BraceStyle::SkipLine);
        e.close_brace_indent("}", id);
        assert_eq!(text(&mut e), "\n\n{\n}");

        e.open_brace("{", BraceStyle::NextLine);
        assert_eq!(text(&mut e), "\n{");
    }

    #[test]
    fn a_pending_brace_is_not_run_by_the_plain_emitter_line_break() {
        // EmitNoMarkup::tagLine does not call emitPending in C++
        let mut e = EmitNoMarkup::new();
        let t = e.set_pending_print(PendPrint::Brace { brace: "{".into(), style: BraceStyle::SameLine });
        assert!(e.has_pending_print(t));
        e.tag_line();
        assert!(e.has_pending_print(t));
        e.emit_pending();
        assert!(!e.has_pending_print(t));
        assert_eq!(e.take_indent_id(t), 0);
        assert_eq!(e.take_indent_id(t), -1); // read once
        assert_eq!(text(&mut e), "\n {");
    }

    #[test]
    fn a_cancelled_pending_print_never_runs() {
        let mut e = EmitNoMarkup::new();
        let t = e.set_pending_print(PendPrint::Brace { brace: "{".into(), style: BraceStyle::NextLine });
        e.cancel_pending_print();
        e.emit_pending();
        assert!(!e.has_pending_print(t));
        assert_eq!(e.take_indent_id(t), -1);
        assert_eq!(text(&mut e), "");
        // a newer one replaces an older one
        let a = e.set_pending_print(PendPrint::Brace { brace: "{".into(), style: BraceStyle::SameLine });
        let b = e.set_pending_print(PendPrint::Brace { brace: "{".into(), style: BraceStyle::SameLine });
        assert!(!e.has_pending_print(a) && e.has_pending_print(b));
        e.clear();
        assert!(!e.has_pending_print(b));
    }

    #[test]
    fn default_flush_succeeds() {
        let mut e = EmitNoMarkup::with_output(b"abc".to_vec());
        assert!(e.flush().is_ok());
        assert!(e.set_max_line_size(5).is_ok()); // only the pretty printer validates
        assert_eq!(text(&mut e), "abc");
    }
}
