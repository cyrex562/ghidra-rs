//! `TokenSplit`: one buffered token of the pretty printer.

use crate::decompiler::core::error::{CoreError, CoreResult};

use super::emit::{DatatypeRef, Emit, OpRef, SpaceTag, SyntaxHighlight, VarnodeRef};

/// The general class of a token (`TokenSplit::printclass`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrintClass {
    /// Starts a printing group.
    Begin,
    /// Ends a printing group.
    End,
    /// Actual content.
    #[default]
    TokenString,
    /// White space, where line breaks can be inserted.
    TokenBreak,
    /// Start of a new nesting level.
    BeginIndent,
    /// End of a nesting level.
    EndIndent,
    /// Start of a comment block.
    BeginComment,
    /// End of a comment block.
    EndComment,
    /// Mark-up that does not affect pretty printing.
    Ignore,
}

/// The kind of call a token records (`TokenSplit::tag_type`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TagType {
    /// Start of a document.
    DocuB,
    /// End of a document.
    DocuE,
    /// Start of a function body.
    FuncB,
    /// End of a function body.
    FuncE,
    /// Start of a control-flow section.
    BlocB,
    /// End of a control-flow section.
    BlocE,
    /// Start of a return type declaration.
    RtypB,
    /// End of a return type declaration.
    RtypE,
    /// Start of a variable declaration.
    VardB,
    /// End of a variable declaration.
    VardE,
    /// Start of a statement.
    StatB,
    /// End of a statement.
    StatE,
    /// Start of a function prototype.
    ProtB,
    /// End of a function prototype.
    ProtE,
    /// A variable identifier.
    VariT,
    /// An operator.
    OpT,
    /// A function identifier.
    FnamT,
    /// A data-type identifier.
    TypeT,
    /// A field name of a structured data-type.
    FieldT,
    /// A bitfield name in a structured data-type.
    BitfieldT,
    /// Part of a comment block.
    CommT,
    /// A code label.
    LabelT,
    /// A case label.
    CaseT,
    /// Other unspecified syntax.
    #[default]
    SyntT,
    /// Open parenthesis.
    OparT,
    /// Close parenthesis.
    CparT,
    /// Start of an arbitrary (invisible) grouping.
    OinvT,
    /// End of an arbitrary (invisible) grouping.
    CinvT,
    /// White space.
    SpacT,
    /// Required line break.
    BumpT,
    /// Required line break with a one-time indent level.
    LineT,
}

/// Size given to a break that must become a line break, and to the `tagLine` tokens.
pub const FORCED_BREAK: i32 = 999_999;

/// A token (or a begin/end delimiter) queued by the pretty printer (`TokenSplit`).
///
/// The C++ union of markup pointers is the set of `Option` fields below; only the ones the token's
/// [`TagType`] names are meaningful.
#[derive(Clone, Debug, Default)]
pub struct TokenSplit {
    tagtype: TagType,
    delimtype: PrintClass,
    tok: String,
    hl: SyntaxHighlight,
    op: Option<OpRef>,
    vn: Option<VarnodeRef>,
    block: i32,
    symbol: u64,
    datatype: Option<DatatypeRef>,
    space: Option<SpaceTag>,
    off: u64,
    indentbump: i32,
    numspaces: i32,
    size: i32,
    count: i32,
}

impl TokenSplit {
    /// Make this a `beginDocument` token with delimiter id `id`.
    pub fn begin_document(&mut self, id: i32) -> i32 {
        self.tagtype = TagType::DocuB;
        self.delimtype = PrintClass::Begin;
        self.size = 0;
        self.count = id;
        id
    }
    /// Make this an `endDocument` token.
    pub fn end_document(&mut self, id: i32) {
        self.tagtype = TagType::DocuE;
        self.delimtype = PrintClass::End;
        self.size = 0;
        self.count = id;
    }
    /// Make this a `beginFunction` token.
    pub fn begin_function(&mut self, id: i32) -> i32 {
        self.tagtype = TagType::FuncB;
        self.delimtype = PrintClass::Begin;
        self.size = 0;
        self.count = id;
        id
    }
    /// Make this an `endFunction` token.
    pub fn end_function(&mut self, id: i32) {
        self.tagtype = TagType::FuncE;
        self.delimtype = PrintClass::End;
        self.size = 0;
        self.count = id;
    }
    /// Make this a `beginBlock` token.
    pub fn begin_block(&mut self, block_index: i32, id: i32) -> i32 {
        self.tagtype = TagType::BlocB;
        self.delimtype = PrintClass::Ignore;
        self.block = block_index;
        self.count = id;
        id
    }
    /// Make this an `endBlock` token.
    pub fn end_block(&mut self, id: i32) {
        self.tagtype = TagType::BlocE;
        self.delimtype = PrintClass::Ignore;
        self.count = id;
    }
    /// Make this a `beginReturnType` token.
    pub fn begin_return_type(&mut self, vn: Option<VarnodeRef>, id: i32) -> i32 {
        self.tagtype = TagType::RtypB;
        self.delimtype = PrintClass::Begin;
        self.vn = vn;
        self.count = id;
        id
    }
    /// Make this an `endReturnType` token.
    pub fn end_return_type(&mut self, id: i32) {
        self.tagtype = TagType::RtypE;
        self.delimtype = PrintClass::End;
        self.count = id;
    }
    /// Make this a `beginVarDecl` token.
    pub fn begin_var_decl(&mut self, symbol_id: u64, id: i32) -> i32 {
        self.tagtype = TagType::VardB;
        self.delimtype = PrintClass::Begin;
        self.symbol = symbol_id;
        self.count = id;
        id
    }
    /// Make this an `endVarDecl` token.
    pub fn end_var_decl(&mut self, id: i32) {
        self.tagtype = TagType::VardE;
        self.delimtype = PrintClass::End;
        self.count = id;
    }
    /// Make this a `beginStatement` token.
    pub fn begin_statement(&mut self, op: Option<OpRef>, id: i32) -> i32 {
        self.tagtype = TagType::StatB;
        self.delimtype = PrintClass::Begin;
        self.op = op;
        self.count = id;
        id
    }
    /// Make this an `endStatement` token.
    pub fn end_statement(&mut self, id: i32) {
        self.tagtype = TagType::StatE;
        self.delimtype = PrintClass::End;
        self.count = id;
    }
    /// Make this a `beginFuncProto` token.
    pub fn begin_func_proto(&mut self, id: i32) -> i32 {
        self.tagtype = TagType::ProtB;
        self.delimtype = PrintClass::Begin;
        self.count = id;
        id
    }
    /// Make this an `endFuncProto` token.
    pub fn end_func_proto(&mut self, id: i32) {
        self.tagtype = TagType::ProtE;
        self.delimtype = PrintClass::End;
        self.count = id;
    }

    fn content(&mut self, name: &str, tag: TagType, hl: SyntaxHighlight) {
        self.tok = name.to_string();
        self.size = name.len() as i32;
        self.tagtype = tag;
        self.delimtype = PrintClass::TokenString;
        self.hl = hl;
    }

    /// Make this a `tagVariable` token.
    pub fn tag_variable(&mut self, name: &str, hl: SyntaxHighlight, vn: Option<VarnodeRef>, op: Option<OpRef>) {
        self.content(name, TagType::VariT, hl);
        self.vn = vn;
        self.op = op;
    }
    /// Make this a `tagOp` token.
    pub fn tag_op(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>) {
        self.content(name, TagType::OpT, hl);
        self.op = op;
    }
    /// Make this a `tagFuncName` token.
    pub fn tag_func_name(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>) {
        self.content(name, TagType::FnamT, hl);
        self.op = op;
    }
    /// Make this a `tagType` token.
    pub fn tag_type(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef) {
        self.content(name, TagType::TypeT, hl);
        self.datatype = Some(ct.clone());
    }
    /// Make this a `tagField` token.
    pub fn tag_field(&mut self, name: &str, hl: SyntaxHighlight, ct: Option<&DatatypeRef>, off: i32, op: Option<OpRef>) {
        self.content(name, TagType::FieldT, hl);
        self.datatype = ct.cloned();
        self.off = off as i64 as u64;
        self.op = op;
    }
    /// Make this a `tagBitField` token.
    pub fn tag_bit_field(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef, id: i32, op: Option<OpRef>) {
        self.content(name, TagType::BitfieldT, hl);
        self.datatype = Some(ct.clone());
        self.off = id as i64 as u64;
        self.op = op;
    }
    /// Make this a `tagComment` token.
    pub fn tag_comment(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64) {
        self.content(name, TagType::CommT, hl);
        self.space = Some(spc.clone());
        self.off = off;
    }
    /// Make this a `tagLabel` token.
    pub fn tag_label(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64) {
        self.content(name, TagType::LabelT, hl);
        self.space = Some(spc.clone());
        self.off = off;
    }
    /// Make this a `tagCaseLabel` token.
    pub fn tag_case_label(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>, value: u64) {
        self.content(name, TagType::CaseT, hl);
        self.op = op;
        self.off = value;
    }
    /// Make this a `print` token (other syntax).
    pub fn print(&mut self, data: &str, hl: SyntaxHighlight) {
        self.content(data, TagType::SyntT, hl);
    }
    /// Make this an `openParen` token.
    pub fn open_paren(&mut self, paren: &str, id: i32) {
        self.tok = paren.to_string();
        self.size = 1;
        self.tagtype = TagType::OparT;
        self.delimtype = PrintClass::TokenString;
        self.count = id;
    }
    /// Make this a `closeParen` token.
    pub fn close_paren(&mut self, paren: &str, id: i32) {
        self.tok = paren.to_string();
        self.size = 1;
        self.tagtype = TagType::CparT;
        self.delimtype = PrintClass::TokenString;
        self.count = id;
    }
    /// Make this an `openGroup` token.
    pub fn open_group(&mut self, id: i32) -> i32 {
        self.tagtype = TagType::OinvT;
        self.delimtype = PrintClass::Begin;
        self.count = id;
        id
    }
    /// Make this a `closeGroup` token.
    pub fn close_group(&mut self, id: i32) {
        self.tagtype = TagType::CinvT;
        self.delimtype = PrintClass::End;
        self.count = id;
    }
    /// Make this a `startIndent` token.
    pub fn start_indent(&mut self, bump: i32, id: i32) -> i32 {
        self.tagtype = TagType::BumpT;
        self.delimtype = PrintClass::BeginIndent;
        self.indentbump = bump;
        self.size = 0;
        self.count = id;
        id
    }
    /// Make this a `stopIndent` token.
    pub fn stop_indent(&mut self, id: i32) {
        self.tagtype = TagType::BumpT;
        self.delimtype = PrintClass::EndIndent;
        self.size = 0;
        self.count = id;
    }
    /// Make this a `startComment` token.
    pub fn start_comment(&mut self, id: i32) -> i32 {
        self.tagtype = TagType::OinvT;
        self.delimtype = PrintClass::BeginComment;
        self.count = id;
        id
    }
    /// Make this a `stopComment` token.
    pub fn stop_comment(&mut self, id: i32) {
        self.tagtype = TagType::CinvT;
        self.delimtype = PrintClass::EndComment;
        self.count = id;
    }
    /// Make this a `spaces` token: `num` spaces of white space, or `bump` of indent if the space
    /// becomes a line break.
    pub fn spaces(&mut self, num: i32, bump: i32) {
        self.tagtype = TagType::SpacT;
        self.delimtype = PrintClass::TokenBreak;
        self.numspaces = num;
        self.indentbump = bump;
    }
    /// Make this a forced line break at the current indent (`tagLine`).
    pub fn tag_line(&mut self) {
        self.tagtype = TagType::BumpT;
        self.delimtype = PrintClass::TokenBreak;
        self.numspaces = FORCED_BREAK;
        self.indentbump = 0;
    }
    /// Make this a forced line break with an absolute indent (`tagLine(indent)`).
    pub fn tag_line_indent(&mut self, indent: i32) {
        self.tagtype = TagType::LineT;
        self.delimtype = PrintClass::TokenBreak;
        self.numspaces = FORCED_BREAK;
        self.indentbump = indent;
    }

    /// Send this token to an emitter: the call matching the token type is made with the content
    /// the token holds (`TokenSplit::print(Emit *)`).
    ///
    /// # Errors
    /// Line-break tokens are interpreted by the pretty printer and must never be replayed.
    pub fn emit_to(&self, emit: &mut impl Emit) -> CoreResult<()> {
        match self.tagtype {
            TagType::DocuB => {
                emit.begin_document();
            }
            TagType::DocuE => emit.end_document(self.count),
            TagType::FuncB => {
                emit.begin_function();
            }
            TagType::FuncE => emit.end_function(self.count),
            TagType::BlocB => {
                emit.begin_block(self.block);
            }
            TagType::BlocE => emit.end_block(self.count),
            TagType::RtypB => {
                emit.begin_return_type(self.vn);
            }
            TagType::RtypE => emit.end_return_type(self.count),
            TagType::VardB => {
                emit.begin_var_decl(self.symbol);
            }
            TagType::VardE => emit.end_var_decl(self.count),
            TagType::StatB => {
                emit.begin_statement(self.op);
            }
            TagType::StatE => emit.end_statement(self.count),
            TagType::ProtB => {
                emit.begin_func_proto();
            }
            TagType::ProtE => emit.end_func_proto(self.count),
            TagType::VariT => emit.tag_variable(&self.tok, self.hl, self.vn, self.op),
            TagType::OpT => emit.tag_op(&self.tok, self.hl, self.op),
            TagType::FnamT => emit.tag_func_name(&self.tok, self.hl, self.op),
            TagType::TypeT => {
                let ct = self.datatype.clone().unwrap_or_default();
                emit.tag_type(&self.tok, self.hl, &ct);
            }
            TagType::FieldT => emit.tag_field(&self.tok, self.hl, self.datatype.as_ref(), self.off as i32, self.op),
            TagType::BitfieldT => {
                let ct = self.datatype.clone().unwrap_or_default();
                emit.tag_bit_field(&self.tok, self.hl, &ct, self.off as i32, self.op);
            }
            TagType::CommT => {
                let spc = self.space.clone().unwrap_or_default();
                emit.tag_comment(&self.tok, self.hl, &spc, self.off);
            }
            TagType::LabelT => {
                let spc = self.space.clone().unwrap_or_default();
                emit.tag_label(&self.tok, self.hl, &spc, self.off);
            }
            TagType::CaseT => emit.tag_case_label(&self.tok, self.hl, self.op, self.off),
            TagType::SyntT => emit.print(&self.tok, self.hl),
            TagType::OparT => {
                emit.open_paren(&self.tok, self.count);
            }
            TagType::CparT => emit.close_paren(&self.tok, self.count),
            TagType::OinvT | TagType::CinvT => {}
            TagType::SpacT => emit.spaces(self.numspaces, 0),
            TagType::LineT | TagType::BumpT => return Err(CoreError::low("Should never get called")),
        }
        Ok(())
    }

    /// The extra indent after a line break (`getIndentBump`).
    pub fn indent_bump(&self) -> i32 {
        self.indentbump
    }
    /// The number of characters of white space (`getNumSpaces`).
    pub fn num_spaces(&self) -> i32 {
        self.numspaces
    }
    /// The number of content characters, or the scan state of a delimiter (`getSize`).
    pub fn size(&self) -> i32 {
        self.size
    }
    /// Set the number of content characters (`setSize`).
    pub fn set_size(&mut self, sz: i32) {
        self.size = sz;
    }
    /// The print class (`getClass`).
    pub fn class(&self) -> PrintClass {
        self.delimtype
    }
    /// The tag type (`getTag`).
    pub fn tag(&self) -> TagType {
        self.tagtype
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::core::print::emit::EmitNoMarkup;

    #[test]
    fn content_tokens_know_their_size_and_class() {
        let mut t = TokenSplit::default();
        t.tag_variable("counter", SyntaxHighlight::Var, Some(3), Some(8));
        assert_eq!((t.class(), t.tag(), t.size()), (PrintClass::TokenString, TagType::VariT, 7));
        t.open_paren("(", 5);
        assert_eq!((t.tag(), t.size()), (TagType::OparT, 1));
        t.tag_line();
        assert_eq!((t.class(), t.num_spaces(), t.indent_bump()), (PrintClass::TokenBreak, FORCED_BREAK, 0));
        t.tag_line_indent(12);
        assert_eq!((t.tag(), t.indent_bump()), (TagType::LineT, 12));
        t.start_indent(2, 4);
        assert_eq!((t.class(), t.indent_bump(), t.size()), (PrintClass::BeginIndent, 2, 0));
        t.start_comment(1);
        assert_eq!(t.class(), PrintClass::BeginComment);
        t.begin_block(6, 2);
        assert_eq!(t.class(), PrintClass::Ignore);
    }

    #[test]
    fn replaying_a_token_calls_the_matching_emitter_method() {
        let mut e = EmitNoMarkup::new();
        let mut t = TokenSplit::default();
        t.tag_op("+", SyntaxHighlight::NoColor, None);
        t.emit_to(&mut e).unwrap();
        t.spaces(3, 0);
        t.emit_to(&mut e).unwrap();
        t.open_paren("(", 0);
        t.emit_to(&mut e).unwrap();
        t.print("x", SyntaxHighlight::Var);
        t.emit_to(&mut e).unwrap();
        t.close_paren(")", 0);
        t.emit_to(&mut e).unwrap();
        t.open_group(1);
        t.emit_to(&mut e).unwrap(); // invisible
        assert_eq!(String::from_utf8(e.take_output()).unwrap(), "+   (x)");
        assert_eq!(e.paren_level(), 0);
    }

    #[test]
    fn line_tokens_cannot_be_replayed() {
        let mut e = EmitNoMarkup::new();
        let mut t = TokenSplit::default();
        t.tag_line();
        assert!(t.emit_to(&mut e).is_err());
        t.tag_line_indent(3);
        assert!(t.emit_to(&mut e).is_err());
    }

    #[test]
    fn negative_field_offsets_survive_the_unsigned_round_trip() {
        let mut t = TokenSplit::default();
        t.tag_field("f", SyntaxHighlight::NoColor, None, -4, None);
        let mut e = EmitNoMarkup::new();
        t.emit_to(&mut e).unwrap();
        assert_eq!(String::from_utf8(e.take_output()).unwrap(), "f");
    }
}
