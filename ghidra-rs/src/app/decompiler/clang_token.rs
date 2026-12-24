//! Port of `ghidra.app.decompiler.ClangToken`.
//!
//! A source code language token: display text plus attributes, optionally linked to the
//! data-flow analysis.
//!
//! # Shape
//!
//! Java's `ClangToken` is a concrete class that eleven other classes extend (`ClangBreak`,
//! `ClangCommentToken`, `ClangFuncNameToken`, `ClangOpToken`, `ClangSyntaxToken`,
//! `ClangVariableToken`, ...), carrying both shared state and behaviour that subclasses override.
//! That splits in Rust into:
//!
//! - [`ClangTokenBase`] -- the shared state (parent, containing line, text, syntax type, matching
//!   flag) and the concrete methods over it. It is directly instantiable, mirroring `new
//!   ClangToken(par)`.
//! - [`ClangToken`] -- the trait declaring the operations subclasses override
//!   ([`is_variable_ref`](ClangToken::is_variable_ref),
//!   [`get_varnode`](ClangToken::get_varnode), [`get_pcode_op`](ClangToken::get_pcode_op),
//!   [`get_high_variable`](ClangToken::get_high_variable),
//!   [`get_high_symbol`](ClangToken::get_high_symbol), [`get_scalar`](ClangToken::get_scalar),
//!   [`decode`](ClangToken::decode)), each with the base-class default. Implementors supply
//!   [`base`](ClangToken::base)/[`base_mut`](ClangToken::base_mut) so the shared accessors come
//!   for free.
//!
//! # Not modeled
//!
//! `ClangToken.iterator(boolean)` is a one-line factory for `new TokenIterator(this, forward)`;
//! all of its behaviour (the lazy `Parent()`/`Child()` tree walk with an explicit ancestor stack)
//! lives in `TokenIterator`, which is not ported. It therefore comes with `TokenIterator`'s own
//! port rather than being guessed at here -- returning, say, a self-only iterator would be
//! silently wrong for every caller.
//!
//! The eleven subclasses are likewise not ported yet, so
//! [`build_token`](ClangTokenBase::build_token) validates the element id and produces a plain
//! [`ClangTokenBase`] for each of them (see its docs), and
//! [`kind`](ClangToken::kind)/[`ClangTokenKind`] stand in for the `instanceof` checks callers such
//! as [`PrettyPrinter`](crate::app::decompiler::pretty_printer::PrettyPrinter) perform against
//! those subclasses.

use std::sync::Arc;

use crate::app::decompiler::clang_line::ClangLine;
use crate::app::decompiler::clang_node::ClangNode;
use crate::app::seam_stubs::ClangFunction;
use crate::decompiler::core::print::emit::{
    ATTRIB_CLOSE, ATTRIB_INDENT, ATTRIB_OPEN, ATTRIB_OPREF, ATTRIB_VARREF,
};
use crate::program::model::address::Address;
use crate::program::model::pcode::{
    Decoder, DecoderException, HighFunction, HighVariable, OpCode, PcodeFactory, PcodeOp, Varnode,
    ATTRIB_COLOR, ATTRIB_CONTENT, ATTRIB_OFF, ATTRIB_SPACE, ELEM_BITFIELD, ELEM_BREAK, ELEM_COMMENT, ELEM_FIELD, ELEM_FUNCNAME,
    ELEM_LABEL, ELEM_OP, ELEM_SYNTAX, ELEM_TYPE, ELEM_VALUE, ELEM_VARIABLE,
};
use crate::program::model::scalar::scalar::Scalar;
use crate::program::seam_stubs::HighSymbol;

/// Syntax-highlight color of a keyword. Port of `ClangToken.KEYWORD_COLOR`.
///
/// These constants must match the Decompiler's `syntax_highlight` values.
pub const KEYWORD_COLOR: i32 = 0;
/// Port of `ClangToken.COMMENT_COLOR`.
pub const COMMENT_COLOR: i32 = 1;
/// Port of `ClangToken.TYPE_COLOR`.
pub const TYPE_COLOR: i32 = 2;
/// Port of `ClangToken.FUNCTION_COLOR`.
pub const FUNCTION_COLOR: i32 = 3;
/// Port of `ClangToken.VARIABLE_COLOR`.
pub const VARIABLE_COLOR: i32 = 4;
/// Port of `ClangToken.CONST_COLOR`.
pub const CONST_COLOR: i32 = 5;
/// Port of `ClangToken.PARAMETER_COLOR`.
pub const PARAMETER_COLOR: i32 = 6;
/// Port of `ClangToken.GLOBAL_COLOR`.
pub const GLOBAL_COLOR: i32 = 7;
/// Port of `ClangToken.DEFAULT_COLOR`.
pub const DEFAULT_COLOR: i32 = 8;
/// Port of `ClangToken.ERROR_COLOR`.
pub const ERROR_COLOR: i32 = 9;
/// Port of `ClangToken.SPECIAL_COLOR`.
pub const SPECIAL_COLOR: i32 = 10;
/// One past the largest legal color code. Port of `ClangToken.MAX_COLOR`.
pub const MAX_COLOR: i32 = 11;

/// Which `ClangToken` subclass a token stands for, standing in for Java's `instanceof` checks
/// while those subclasses are unported.
///
/// [`PrettyPrinter::get_text`](crate::app::decompiler::pretty_printer::PrettyPrinter::get_text) is
/// the only place this crate currently distinguishes subclasses -- it name-transforms
/// `ClangFuncNameToken`/`ClangVariableToken`/`ClangTypeToken`/`ClangFieldToken`/`ClangLabelToken`
/// and leaves everything else alone. `Generic` covers every other subclass (`ClangOpToken`,
/// `ClangSyntaxToken`, `ClangBreak`, ...). Once a subclass is ported it should carry its identity
/// in its own type and override [`ClangToken::kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClangTokenKind {
    /// A plain `ClangToken`.
    Generic,
    /// `ClangFuncNameToken`.
    FuncName,
    /// `ClangVariableToken`.
    Variable,
    /// `ClangTypeToken`.
    Type,
    /// `ClangFieldToken`.
    Field,
    /// `ClangLabelToken`.
    Label,
    /// `ClangOpToken`.
    Op,
    /// `ClangSyntaxToken`.
    Syntax,
    /// `ClangBreak`.
    Break,
    /// `ClangCommentToken`.
    Comment,
    /// `ClangCaseToken`.
    Case,
    /// `ClangBitFieldToken`.
    BitField,
}

/// What decoding the markup needs of the decompiler's data: the p-code ops and variables that the
/// `opref` and `varref` attributes of a token name.
///
/// This is the part of `PcodeFactory` that `ClangToken.decode` and its subclasses use
/// (`getOpRef` and `getRef`; the data-type manager they also reach for is not modeled, see
/// [`ClangTokenBase`]). Every [`PcodeFactory`] is one.
pub trait ClangPcodeRefs {
    /// The variable registered under `refid` (`PcodeFactory.getRef`): the create index of the
    /// varnode the decompiler wrote.
    fn get_ref(&self, refid: i32) -> Option<Varnode>;

    /// The op registered under `refid` (`PcodeFactory.getOpRef`): the time of the op the
    /// decompiler wrote.
    fn get_op_ref(&self, refid: i32) -> Option<PcodeOp>;
}

impl<T: PcodeFactory> ClangPcodeRefs for T {
    fn get_ref(&self, refid: i32) -> Option<Varnode> {
        PcodeFactory::get_ref(self, refid)
    }

    fn get_op_ref(&self, refid: i32) -> Option<PcodeOp> {
        PcodeFactory::get_op_ref(self, refid)
    }
}

/// The shared state and concrete behaviour of `ghidra.app.decompiler.ClangToken`.
///
/// Directly usable as a token in its own right (mirroring `new ClangToken(par)`), and embedded by
/// each ported subclass, which reaches it through [`ClangToken::base`]/[`ClangToken::base_mut`].
pub struct ClangTokenBase {
    parent: Option<Arc<dyn ClangNode>>,
    /// The line number of the [`ClangLine`] this token belongs to, or `None` if it hasn't been
    /// added to one.
    ///
    /// Java holds the `ClangLine` itself here, but a `ClangLine` owns its tokens, so a real
    /// back-pointer would be a self-reference. The line number is what identifies the line, so
    /// that is what is retained; see [`ClangToken::get_line_parent`].
    line_parent: Option<i32>,
    text: String,
    syntax_type: i32,
    matching_token: bool,
    kind: ClangTokenKind,
    /// The p-code op the token stands for (`op` of the variable, op, function-name, field, case
    /// and bit-field tokens).
    op: Option<PcodeOp>,
    /// The variable the token stands for (`ClangVariableToken.varnode`).
    varnode: Option<Varnode>,
    /// The address a comment is about (`ClangCommentToken.srcaddr`) or a label labels
    /// (`ClangLabelToken.blockaddr`).
    addr: Option<Address>,
    /// The constant of a `case` label (`ClangCaseToken.value`).
    value: u64,
    /// The indent of the line a break starts (`ClangBreak.indent`).
    indent: i32,
    /// The ids that pair an opening and a closing parenthesis (`ClangSyntaxToken.open/close`).
    open: i32,
    close: i32,
}

impl ClangTokenBase {
    /// Port of `ClangToken(ClangNode)`. The text starts out empty (Java starts it as `null`;
    /// `getText()` is typed as a plain `String` here, so the empty string stands in for the
    /// not-yet-decoded state).
    pub fn new(par: Option<Arc<dyn ClangNode>>) -> Self {
        Self {
            parent: par,
            line_parent: None,
            text: String::new(),
            syntax_type: DEFAULT_COLOR,
            matching_token: false,
            kind: ClangTokenKind::Generic,
            op: None,
            varnode: None,
            addr: None,
            value: 0,
            indent: 0,
            open: -1,
            close: -1,
        }
    }

    /// Port of `ClangToken(ClangNode, String)`.
    pub fn with_text(par: Option<Arc<dyn ClangNode>>, txt: impl Into<String>) -> Self {
        Self {
            text: txt.into(),
            ..Self::new(par)
        }
    }

    /// Port of `ClangToken(ClangNode, String, int)`.
    pub fn with_color(
        par: Option<Arc<dyn ClangNode>>,
        txt: impl Into<String>,
        color: i32,
    ) -> Self {
        Self {
            syntax_type: color,
            ..Self::with_text(par, txt)
        }
    }

    /// Build a token that stands in for one of the unported `ClangToken` subclasses, tagged with
    /// the [`ClangTokenKind`] callers use in place of `instanceof`. Has no Java counterpart --
    /// Java constructs the subclass itself.
    pub fn with_kind(
        par: Option<Arc<dyn ClangNode>>,
        txt: impl Into<String>,
        kind: ClangTokenKind,
        color: i32,
    ) -> Self {
        Self {
            kind,
            ..Self::with_color(par, txt, color)
        }
    }

    /// Decode one specialized token from the current position in an encoded stream. This serves
    /// as a factory for allocating the various objects derived from `ClangToken`. Port of
    /// `ClangToken.buildToken(int, ClangNode, Decoder, PcodeFactory)`.
    ///
    /// Java allocates a different subclass per element id; those subclasses are not ported yet,
    /// so every recognized id yields a [`ClangTokenBase`] carrying the corresponding
    /// [`ClangTokenKind`] (`Generic` where the subclass isn't one callers distinguish). The
    /// element-id validation -- and hence the `DecoderException` for anything else -- is faithful,
    /// as is decoding the token's own attributes.
    pub fn build_token(
        node: i32,
        par: Option<Arc<dyn ClangNode>>,
        decoder: &dyn Decoder,
        pfactory: &dyn ClangPcodeRefs,
    ) -> Result<Box<dyn ClangToken>, DecoderException> {
        let kind = if node == ELEM_VARIABLE.id {
            ClangTokenKind::Variable
        } else if node == ELEM_FUNCNAME.id {
            ClangTokenKind::FuncName
        } else if node == ELEM_TYPE.id {
            ClangTokenKind::Type
        } else if node == ELEM_LABEL.id {
            ClangTokenKind::Label
        } else if node == ELEM_FIELD.id {
            ClangTokenKind::Field
        } else if node == ELEM_OP.id {
            ClangTokenKind::Op
        } else if node == ELEM_SYNTAX.id {
            ClangTokenKind::Syntax
        } else if node == ELEM_BREAK.id {
            ClangTokenKind::Break
        } else if node == ELEM_COMMENT.id {
            ClangTokenKind::Comment
        } else if node == ELEM_BITFIELD.id {
            ClangTokenKind::BitField
        } else if node == ELEM_VALUE.id {
            ClangTokenKind::Case
        } else {
            return Err(DecoderException::new("Expecting token element"));
        };

        let mut token = ClangTokenBase::new(par);
        token.kind = kind;
        token.decode(decoder, pfactory)?;
        Ok(Box::new(token))
    }

    /// The address the token stands for, by the subclass it is: the target of the sequence number
    /// of its op (`ClangVariableToken`, `ClangOpToken`, `ClangFuncNameToken`, `ClangCaseToken`),
    /// the address of a comment or label, none for the others.
    fn token_address(&self) -> Option<Address> {
        match self.kind {
            ClangTokenKind::Variable
            | ClangTokenKind::Op
            | ClangTokenKind::FuncName
            | ClangTokenKind::Case => self.op.as_ref().map(|op| op.seqnum.get_target().clone()),
            ClangTokenKind::Comment | ClangTokenKind::Label => self.addr.clone(),
            _ => None,
        }
    }

    /// The indent of the line a break token starts (`ClangBreak.getIndent()`); `0` for any other
    /// token.
    pub fn get_indent(&self) -> i32 {
        self.indent
    }

    /// The value of a `case` label (`ClangCaseToken.getValue()`); `0` for any other token.
    pub fn get_value(&self) -> u64 {
        self.value
    }

    /// The id pairing an opening parenthesis with its close (`ClangSyntaxToken.getOpen()`), `-1`
    /// when the token is not one.
    pub fn get_open(&self) -> i32 {
        self.open
    }

    /// The id pairing a closing parenthesis with its open (`ClangSyntaxToken.getClose()`), `-1`
    /// when the token is not one.
    pub fn get_close(&self) -> i32 {
        self.close
    }

    /// A copy of a comment token with other text (`ClangCommentToken.derive`): same parent, line,
    /// color and address.
    pub fn derive_comment(source: &ClangTokenBase, text: &str) -> ClangTokenBase {
        ClangTokenBase {
            parent: source.parent.clone(),
            line_parent: source.line_parent,
            text: text.to_string(),
            syntax_type: source.syntax_type,
            matching_token: false,
            kind: ClangTokenKind::Comment,
            op: None,
            varnode: None,
            addr: source.addr.clone(),
            value: 0,
            indent: 0,
            open: -1,
            close: -1,
        }
    }

    /// A copy of this token, as `PrettyPrinter` and `DecompilerUtils.toLines` hand a line the
    /// tokens of the tree it was built from. The copy has no parent and no line yet.
    pub fn duplicate(&self) -> ClangTokenBase {
        ClangTokenBase {
            parent: None,
            line_parent: None,
            text: self.text.clone(),
            syntax_type: self.syntax_type,
            matching_token: false,
            kind: self.kind,
            op: self.op.clone(),
            varnode: self.varnode.clone(),
            addr: self.addr.clone(),
            value: self.value,
            indent: self.indent,
            open: self.open,
            close: self.close,
        }
    }

    /// Build a spacer token indenting `indent` levels, each level being `indent_str`. Port of
    /// `ClangToken.buildSpacer(ClangNode, int, String)` (which builds a `ClangSyntaxToken`; that
    /// subclass adds only open/close brace bookkeeping, which a spacer never uses).
    pub fn build_spacer(
        par: Option<Arc<dyn ClangNode>>,
        indent: i32,
        indent_str: &str,
    ) -> ClangTokenBase {
        ClangTokenBase::with_text(par, indent_str.repeat(indent.max(0) as usize))
    }
}

impl ClangNode for ClangTokenBase {
    /// Port of `ClangToken.Parent()`.
    fn parent(&self) -> Option<&dyn ClangNode> {
        self.parent.as_deref()
    }

    /// Port of `getMinAddress()` of `ClangToken` and its subclasses: a bare token has no address;
    /// a variable, op, function-name or case token has the address of its p-code op, and a comment
    /// or label token the address it is about.
    fn get_min_address(&self) -> Option<Address> {
        self.token_address()
    }

    /// Port of `getMaxAddress()` of `ClangToken` and its subclasses: the same address as
    /// [`get_min_address`](ClangNode::get_min_address).
    fn get_max_address(&self) -> Option<Address> {
        self.token_address()
    }

    /// Port of `ClangToken.numChildren()`: a token is a leaf.
    fn num_children(&self) -> usize {
        0
    }

    /// Port of `ClangToken.Child(int)`, which always returns `null`.
    ///
    /// # Panics
    /// Always -- a token has no children, so there is no reference to hand back.
    fn child(&self, i: usize) -> &dyn ClangNode {
        panic!("ClangToken has no children, requested index {i}")
    }

    /// Port of `ClangToken.getClangFunction()`.
    ///
    /// # Panics
    /// Panics if this token has no parent, mirroring the `null` Java returns in that case (and
    /// matching [`ClangTokenGroup::get_clang_function`](crate::app::decompiler::ClangTokenGroup)).
    fn get_clang_function(&self) -> Box<dyn ClangFunction> {
        self.parent
            .as_ref()
            .expect("ClangToken.getClangFunction() called with no parent")
            .get_clang_function()
    }

    /// Port of `ClangToken.flatten(List<ClangNode>)`: a token flattens to itself.
    fn flatten<'a>(&'a self, list: &mut Vec<&'a dyn ClangNode>) {
        list.push(self);
    }

    /// A `ClangToken` is always the leaf case in
    /// [`TokenIterator`](crate::app::decompiler::TokenIterator)'s tree walk (mirrors Java's
    /// `instanceof ClangToken` check). See [`ClangNode::is_clang_token`] for why this override
    /// exists at all.
    fn is_clang_token(&self) -> bool {
        true
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl std::fmt::Display for ClangTokenBase {
    /// Port of `ClangToken.toString()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.text)
    }
}

/// The operations a `ClangToken` subclass overrides, plus the shared accessors over
/// [`ClangTokenBase`].
///
/// Every method below has the base-class behaviour as its default, so a subclass overrides only
/// what Java's subclass overrides.
pub trait ClangToken: ClangNode {
    /// The shared token state. Implementors return their embedded [`ClangTokenBase`].
    fn base(&self) -> &ClangTokenBase;

    /// Mutable counterpart of [`base`](Self::base).
    fn base_mut(&mut self) -> &mut ClangTokenBase;

    /// Get the line number of the line of text containing this token, or `None` if it isn't part
    /// of a line yet. Port of `ClangToken.getLineParent()`, which returns the `ClangLine` itself;
    /// see [`ClangTokenBase::line_parent`](ClangTokenBase) for why only the number is kept.
    fn get_line_parent(&self) -> Option<i32> {
        self.base().line_parent
    }

    /// Set (change) the line which this text element is part of. Port of
    /// `ClangToken.setLineParent(ClangLine)`.
    fn set_line_parent(&mut self, line: &ClangLine) {
        self.base_mut().line_parent = Some(line.get_line_number());
    }

    /// Whether this token has been added to a [`ClangLine`].
    fn has_line_parent(&self) -> bool {
        self.base().line_parent.is_some()
    }

    /// Set whether or not additional "matching" highlighting is applied to this token. Currently
    /// this means a bounding box is drawn around the token. Port of
    /// `ClangToken.setMatchingToken(boolean)`.
    fn set_matching_token(&mut self, matching_token: bool) {
        self.base_mut().matching_token = matching_token;
    }

    /// `true` if this token should be displayed with "matching" highlighting. Port of
    /// `ClangToken.isMatchingToken()`.
    fn is_matching_token(&self) -> bool {
        self.base().matching_token
    }

    /// Get the "syntax" type (color) associated with this token (keyword, type, etc). Port of
    /// `ClangToken.getSyntaxType()`.
    fn get_syntax_type(&self) -> i32 {
        self.base().syntax_type
    }

    /// Set the "syntax" type (color) associated with this token. Port of the package-private
    /// `ClangToken.setSyntaxType(int)`.
    fn set_syntax_type(&mut self, syntax_type: i32) {
        self.base_mut().syntax_type = syntax_type;
    }

    /// This token's display text. Port of `ClangToken.getText()`.
    fn get_text(&self) -> &str {
        &self.base().text
    }

    /// Set this token's display text. Port of the package-private
    /// `ClangToken.setText(String)`.
    fn set_text(&mut self, text: &str) {
        self.base_mut().text = text.to_string();
    }

    /// Which `ClangToken` subclass this token stands for. See [`ClangTokenKind`]; this has no
    /// Java counterpart (Java uses `instanceof`).
    fn kind(&self) -> ClangTokenKind {
        self.base().kind
    }

    /// `true` if this token represents a variable (in source code). Port of
    /// `ClangToken.isVariableRef()`.
    fn is_variable_ref(&self) -> bool {
        false
    }

    /// The high-level variable associated with this token, or `None`. Port of
    /// `ClangToken.getHighVariable()`.
    fn get_high_variable(&self) -> Option<Arc<dyn HighVariable>> {
        None
    }

    /// The symbol associated with this token, or `None`. The token may be directly associated
    /// with the symbol or with a reference, in which case the symbol is looked up in the
    /// containing `HighFunction`. Port of `ClangToken.getHighSymbol(HighFunction)`.
    fn get_high_symbol(&self, high_function: &dyn HighFunction) -> Option<Arc<dyn HighSymbol>> {
        let _ = high_function;
        None
    }

    /// The variable (`Varnode`) in the data-flow this token represents, or `None`. Port of
    /// `ClangToken.getVarnode()`.
    fn get_varnode(&self) -> Option<&Varnode> {
        None
    }

    /// The p-code operator in the data-flow this token represents, or `None`. Port of
    /// `ClangToken.getPcodeOp()`.
    fn get_pcode_op(&self) -> Option<&PcodeOp> {
        None
    }

    /// The underlying integer constant this token represents, or `None`. Port of
    /// `ClangToken.getScalar()`.
    fn get_scalar(&self) -> Option<Scalar> {
        None
    }

    /// The entry address of the function a function-name token calls, when it is the name in a
    /// direct call: input 0 of the `CALL` op of a `ClangFuncNameToken`. `None` for every other
    /// token and for an indirect call. Has no Java counterpart (Java's callers read
    /// `getPcodeOp().getInput(0).getAddress()` themselves).
    fn callee_entry(&self) -> Option<Address> {
        None
    }

    /// Decode this token from the current position in an encoded stream. Port of
    /// `ClangToken.decode(Decoder, PcodeFactory)` (and of each subclass's override, which the
    /// token's [`kind`](Self::kind) selects).
    ///
    /// `pfactory` looks up the p-code objects the attributes of a variable, op, function-name,
    /// field, case and bit-field token reference.
    fn decode(
        &mut self,
        decoder: &dyn Decoder,
        pfactory: &dyn ClangPcodeRefs,
    ) -> Result<(), DecoderException> {
        decode_token(self.base_mut(), decoder, pfactory)
    }
}

impl ClangToken for ClangTokenBase {
    fn base(&self) -> &ClangTokenBase {
        self
    }

    fn base_mut(&mut self) -> &mut ClangTokenBase {
        self
    }

    fn is_variable_ref(&self) -> bool {
        matches!(self.kind, ClangTokenKind::Variable | ClangTokenKind::Case)
    }

    fn get_varnode(&self) -> Option<&Varnode> {
        match self.kind {
            ClangTokenKind::Variable => self.varnode.as_ref(),
            ClangTokenKind::Field => self.op.as_ref().and_then(|op| op.output.as_ref()),
            _ => None,
        }
    }

    fn get_pcode_op(&self) -> Option<&PcodeOp> {
        match self.kind {
            ClangTokenKind::Variable
            | ClangTokenKind::Op
            | ClangTokenKind::FuncName
            | ClangTokenKind::Field
            | ClangTokenKind::Case
            | ClangTokenKind::BitField => self.op.as_ref(),
            _ => None,
        }
    }

    fn callee_entry(&self) -> Option<Address> {
        if self.kind != ClangTokenKind::FuncName {
            return None;
        }
        let op = self.op.as_ref()?;
        if op.opcode != OpCode::Call {
            return None;
        }
        op.inputs.first().map(|target| target.get_address().clone())
    }

    fn decode(
        &mut self,
        decoder: &dyn Decoder,
        pfactory: &dyn ClangPcodeRefs,
    ) -> Result<(), DecoderException> {
        decode_token(self, decoder, pfactory)
    }
}

/// `decode` of `ClangToken` and of the subclasses, by the [`ClangTokenKind`] of the token.
fn decode_token(
    tok: &mut ClangTokenBase,
    decoder: &dyn Decoder,
    pfactory: &dyn ClangPcodeRefs,
) -> Result<(), DecoderException> {
    match tok.kind {
        ClangTokenKind::Break => {
            // `ClangBreak.decode`: no color and no text
            tok.indent = decoder.read_signed_integer_with_id(ATTRIB_INDENT).map_err(decode_err)? as i32;
            tok.text.clear();
            return Ok(());
        }
        ClangTokenKind::Comment | ClangTokenKind::Label => {
            let spc = decoder.read_space_with_id(ATTRIB_SPACE).map_err(decode_err)?;
            let offset = decoder.read_unsigned_integer_with_id(ATTRIB_OFF).map_err(decode_err)?;
            tok.addr = Some(spc.address(offset as i64));
        }
        ClangTokenKind::Variable
        | ClangTokenKind::Op
        | ClangTokenKind::FuncName
        | ClangTokenKind::Field
        | ClangTokenKind::Case
        | ClangTokenKind::BitField => {
            // the attributes that name p-code objects; `<field>` and `<bitfield>` also carry the
            // structure the field is of, which needs the data-type manager `PcodeFactory` does
            // not implement here (no `findBaseType`), so it is skipped
            loop {
                let attrib_id = decoder.get_next_attribute_id().map_err(decode_err)?;
                if attrib_id == 0 {
                    break;
                }
                if attrib_id == ATTRIB_VARREF.id && tok.kind == ClangTokenKind::Variable {
                    let refid = decoder.read_unsigned_integer().map_err(decode_err)? as i32;
                    tok.varnode = pfactory.get_ref(refid);
                } else if attrib_id == ATTRIB_OPREF.id {
                    let refid = decoder.read_unsigned_integer().map_err(decode_err)? as i32;
                    tok.op = pfactory.get_op_ref(refid);
                } else if attrib_id == ATTRIB_OFF.id && tok.kind == ClangTokenKind::Case {
                    tok.value = decoder.read_unsigned_integer().map_err(decode_err)?;
                }
            }
            decoder.rewind_attributes();
        }
        ClangTokenKind::Syntax => {
            loop {
                let attrib_id = decoder.get_next_attribute_id().map_err(decode_err)?;
                if attrib_id == 0 {
                    break;
                }
                if attrib_id == ATTRIB_OPEN.id {
                    tok.open = decoder.read_signed_integer().map_err(decode_err)? as i32;
                } else if attrib_id == ATTRIB_CLOSE.id {
                    tok.close = decoder.read_signed_integer().map_err(decode_err)? as i32;
                }
            }
            decoder.rewind_attributes();
        }
        ClangTokenKind::Generic | ClangTokenKind::Type => {}
    }
    // `ClangToken.decode`
    tok.syntax_type = DEFAULT_COLOR;
    loop {
        let attrib_id = decoder.get_next_attribute_id().map_err(decode_err)?;
        if attrib_id == 0 {
            break;
        }
        if attrib_id == ATTRIB_COLOR.id {
            tok.syntax_type = decoder.read_unsigned_integer().map_err(decode_err)? as i32;
            break;
        }
    }
    tok.text = decoder.read_string_with_id(ATTRIB_CONTENT).map_err(decode_err)?;
    if tok.syntax_type < 0 || tok.syntax_type >= MAX_COLOR {
        tok.syntax_type = DEFAULT_COLOR;
    }
    Ok(())
}

fn decode_err(e: crate::program::model::pcode::DecoderError) -> DecoderException {
    DecoderException::with_cause("failed to decode ClangToken", e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressFactory, AddressSpace};
    use crate::program::model::pcode::ids::{AttributeId, ElementId};
    use crate::program::model::pcode::DecoderError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A [`Decoder`] that replays a scripted attribute stream: `attribs` are handed out one per
    /// `getNextAttributeId()` call (terminated by a `0`), `color` answers
    /// `readUnsignedInteger()`, and `content` answers `readString(ATTRIB_CONTENT)`.
    struct ScriptedDecoder {
        attribs: Vec<i32>,
        idx: AtomicUsize,
        color: u64,
        content: String,
    }

    impl ScriptedDecoder {
        fn new(attribs: Vec<i32>, color: u64, content: &str) -> Self {
            Self {
                attribs,
                idx: AtomicUsize::new(0),
                color,
                content: content.to_string(),
            }
        }
    }

    impl Decoder for ScriptedDecoder {
        fn get_address_factory(&self) -> Arc<dyn AddressFactory> {
            unimplemented!("not exercised by these tests")
        }
        fn set_address_factory(&self, _factory: Arc<dyn AddressFactory>) {}
        fn peek_element(&self) -> Result<i32, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn open_element(&self) -> Result<i32, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn open_element_with_id(&self, _elem_id: ElementId) -> Result<i32, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn close_element(&self, _id: i32) -> Result<(), DecoderError> {
            Ok(())
        }
        fn close_element_skipping(&self, _id: i32) -> Result<(), DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn get_next_attribute_id(&self) -> Result<i32, DecoderError> {
            let i = self.idx.fetch_add(1, Ordering::SeqCst);
            Ok(self.attribs.get(i).copied().unwrap_or(0))
        }
        fn rewind_attributes(&self) {
            self.idx.store(0, Ordering::SeqCst);
        }
        fn read_bool(&self) -> Result<bool, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn read_bool_with_id(&self, _attrib_id: AttributeId) -> Result<bool, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn read_signed_integer(&self) -> Result<i64, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn read_signed_integer_with_id(
            &self,
            _attrib_id: AttributeId,
        ) -> Result<i64, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn read_unsigned_integer(&self) -> Result<u64, DecoderError> {
            Ok(self.color)
        }
        fn read_unsigned_integer_with_id(
            &self,
            _attrib_id: AttributeId,
        ) -> Result<u64, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn read_string(&self) -> Result<String, DecoderError> {
            Ok(self.content.clone())
        }
        fn read_string_with_id(&self, _attrib_id: AttributeId) -> Result<String, DecoderError> {
            Ok(self.content.clone())
        }
        fn read_space(&self) -> Result<Arc<AddressSpace>, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
        fn read_space_with_id(
            &self,
            _attrib_id: AttributeId,
        ) -> Result<Arc<AddressSpace>, DecoderError> {
            unimplemented!("not exercised by these tests")
        }
    }

    struct StubPcodeFactory;

    impl PcodeFactory for StubPcodeFactory {
        fn get_address_factory(&self) -> Arc<dyn AddressFactory> {
            unimplemented!("not exercised by these tests")
        }
        fn get_data_type_manager(
            &self,
        ) -> Arc<dyn crate::program::model::pcode::PcodeDataTypeManager> {
            unimplemented!("not exercised by these tests")
        }
        fn new_varnode_with_ref(&self, _sz: i32, _addr: Address, _ref_id: i32) -> Varnode {
            unimplemented!("not exercised by these tests")
        }
        fn get_join_address(
            &self,
            _storage: &dyn crate::program::model::listing::variable_storage::VariableStorage,
        ) -> Option<Address> {
            unimplemented!("not exercised by these tests")
        }
        fn build_storage(
            &self,
            _vn: &Varnode,
        ) -> Result<
            Box<dyn crate::program::model::listing::variable_storage::VariableStorage>,
            crate::util::exception::InvalidInputException,
        > {
            unimplemented!("not exercised by these tests")
        }
        fn get_ref(&self, _refid: i32) -> Option<Varnode> {
            unimplemented!("not exercised by these tests")
        }
        fn get_op_ref(&self, _refid: i32) -> Option<PcodeOp> {
            unimplemented!("not exercised by these tests")
        }
        fn get_symbol(&self, _symbol_id: i64) -> Option<Arc<dyn HighSymbol>> {
            unimplemented!("not exercised by these tests")
        }
        fn new_op(
            &self,
            _sq: crate::program::model::pcode::SequenceNumber,
            _opc: crate::program::model::pcode::OpCode,
            _inputs: Vec<Varnode>,
            _output: Option<Varnode>,
        ) -> PcodeOp {
            unimplemented!("not exercised by these tests")
        }
    }

    #[test]
    fn color_constants_match_decompiler_syntax_highlight_values() {
        // Constants must match the Decompiler's syntax_highlight numbering.
        assert_eq!(
            [
                KEYWORD_COLOR,
                COMMENT_COLOR,
                TYPE_COLOR,
                FUNCTION_COLOR,
                VARIABLE_COLOR,
                CONST_COLOR,
                PARAMETER_COLOR,
                GLOBAL_COLOR,
                DEFAULT_COLOR,
                ERROR_COLOR,
                SPECIAL_COLOR,
                MAX_COLOR,
            ],
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        );
    }

    #[test]
    fn constructors_default_to_default_color_and_no_line_parent() {
        let plain = ClangTokenBase::new(None);
        assert_eq!(plain.get_syntax_type(), DEFAULT_COLOR);
        assert_eq!(plain.get_text(), "");
        assert_eq!(plain.get_line_parent(), None);
        assert!(!plain.is_matching_token());

        let texted = ClangTokenBase::with_text(None, "int");
        assert_eq!(texted.get_text(), "int");
        assert_eq!(texted.get_syntax_type(), DEFAULT_COLOR);

        let colored = ClangTokenBase::with_color(None, "x", VARIABLE_COLOR);
        assert_eq!(colored.get_text(), "x");
        assert_eq!(colored.get_syntax_type(), VARIABLE_COLOR);
    }

    #[test]
    fn base_token_is_an_addressless_childless_leaf() {
        let token = ClangTokenBase::with_text(None, "if");
        assert_eq!(token.get_min_address(), None);
        assert_eq!(token.get_max_address(), None);
        assert_eq!(token.num_children(), 0);
        assert!(token.parent().is_none());
        assert!(!token.is_variable_ref());
        assert!(token.get_varnode().is_none());
        assert!(token.get_pcode_op().is_none());
        assert!(token.get_high_variable().is_none());
        assert!(token.get_scalar().is_none());

        let mut flat: Vec<&dyn ClangNode> = Vec::new();
        token.flatten(&mut flat);
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[0].to_string(), "if");
    }

    #[test]
    fn set_line_parent_records_the_lines_number() {
        let line = ClangLine::new(42, 0);
        let mut token = ClangTokenBase::with_text(None, "x");
        assert!(!token.has_line_parent());
        token.set_line_parent(&line);
        assert_eq!(token.get_line_parent(), Some(42));
        assert!(token.has_line_parent());
    }

    #[test]
    fn decode_reads_color_then_content() {
        let decoder = ScriptedDecoder::new(vec![ATTRIB_COLOR.id], CONST_COLOR as u64, "0x1f");
        let mut token = ClangTokenBase::new(None);
        token
            .decode(&decoder, &StubPcodeFactory)
            .expect("decode should succeed");
        assert_eq!(token.get_syntax_type(), CONST_COLOR);
        assert_eq!(token.get_text(), "0x1f");
    }

    #[test]
    fn decode_skips_unrelated_attributes_and_defaults_the_color() {
        // Attributes other than "color" are stepped over; with none present the color stays
        // DEFAULT_COLOR.
        let decoder = ScriptedDecoder::new(
            vec![ATTRIB_CONTENT.id, crate::program::model::pcode::ATTRIB_ID.id],
            SPECIAL_COLOR as u64,
            "while",
        );
        let mut token = ClangTokenBase::with_color(None, "stale", ERROR_COLOR);
        token
            .decode(&decoder, &StubPcodeFactory)
            .expect("decode should succeed");
        assert_eq!(token.get_syntax_type(), DEFAULT_COLOR);
        assert_eq!(token.get_text(), "while");
    }

    #[test]
    fn decode_clamps_out_of_range_color_to_default() {
        let decoder = ScriptedDecoder::new(vec![ATTRIB_COLOR.id], MAX_COLOR as u64, "junk");
        let mut token = ClangTokenBase::new(None);
        token
            .decode(&decoder, &StubPcodeFactory)
            .expect("decode should succeed");
        assert_eq!(token.get_syntax_type(), DEFAULT_COLOR);
    }

    // `break`, `comment` and `label` read their own attributes (the indent, the space and offset), which
    // this script does not model: `clang_markup.rs` decodes them from real markup.
    #[test]
    fn build_token_dispatches_on_element_id_and_decodes() {
        let cases = [
            (ELEM_VARIABLE.id, ClangTokenKind::Variable),
            (ELEM_FUNCNAME.id, ClangTokenKind::FuncName),
            (ELEM_TYPE.id, ClangTokenKind::Type),
            (ELEM_FIELD.id, ClangTokenKind::Field),
            (ELEM_OP.id, ClangTokenKind::Op),
            (ELEM_SYNTAX.id, ClangTokenKind::Syntax),
            (ELEM_BITFIELD.id, ClangTokenKind::BitField),
            (ELEM_VALUE.id, ClangTokenKind::Case),
        ];
        for (elem, expected_kind) in cases {
            let decoder = ScriptedDecoder::new(vec![ATTRIB_COLOR.id], TYPE_COLOR as u64, "tok");
            let token = ClangTokenBase::build_token(elem, None, &decoder, &StubPcodeFactory)
                .expect("known token element should decode");
            assert_eq!(token.kind(), expected_kind, "element id {elem}");
            assert_eq!(token.get_text(), "tok");
            assert_eq!(token.get_syntax_type(), TYPE_COLOR);
        }
    }

    #[test]
    fn build_token_rejects_a_non_token_element() {
        let decoder = ScriptedDecoder::new(vec![], DEFAULT_COLOR as u64, "");
        let result = ClangTokenBase::build_token(
            crate::program::model::pcode::ELEM_BLOCK.id,
            None,
            &decoder,
            &StubPcodeFactory,
        );
        let err = match result {
            Err(e) => e,
            Ok(tok) => panic!("a group element is not a token element, got {tok}"),
        };
        assert!(err.to_string().contains("Expecting token element"));
    }

    #[test]
    fn build_spacer_repeats_the_indent_string_per_level() {
        let spacer = ClangTokenBase::build_spacer(None, 3, "  ");
        assert_eq!(spacer.get_text(), "      ");
        assert_eq!(ClangTokenBase::build_spacer(None, 0, "  ").get_text(), "");
    }

    #[test]
    fn display_is_the_token_text() {
        assert_eq!(ClangTokenBase::with_text(None, "return").to_string(), "return");
    }

    #[test]
    fn setters_update_the_shared_state() {
        let mut token = ClangTokenBase::new(None);
        token.set_text("else");
        token.set_syntax_type(KEYWORD_COLOR);
        token.set_matching_token(true);
        assert_eq!(token.get_text(), "else");
        assert_eq!(token.get_syntax_type(), KEYWORD_COLOR);
        assert!(token.is_matching_token());
    }
}
