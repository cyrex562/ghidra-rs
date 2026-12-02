//! The language-independent half of the high-level printer (`printlanguage.hh/.cc`): the operator
//! tokens, the reverse-polish stack that decides parenthesis and spacing, the modifier stack and the
//! atoms sent to the emitter.
//!
//! [`PrintLanguage`] holds the state the C++ base class held and the methods that need nothing
//! language specific. The methods that call back into the language (`recurse`, `pushVnExplicit`,
//! `opBinary`, ...) are on [`PrintC`](super::printc::PrintC), the only implementer; see the P1 section of
//! `docs/decompiler-shapes.md`.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::comment::{comment_type, Comment};
use crate::decompiler::core::database::ScopeId;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space_manager::AddrSpaceManager;

use super::emit::{DatatypeRef, Emit, OpRef, SpaceTag, SyntaxHighlight, VarnodeRef};
use super::pretty_print::EmitPrettyPrint;

/// The `(` token (`PrintLanguage::OPEN_PAREN`).
pub const OPEN_PAREN: &str = "(";
/// The `)` token (`PrintLanguage::CLOSE_PAREN`).
pub const CLOSE_PAREN: &str = ")";

/// The printing modifications (`PrintLanguage::modifiers`).
pub mod modifiers {
    /// Force printing of hex.
    pub const FORCE_HEX: u32 = 1;
    /// Force printing of dec.
    pub const FORCE_DEC: u32 = 2;
    /// Decide on most aesthetic form.
    pub const BESTFIT: u32 = 4;
    /// Force scientific notation for floats.
    pub const FORCE_SCINOTE: u32 = 8;
    /// Force `*` notation for pointers.
    pub const FORCE_POINTER: u32 = 0x10;
    /// Hide pointer deref for load with other ops.
    pub const PRINT_LOAD_VALUE: u32 = 0x20;
    /// Hide pointer deref for store with other ops.
    pub const PRINT_STORE_VALUE: u32 = 0x40;
    /// Do not print branch instruction.
    pub const NO_BRANCH: u32 = 0x80;
    /// Print only the branch instruction.
    pub const ONLY_BRANCH: u32 = 0x100;
    /// Statements within condition.
    pub const COMMA_SEPARATE: u32 = 0x200;
    /// Do not print block structure.
    pub const FLAT: u32 = 0x400;
    /// Print the false branch (for flat).
    pub const FALSEBRANCH: u32 = 0x800;
    /// Fall-thru no longer exists.
    pub const NOFALLTHRU: u32 = 0x1000;
    /// Print the token representing the negation of the current token.
    pub const NEGATETOKEN: u32 = 0x2000;
    /// Do not print the `this` parameter in argument lists.
    pub const HIDE_THISPARAM: u32 = 0x4000;
    /// The current block may need to surround itself with additional braces.
    pub const PENDING_BRACE: u32 = 0x8000;
}

/// How an [`OpToken`] is laid out around its inputs (`OpToken::tokentype`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenType {
    /// Binary operator form (printed between its inputs).
    Binary,
    /// Unary operator form (printed before its input).
    UnaryPrefix,
    /// Function or array operator form.
    PostSurround,
    /// Modifier form (like a cast operation).
    PreSurround,
    /// No explicitly printed token.
    Space,
    /// Operation that isn't explicitly printed.
    HiddenFunction,
}

/// A token representing an operator in the high-level language (`OpToken`).
#[derive(Debug)]
pub struct OpToken {
    /// The identity of the token (the C++ pointer identity).
    pub name: &'static str,
    /// Printing characters for the token.
    pub print1: &'static str,
    /// (Terminating) characters for the token.
    pub print2: &'static str,
    /// Additional elements consumed from the RPN stack when emitting this token.
    pub stage: i32,
    /// Precedence level of this token (higher binds more tightly).
    pub precedence: i32,
    /// `true` if the operator is associative.
    pub associative: bool,
    /// The basic token type.
    pub kind: TokenType,
    /// Spaces to print around the operator.
    pub spacing: i32,
    /// Spaces to indent if we break here.
    pub bump: i32,
    /// The token representing the negation of this token.
    pub negate: Option<&'static OpToken>,
}

impl OpToken {
    /// Are these the same token (`this == &op2`)?
    pub fn same(&self, other: &OpToken) -> bool {
        self.name == other.name
    }
}

/// An entry of the reverse-polish stack (`ReversePolish`).
#[derive(Clone, Debug)]
pub struct ReversePolish {
    /// The operator token.
    pub tok: &'static OpToken,
    /// The current stage of printing for the operator.
    pub visited: i32,
    /// `true` if parentheses are required.
    pub paren: bool,
    /// The p-code op associated with the operator token.
    pub op: Option<OpRef>,
    /// The id of the token group this belongs to.
    pub id: i32,
    /// The id of the token group this surrounds (for surround operator tokens).
    pub id2: i32,
}

/// A data-flow node waiting to be pushed on the stack (`NodePending`).
#[derive(Clone, Copy, Debug)]
pub struct NodePending {
    /// The implied varnode.
    pub vn: VarnodeId,
    /// The single operator consuming the value of the varnode.
    pub op: Option<OpId>,
    /// Printing modifications to enforce on the expression.
    pub vnmod: u32,
}

/// What kind of token an [`Atom`] is emitted as (`PrintLanguage::tagtype`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomType {
    /// Emit atom as syntax.
    Syntax,
    /// Emit atom as variable.
    VarToken,
    /// Emit atom as function name.
    FuncToken,
    /// Emit atom as operator.
    OpToken,
    /// Emit atom as a data-type.
    TypeToken,
    /// Emit atom as structure field.
    FieldToken,
    /// Emit atom as structure bitfield.
    BitFieldToken,
    /// Emit atom as a `case` label.
    CaseToken,
    /// For anonymous types: print nothing.
    BlankToken,
}

/// A single token of output (`Atom`): the characters and the mark-up that goes with them.
#[derive(Clone, Debug)]
pub struct Atom {
    /// The actual printed characters of the token.
    pub name: String,
    /// The type of atom.
    pub tag: AtomType,
    /// The type of highlighting to use when emitting the token.
    pub highlight: SyntaxHighlight,
    /// The p-code operation associated with the token.
    pub op: Option<OpRef>,
    /// The varnode associated with the token.
    pub vn: Option<VarnodeRef>,
    /// The data-type associated with the token (the parent, for a field).
    pub ct: Option<DatatypeRef>,
    /// The integer value of a `case` token.
    pub int_value: u64,
    /// The identifier of the field within its parent, for a field token.
    pub offset: i32,
}

impl Atom {
    fn base(name: &str, tag: AtomType, highlight: SyntaxHighlight) -> Atom {
        Atom { name: name.to_string(), tag, highlight, op: None, vn: None, ct: None, int_value: 0, offset: 0 }
    }

    /// A token with no associated meta-data (`Atom(nm,t,hl)`).
    pub fn plain(name: &str, tag: AtomType, highlight: SyntaxHighlight) -> Atom {
        Atom::base(name, tag, highlight)
    }

    /// A token about a p-code op (`Atom(nm,t,hl,op)`).
    pub fn with_op(name: &str, tag: AtomType, highlight: SyntaxHighlight, op: Option<OpRef>) -> Atom {
        Atom { op, ..Atom::base(name, tag, highlight) }
    }

    /// A token about a varnode (`Atom(nm,t,hl,op,vn)`); the varnode is also the function of a
    /// function token with no function (`Atom(nm,t,hl,op,(Funcdata*)0)`).
    pub fn with_vn(
        name: &str,
        tag: AtomType,
        highlight: SyntaxHighlight,
        op: Option<OpRef>,
        vn: Option<VarnodeRef>,
    ) -> Atom {
        Atom { op, vn, ..Atom::base(name, tag, highlight) }
    }

    /// A token about a data-type (`Atom(nm,t,hl,ct)`).
    pub fn with_type(name: &str, tag: AtomType, highlight: SyntaxHighlight, ct: DatatypeRef) -> Atom {
        Atom { ct: Some(ct), ..Atom::base(name, tag, highlight) }
    }

    /// A field token: `ct` is the parent data-type and `ident` the field's identifier within it
    /// (`Atom(nm,t,hl,ct,off,op)`).
    pub fn with_field(
        name: &str,
        tag: AtomType,
        highlight: SyntaxHighlight,
        ct: DatatypeRef,
        ident: i32,
        op: Option<OpRef>,
    ) -> Atom {
        Atom { ct: Some(ct), offset: ident, op, ..Atom::base(name, tag, highlight) }
    }

    /// A token that carries a value if it is a `case` label and a varnode otherwise
    /// (`Atom(nm,t,hl,op,vn,intValue)`).
    pub fn with_value(
        name: &str,
        tag: AtomType,
        highlight: SyntaxHighlight,
        op: Option<OpRef>,
        vn: Option<VarnodeRef>,
        int_value: u64,
    ) -> Atom {
        if tag == AtomType::CaseToken {
            Atom { op, int_value, ..Atom::base(name, tag, highlight) }
        } else {
            Atom { op, vn, ..Atom::base(name, tag, highlight) }
        }
    }
}

/// How namespace tokens are displayed (`PrintLanguage::namespace_strategy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceStrategy {
    /// (Default) print just enough namespace info to fully resolve the symbol.
    Minimal,
    /// Never print namespace information.
    None,
    /// Always print all namespace information.
    All,
}

/// The state and the language-independent methods of the high-level language printer
/// (`PrintLanguage`).
pub struct PrintLanguage {
    name: String,
    modstack: Vec<u32>,
    scopestack: Vec<ScopeId>,
    revpol: Vec<ReversePolish>,
    nodepend: Vec<NodePending>,
    pub(crate) pending: usize,
    line_commentindent: i32,
    commentstart: String,
    commentend: String,
    /// The current symbol scope (`curscope`).
    pub curscope: Option<ScopeId>,
    /// The low-level token emitter (`emit`).
    pub emit: EmitPrettyPrint,
    /// Currently active printing modifications (`mods`).
    pub mods: u32,
    /// Type of instruction comments to display (`instr_comment_type`).
    pub instr_comment_type: u32,
    /// Type of header comments to display (`head_comment_type`).
    pub head_comment_type: u32,
    /// How namespace tokens should be displayed (`namespc_strategy`).
    pub namespc_strategy: NamespaceStrategy,
}

impl PrintLanguage {
    /// A printer for the language called `nm` that emits through a plain pretty printer
    /// (`PrintLanguage::PrintLanguage`).
    pub fn new(nm: &str) -> PrintLanguage {
        let mut lang = PrintLanguage {
            name: nm.to_string(),
            modstack: Vec::new(),
            scopestack: Vec::new(),
            revpol: Vec::new(),
            nodepend: Vec::new(),
            pending: 0,
            line_commentindent: 20,
            commentstart: String::new(),
            commentend: String::new(),
            curscope: None,
            emit: EmitPrettyPrint::new(),
            mods: 0,
            instr_comment_type: 0,
            head_comment_type: 0,
            namespc_strategy: NamespaceStrategy::Minimal,
        };
        lang.reset_defaults_internal();
        lang
    }

    /// The language name (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Is the given printing modification active (`isSet`)?
    pub fn is_set(&self, m: u32) -> bool {
        self.mods & m != 0
    }

    /// Push a new symbol scope (`pushScope`).
    pub fn push_scope(&mut self, sc: ScopeId) {
        self.scopestack.push(sc);
        self.curscope = Some(sc);
    }

    /// Pop to the previous symbol scope (`popScope`).
    pub fn pop_scope(&mut self) {
        self.scopestack.pop();
        self.curscope = self.scopestack.last().copied();
    }

    /// Push the current printing modifications to the stack (`pushMod`).
    pub fn push_mod(&mut self) {
        self.modstack.push(self.mods);
    }

    /// Pop to the previous printing modifications (`popMod`).
    pub fn pop_mod(&mut self) {
        if let Some(m) = self.modstack.pop() {
            self.mods = m;
        }
    }

    /// Activate the given printing modification (`setMod`).
    pub fn set_mod(&mut self, m: u32) {
        self.mods |= m;
    }

    /// Deactivate the given printing modification (`unsetMod`).
    pub fn unset_mod(&mut self, m: u32) {
        self.mods &= !m;
    }

    /// The number of pending nodes the RPN stack has not claimed (`getPending` is the claimed count).
    pub fn pending(&self) -> usize {
        self.pending
    }

    /// Is the RPN stack empty (`isStackEmpty`)?
    pub fn is_stack_empty(&self) -> bool {
        self.nodepend.is_empty() && self.revpol.is_empty()
    }

    /// Is the printing modification stack empty (`isModStackEmpty`)?
    pub fn is_mod_stack_empty(&self) -> bool {
        self.modstack.is_empty()
    }

    /// Reset the options common to all languages (`resetDefaultsInternal`).
    fn reset_defaults_internal(&mut self) {
        self.mods = 0;
        self.head_comment_type = comment_type::HEADER | comment_type::WARNINGHEADER;
        self.line_commentindent = 20;
        self.namespc_strategy = NamespaceStrategy::Minimal;
        self.instr_comment_type = comment_type::USER2 | comment_type::WARNING;
    }

    /// Set printing options to their default value (`resetDefaults`).
    pub fn reset_defaults(&mut self) {
        self.emit.reset_defaults();
        self.reset_defaults_internal();
    }

    /// Clear the RPN stack and the low-level emitter (`clear`).
    pub fn clear(&mut self) {
        self.emit.clear();
        if let Some(&first) = self.modstack.first() {
            self.mods = first;
            self.modstack.clear();
        }
        self.scopestack.clear();
        self.curscope = None;
        self.revpol.clear();
        self.pending = 0;
        self.nodepend.clear();
    }

    /// Set the number of characters to indent comment lines (`setLineCommentIndent`).
    ///
    /// # Errors
    /// The value is negative or not less than the maximum line size.
    pub fn set_line_comment_indent(&mut self, val: i32) -> CoreResult<()> {
        if val < 0 || val >= self.emit.max_line_size() {
            return Err(CoreError::low("Bad comment indent value"));
        }
        self.line_commentindent = val;
        Ok(())
    }

    /// Establish comment delimiters for the language (`setCommentDelimeter`): `start` begins a
    /// comment, `stop` (if not empty) ends it, and `usecommentfill` says the delimiter is repeated
    /// after every line break.
    pub fn set_comment_delimiter(&mut self, start: &str, stop: &str, usecommentfill: bool) {
        self.commentstart = start.to_string();
        self.commentend = stop.to_string();
        if usecommentfill {
            self.emit.set_comment_fill(start);
        } else {
            let spaces = " ".repeat(start.len());
            self.emit.set_comment_fill(&spaces);
        }
    }

    /// Set whether the nesting code structure is emitted (`setFlat`).
    pub fn set_flat(&mut self, val: bool) {
        if val {
            self.mods |= modifiers::FLAT;
        } else {
            self.mods &= !modifiers::FLAT;
        }
    }

    /// Set how integers are displayed by default (`setIntegerFormat`): `hex`, `dec`, or `best`.
    ///
    /// # Errors
    /// The name is none of these.
    pub fn set_integer_format(&mut self, nm: &str) -> CoreResult<()> {
        let m = if nm.starts_with("hex") {
            modifiers::FORCE_HEX
        } else if nm.starts_with("dec") {
            modifiers::FORCE_DEC
        } else if nm.starts_with("best") {
            0
        } else {
            return Err(CoreError::low(format!("Unknown integer format option: {nm}")));
        };
        self.mods &= !(modifiers::FORCE_HEX | modifiers::FORCE_DEC); // Turn off any pre-existing force
        self.mods |= m; // Set any new force
        Ok(())
    }

    /// Queue a data-flow node so its expression is pushed once the operator being pushed has its
    /// turn (`pushVn`). Inputs of one op are pushed in reverse order.
    pub fn push_vn(&mut self, vn: VarnodeId, op: Option<OpId>, m: u32) {
        self.nodepend.push(NodePending { vn, op, vnmod: m });
    }

    /// Take the next queued node that has not been claimed (the part of `recurse` that pops
    /// `nodepend`), claiming the rest. Returns the node, if any, and updates `mods`.
    pub(crate) fn pop_pending(&mut self, last_pending: usize) -> Option<NodePending> {
        if last_pending >= self.pending {
            return None;
        }
        let node = self.nodepend.pop()?;
        self.pending -= 1;
        self.mods = node.vnmod;
        Some(node)
    }

    /// Lay claim to the rest of the queued nodes (the start of `recurse`); returns the count that
    /// was already claimed.
    pub(crate) fn claim_pending(&mut self) -> usize {
        let last = self.pending;
        self.pending = self.nodepend.len();
        last
    }

    /// Record that the queue changed length while a node was expanded (the end of each `recurse`
    /// iteration).
    pub(crate) fn sync_pending(&mut self) {
        self.pending = self.nodepend.len();
    }

    /// Are there queued nodes the RPN stack has not claimed (`pending < nodepend.size()`)?
    pub(crate) fn has_unclaimed(&self) -> bool {
        self.pending < self.nodepend.len()
    }

    /// Push an operator token onto the RPN stack (`pushOp`), after the caller has expanded any
    /// pending nodes.
    pub fn push_op(&mut self, tok: &'static OpToken, op: Option<OpRef>) {
        let (paren, id);
        if self.revpol.is_empty() {
            paren = false;
            id = self.emit.open_group();
        } else {
            let last = self.revpol.len() - 1;
            self.emit_op(last);
            paren = self.parentheses(tok);
            id = if paren { self.emit.open_paren(OPEN_PAREN, 0) } else { self.emit.open_group() };
        }
        self.revpol.push(ReversePolish { tok, visited: 0, paren, op, id, id2: 0 });
    }

    /// Push a single token onto the RPN stack (`pushAtom`), after the caller has expanded any
    /// pending nodes. This may trigger some amount of the RPN stack to get emitted.
    pub fn push_atom(&mut self, atom: &Atom) {
        if self.revpol.is_empty() {
            self.emit_atom(atom);
            return;
        }
        let last = self.revpol.len() - 1;
        self.emit_op(last);
        self.emit_atom(atom);
        loop {
            let last = self.revpol.len() - 1;
            self.revpol[last].visited += 1;
            if self.revpol[last].visited == self.revpol[last].tok.stage {
                self.emit_op(last);
                let (paren, id) = (self.revpol[last].paren, self.revpol[last].id);
                if paren {
                    self.emit.close_paren(CLOSE_PAREN, id);
                } else {
                    self.emit.close_group(id);
                }
                self.revpol.pop();
            } else {
                break;
            }
            if self.revpol.is_empty() {
                break;
            }
        }
    }

    /// Determine if the given token should be emitted in its own parenthetic expression
    /// (`parentheses`): the token at the top of the stack is being emitted and `op2` is the last
    /// operator of its input expression.
    pub fn parentheses(&self, op2: &OpToken) -> bool {
        let Some(top) = self.revpol.last() else { return true };
        let top_token = top.tok;
        let stage = top.visited;
        match top_token.kind {
            TokenType::Space | TokenType::Binary => {
                if top_token.precedence > op2.precedence {
                    return true;
                }
                if top_token.precedence < op2.precedence {
                    return false;
                }
                if top_token.associative && top_token.same(op2) {
                    return false;
                }
                // If operators are adjacent to each other, the operator printed first must be
                // evaluated first. In this case op2 must be evaluated first, so we check if it is
                // printed first (in first stage of binary)
                if op2.kind == TokenType::PostSurround && stage == 0 {
                    return false;
                }
                true
            }
            TokenType::UnaryPrefix => {
                if top_token.precedence > op2.precedence {
                    return true;
                }
                if top_token.precedence < op2.precedence {
                    return false;
                }
                !matches!(op2.kind, TokenType::UnaryPrefix | TokenType::PreSurround)
            }
            TokenType::PostSurround => {
                if stage == 1 {
                    return false; // Inside the surround
                }
                if top_token.precedence > op2.precedence {
                    return true;
                }
                if top_token.precedence < op2.precedence {
                    return false;
                }
                // If the precedences are equal, we know this postsurround comes after, so op2
                // being first doesn't need parens
                !matches!(op2.kind, TokenType::PostSurround | TokenType::Binary)
            }
            TokenType::PreSurround => {
                if stage == 0 {
                    return false; // Inside the surround
                }
                if top_token.precedence > op2.precedence {
                    return true;
                }
                if top_token.precedence < op2.precedence {
                    return false;
                }
                !matches!(op2.kind, TokenType::UnaryPrefix | TokenType::PreSurround)
            }
            TokenType::HiddenFunction => {
                if stage == 0 && self.revpol.len() > 1 {
                    // If there is an unresolved previous token, the new token is printed next to it.
                    let prev = self.revpol[self.revpol.len() - 2].tok;
                    if prev.kind != TokenType::Binary && prev.kind != TokenType::UnaryPrefix {
                        return false;
                    }
                    if prev.precedence < op2.precedence {
                        return false;
                    }
                    // If precedence is equal, make sure we don't treat two tokens as associative,
                    // i.e. we should have parentheses
                }
                true
            }
        }
    }

    /// Send the operator token of RPN entry `index` to the emitter, resolving any final spacing or
    /// parentheses (`emitOp`).
    pub fn emit_op(&mut self, index: usize) {
        let entry = self.revpol[index].clone();
        let tok = entry.tok;
        match tok.kind {
            TokenType::Binary => {
                if entry.visited != 1 {
                    return;
                }
                self.emit.spaces(tok.spacing, tok.bump); // Spacing around operator
                self.emit.tag_op(tok.print1, SyntaxHighlight::NoColor, entry.op);
                self.emit.spaces(tok.spacing, tok.bump);
            }
            TokenType::UnaryPrefix => {
                if entry.visited != 0 {
                    return;
                }
                self.emit.tag_op(tok.print1, SyntaxHighlight::NoColor, entry.op);
                self.emit.spaces(tok.spacing, tok.bump);
            }
            TokenType::PostSurround => {
                if entry.visited == 0 {
                    return;
                }
                if entry.visited == 1 {
                    // Front surround token
                    self.emit.spaces(tok.spacing, tok.bump);
                    self.revpol[index].id2 = self.emit.open_paren(tok.print1, 0);
                    self.emit.spaces(0, tok.bump);
                } else {
                    // Back surround token
                    self.emit.close_paren(tok.print2, entry.id2);
                }
            }
            TokenType::PreSurround => {
                if entry.visited == 2 {
                    return;
                }
                if entry.visited == 0 {
                    // Front surround token
                    self.revpol[index].id2 = self.emit.open_paren(tok.print1, 0);
                } else {
                    // Back surround token
                    self.emit.close_paren(tok.print2, entry.id2);
                    self.emit.spaces(tok.spacing, tok.bump);
                }
            }
            TokenType::Space => {
                // Like binary but just a space between
                if entry.visited != 1 {
                    return;
                }
                self.emit.spaces(tok.spacing, tok.bump);
            }
            TokenType::HiddenFunction => {} // Never directly prints anything
        }
    }

    /// Emit an operator token as if it sat on the RPN stack at its second stage, which is what the
    /// block printer does with a throw-away `ReversePolish` for the `&&`/`||` between two
    /// conditions (`emitOp` of a local `ReversePolish`).
    pub fn emit_free_op(&mut self, tok: &'static OpToken) {
        self.revpol.push(ReversePolish { tok, visited: 1, paren: false, op: None, id: 0, id2: 0 });
        let index = self.revpol.len() - 1;
        self.emit_op(index);
        self.revpol.pop();
    }

    /// Send the given atom to the low-level emitter, marking it up according to its type
    /// (`emitAtom`).
    pub fn emit_atom(&mut self, atom: &Atom) {
        let name = atom.name.as_str();
        match atom.tag {
            AtomType::Syntax => self.emit.print(name, atom.highlight),
            AtomType::VarToken => self.emit.tag_variable(name, atom.highlight, atom.vn, atom.op),
            AtomType::FuncToken => self.emit.tag_func_name(name, atom.highlight, atom.op),
            AtomType::OpToken => self.emit.tag_op(name, atom.highlight, atom.op),
            AtomType::TypeToken => {
                let ct = atom.ct.clone().unwrap_or_default();
                self.emit.tag_type(name, atom.highlight, &ct);
            }
            AtomType::FieldToken => {
                self.emit.tag_field(name, atom.highlight, atom.ct.as_ref(), atom.offset, atom.op);
            }
            AtomType::BitFieldToken => {
                let ct = atom.ct.clone().unwrap_or_default();
                self.emit.tag_bit_field(name, atom.highlight, &ct, atom.offset, atom.op);
            }
            AtomType::CaseToken => self.emit.tag_case_label(name, atom.highlight, atom.op, atom.int_value),
            AtomType::BlankToken => {} // Print nothing
        }
    }

    /// Emit a comment as a single line using the language's delimiters (`emitLineComment`); a
    /// negative `indent` means the default comment indent. The comment is marked emitted.
    pub fn emit_line_comment(&mut self, indent: i32, comm: &Comment, spaces: &AddrSpaceManager) {
        let text = comm.text().as_bytes();
        let addr: Address = comm.addr();
        let spc = SpaceTag::of(spaces.space(addr.space));
        let off = addr.offset;
        let indent = if indent < 0 { self.line_commentindent } else { indent };
        self.emit.tag_line_indent(indent);
        let id = self.emit.start_comment();
        // The comment delimiters should not be printed as comment tags, so that they won't get filled
        let start = self.commentstart.clone();
        self.emit.tag_comment(&start, SyntaxHighlight::Comment, &spc, off);
        let mut pos = 0;
        while pos < text.len() {
            let tok = text[pos];
            pos += 1;
            if tok == b' ' || tok == b'\t' {
                let mut count = 1;
                while pos < text.len() {
                    let t = text[pos];
                    if t != b' ' && t != b'\t' {
                        break;
                    }
                    count += 1;
                    pos += 1;
                }
                self.emit.spaces(count, 0);
            } else if tok == b'\n' {
                self.emit.tag_line();
            } else if tok == b'\r' {
            } else if tok == b'{' && pos < text.len() && text[pos] == b'@' {
                // Comment annotation: treat it as one token
                let mut count = 1;
                while pos < text.len() {
                    let t = text[pos];
                    count += 1;
                    pos += 1;
                    if t == b'}' {
                        break; // Search for brace ending the annotation
                    }
                }
                let annote = String::from_utf8_lossy(&text[pos - count..pos]).into_owned();
                self.emit.tag_comment(&annote, SyntaxHighlight::Comment, &spc, off);
            } else {
                let mut count = 1;
                while pos < text.len() {
                    if text[pos].is_ascii_whitespace() {
                        break;
                    }
                    count += 1;
                    pos += 1;
                }
                let sub = String::from_utf8_lossy(&text[pos - count..pos]).into_owned();
                self.emit.tag_comment(&sub, SyntaxHighlight::Comment, &spc, off);
            }
        }
        if !self.commentend.is_empty() {
            let end = self.commentend.clone();
            self.emit.tag_comment(&end, SyntaxHighlight::Comment, &spc, off);
        }
        self.emit.stop_comment(id);
        comm.set_emitted(true);
    }

    /// Generate an artificial field name from an offset and a size (`unnamedField`).
    pub fn unnamed_field(off: i32, size: i32) -> String {
        format!("_{off}_{size}_")
    }

    /// Determine whether a unicode codepoint is better represented in source code by an escape
    /// sequence than by itself (`unicodeNeedsEscape`).
    pub fn unicode_needs_escape(codepoint: i32) -> bool {
        if codepoint < 0x20 {
            return true; // C0 control characters
        }
        if codepoint < 0x7F {
            // Printable ASCII
            return matches!(codepoint, 92 | 34 | 39); // back-slash, '"', '\''
        }
        if codepoint < 0x100 {
            return codepoint <= 0xa0; // Printable codepoints A1-FF; delete + C1 control characters
        }
        if codepoint >= 0x2fa20 {
            return true; // Up to last currently defined language
        }
        if codepoint < 0x2000 {
            if (0x180b..=0x180e).contains(&codepoint) {
                return true; // Mongolian separators
            }
            if codepoint == 0x61c {
                return true; // arabic letter mark
            }
            return codepoint == 0x1680; // ogham space mark
        }
        if codepoint < 0x3000 {
            if codepoint < 0x2010 {
                return true; // white space and separators
            }
            if (0x2028..=0x202f).contains(&codepoint) {
                return true; // white space and separators
            }
            if codepoint == 0x205f || codepoint == 0x2060 {
                return true; // white space and word joiner
            }
            return (0x2066..=0x206f).contains(&codepoint); // bidirectional markers
        }
        if codepoint < 0xe000 {
            if codepoint == 0x3000 {
                return true; // ideographic space
            }
            // D7FC - D7FF are currently unassigned. D800 - DFFF are high and low surrogates,
            // technically illegal. Treat as needing to be escaped
            return codepoint >= 0xd7fc;
        }
        if codepoint < 0xf900 {
            return true; // private use
        }
        if (0xfe00..=0xfe0f).contains(&codepoint) {
            return true; // variation selectors
        }
        if codepoint == 0xfeff {
            return true; // zero width non-breaking space
        }
        if (0xfff0..=0xffff).contains(&codepoint) {
            return !(codepoint == 0xfffc || codepoint == 0xfffd); // interlinear specials
        }
        false
    }

    /// Determine the most natural base for an integer (`mostNaturalBase`): count `0` and `9`
    /// digits in base 10 and `0` and `f` digits in base 16; the highest count is the preferred
    /// base. Returns 10 or 16.
    pub fn most_natural_base(val: u64) -> i32 {
        let mut countdec = 0;
        let mut tmp = val;
        if tmp == 0 {
            return 10;
        }
        let setdig = tmp % 10;
        if setdig == 0 || setdig == 9 {
            countdec += 1;
            tmp /= 10;
            while tmp != 0 {
                let dig = tmp % 10;
                if dig == setdig {
                    countdec += 1;
                } else {
                    break;
                }
                tmp /= 10;
            }
        }
        match countdec {
            0 => return 16,
            1 => {
                if tmp > 1 || setdig == 9 {
                    return 16;
                }
            }
            2 => {
                if tmp > 10 {
                    return 16;
                }
            }
            3 | 4 => {
                if tmp > 100 {
                    return 16;
                }
            }
            _ => {
                if tmp > 1000 {
                    return 16;
                }
            }
        }
        let mut counthex = 0;
        tmp = val;
        let setdig = tmp & 0xf;
        if setdig == 0 || setdig == 0xf {
            counthex += 1;
            tmp >>= 4;
            while tmp != 0 {
                let dig = tmp & 0xf;
                if dig == setdig {
                    counthex += 1;
                } else {
                    break;
                }
                tmp >>= 4;
            }
        }
        if countdec > counthex {
            10
        } else {
            16
        }
    }

    /// Print a number as a string of `0` and `1` characters, 8, 16, 32 or 64 digits wide
    /// (`formatBinary`).
    pub fn format_binary(out: &mut String, val: u64) {
        if val == 0 {
            out.push('0');
            return;
        }
        let msb = 63 - val.leading_zeros() as i32;
        let pos = if msb <= 7 {
            7
        } else if msb <= 15 {
            15
        } else if msb <= 31 {
            31
        } else {
            63
        };
        let mut mask: u64 = 1u64 << pos;
        while mask != 0 {
            out.push(if mask & val != 0 { '1' } else { '0' });
            mask >>= 1;
        }
    }
}
