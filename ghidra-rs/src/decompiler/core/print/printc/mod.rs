//! The C-language printer (`printc.hh/.cc`), the expression half: the RPN driver, the operator
//! printing of every p-code op, constants, symbols and data-type declarations.
//!
//! The statement and block half (`emitBlock*`, `docFunction`, declarations, labels, comments) is task
//! P2, built on [`PrintC::emit_expression`] and [`PrintC::emit_statement`]. See the P1 and P2 sections
//! of `docs/decompiler-shapes.md`.
//!
//! | module | C++ |
//! |---|---|
//! | `tokens` | the static `OpToken`s and keyword strings |
//! | `ops` | `opXxx` of every op-code, `opFunc`/`opTypeCast`/`opHiddenFunc`, `TypeOp::push` |
//! | `constants` | `push_integer`, `push_float`, char/bool/enum/pointer constants, `printUnicode` |
//! | `symbols` | `pushSymbol`, `pushPartialSymbol`, `pushImpliedField`, `pushAnnotation`, `pushEquate` |
//! | `types` | `pushType*`, `buildTypeStack`, `pushPrototypeInputs`, generic names |
//! | `expr` | `emitExpression`, `emitStatement`, `emitInplaceOp`, bit-field statements |
//! | `blocks` | `emitBlock*`, labels, `emitGotoStatement`, `emitSwitchCase` |
//! | `decls` | `docFunction`, prototype, variable and type declarations, globals |
//! | `comments` | `emitCommentGroup`/`BlockTree`/`FuncHeader`, `CommentContext` for `Funcdata` |

mod blocks;
mod comments;
mod constants;
mod decls;
mod expr;
mod ops;
mod symbols;
pub mod tokens;
mod types;

#[cfg(test)]
mod block_tests;
#[cfg(test)]
mod datatests;
#[cfg(test)]
mod tests;

use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::comment::{CommentDatabase, CommentSorter};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::FuncOpContext;
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::string_manager::StringManager;
use crate::decompiler::core::types::{CastLanguage, CastStrategy, TypeFactory};
use crate::decompiler::core::typeop::{TypeOpContext, TypeOpTable};

use super::emit::{BraceStyle, DatatypeRef, OpRef, VarnodeRef};
use super::language::{modifiers, Atom, OpToken, PrintLanguage};

pub use types::ProtoInputs;

/// The most characters of a string constant the printer shows (the Ghidra client's limit).
const MAXIMUM_STRING_CHARS: i32 = 2048;

/// A step of the drill-down from a symbol to the part of it a varnode holds
/// (`PartialSymbolEntry`).
struct PartialSymbolEntry {
    /// Operator used to drill down to the field.
    token: &'static OpToken,
    /// The field: its name, identifier and the parent data-type; `None` for an unlabeled entry.
    field: Option<PartialField>,
    /// Array index or unlabeled offset (if there is no field).
    offset: i64,
    /// (If > 0) size of the unlabeled entry.
    size: i32,
    /// Highlight information for the field token.
    hilite: super::emit::SyntaxHighlight,
}

/// The identity of a structure or union field.
struct PartialField {
    name: String,
    ident: i32,
    parent: DatatypeRef,
}

/// The C-language printer (`PrintC`).
pub struct PrintC {
    /// The language-independent state and methods.
    pub lang: PrintLanguage,
    pub(crate) cast: CastStrategy,
    pub(crate) ops: TypeOpTable,
    strings: StringManager,
    size_suffix: &'static str,
    null_token: String,
    /// Emit the `NULL` keyword for a null pointer (`option_NULL`).
    pub option_null: bool,
    /// Use `+=`, `&=`, ... (`option_inplace_ops`).
    pub option_inplace_ops: bool,
    /// Print the calling convention (`option_convention`).
    pub option_convention: bool,
    /// Do not print casts (`option_nocasts`).
    pub option_nocasts: bool,
    /// Display unplaced comments (`option_unplaced`).
    pub option_unplaced: bool,
    /// Hide implied extension operations (`option_hide_exts`).
    pub option_hide_exts: bool,
    /// How function declaration braces are formatted (`option_brace_func`).
    pub option_brace_func: BraceStyle,
    /// How braces of if/else blocks are formatted (`option_brace_ifelse`).
    pub option_brace_ifelse: BraceStyle,
    /// How braces of loop blocks are formatted (`option_brace_loop`).
    pub option_brace_loop: BraceStyle,
    /// How braces of switch blocks are formatted (`option_brace_switch`).
    pub option_brace_switch: BraceStyle,
    /// The comments the function may print (`Architecture::commentdb`).
    pub(crate) commentdb: CommentDatabase,
    /// Hands the comments out in the order they print (`commsorter`).
    pub(crate) commsorter: CommentSorter,
}

impl PrintC {
    /// Build the C printer for an architecture and its data-types (`PrintC::PrintC` followed by
    /// `initializeFromArchitecture` and `adjustTypeOperators`).
    pub fn new(arch: &Architecture<'_>, types: &TypeFactory) -> PrintC {
        let mut ops = arch.build_type_ops(types);
        ops.select_java_operators(false); // adjustTypeOperators
        let mut pc = PrintC {
            lang: PrintLanguage::new("c-language"),
            cast: CastStrategy::new(CastLanguage::C, types),
            ops,
            strings: StringManager::new(MAXIMUM_STRING_CHARS),
            size_suffix: "L",
            null_token: "NULL".to_string(),
            option_null: false,
            option_inplace_ops: false,
            option_convention: true,
            option_nocasts: false,
            option_unplaced: false,
            option_hide_exts: true,
            option_brace_func: BraceStyle::SkipLine,
            option_brace_ifelse: BraceStyle::SameLine,
            option_brace_loop: BraceStyle::SameLine,
            option_brace_switch: BraceStyle::SameLine,
            commentdb: CommentDatabase::new_internal(),
            commsorter: CommentSorter::new(),
        };
        pc.reset_defaults_print_c();
        pc.initialize_from_architecture(types);
        pc
    }

    /// Initialize the architecture specific aspects of the printer
    /// (`initializeFromArchitecture`).
    pub fn initialize_from_architecture(&mut self, types: &TypeFactory) {
        self.cast.set_type_factory(types);
        // If long and int sizes are the same use the "long long" suffix to indicate a large integer
        self.size_suffix = if types.size_of_long() == types.size_of_int() { "LL" } else { "L" };
    }

    /// Set the default values of the options specific to C (`resetDefaultsPrintC`).
    fn reset_defaults_print_c(&mut self) {
        self.option_convention = true;
        self.option_hide_exts = true;
        self.option_inplace_ops = false;
        self.option_nocasts = false;
        self.option_null = false;
        self.option_unplaced = false;
        self.option_brace_func = BraceStyle::SkipLine;
        self.option_brace_ifelse = BraceStyle::SameLine;
        self.option_brace_loop = BraceStyle::SameLine;
        self.option_brace_switch = BraceStyle::SameLine;
        self.set_c_style_comments();
    }

    /// Set printing options to their default value (`resetDefaults`).
    pub fn reset_defaults(&mut self) {
        self.lang.reset_defaults();
        self.reset_defaults_print_c();
    }

    /// Clear the RPN stack and the low-level emitter (`clear`).
    pub fn clear(&mut self) {
        self.lang.clear();
    }

    /// Set c-style `/* */` comment delimiters (`setCStyleComments`).
    pub fn set_c_style_comments(&mut self) {
        self.lang.set_comment_delimiter("/* ", " */", false);
    }

    /// Set c++-style `//` comment delimiters (`setCPlusPlusStyleComments`).
    pub fn set_cplusplus_style_comments(&mut self) {
        self.lang.set_comment_delimiter("// ", "", true);
    }

    /// Select the comment style by name, `c` or `cplusplus` (`setCommentStyle`).
    ///
    /// # Errors
    /// Unknown style name.
    pub fn set_comment_style(&mut self, nm: &str) -> CoreResult<()> {
        if nm == "c" || nm.starts_with("/*") {
            self.set_c_style_comments();
        } else if nm == "cplusplus" || nm.starts_with("//") {
            self.set_cplusplus_style_comments();
        } else {
            return Err(crate::decompiler::core::error::CoreError::low(
                "Unknown comment style. Use \"c\" or \"cplusplus\"",
            ));
        }
        Ok(())
    }

    /// Toggle the printing of a `NULL` token (`setNULLPrinting`).
    pub fn set_null_printing(&mut self, val: bool) {
        self.option_null = val;
    }

    /// Toggle the printing of in-place operators (`setInplaceOps`).
    pub fn set_inplace_ops(&mut self, val: bool) {
        self.option_inplace_ops = val;
    }

    /// Toggle whether calling conventions are printed (`setConvention`).
    pub fn set_convention(&mut self, val: bool) {
        self.option_convention = val;
    }

    /// Toggle whether casts are not printed (`setNoCastPrinting`).
    pub fn set_no_cast_printing(&mut self, val: bool) {
        self.option_nocasts = val;
    }

    /// Toggle whether unplaced comments are displayed in the header (`setDisplayUnplaced`).
    pub fn set_display_unplaced(&mut self, val: bool) {
        self.option_unplaced = val;
    }

    /// Toggle whether implied extensions are hidden (`setHideImpliedExts`).
    pub fn set_hide_implied_exts(&mut self, val: bool) {
        self.option_hide_exts = val;
    }

    /// The casting strategy of the language (`getCastStrategy`).
    pub fn cast_strategy(&self) -> &CastStrategy {
        &self.cast
    }

    /// The string used to separate scope names (`getScopeDelimiter`).
    pub fn scope_delimiter(&self) -> &'static str {
        tokens::SCOPE.print1
    }

    /// Is the printing modification active (`isSet`)?
    pub(crate) fn is_set(&self, m: u32) -> bool {
        self.lang.is_set(m)
    }

    pub(crate) fn mods(&self) -> u32 {
        self.lang.mods
    }

    // ---- references the mark-up needs ------------------------------------------------------

    pub(crate) fn op_ref(cx: &FuncOpContext<'_, '_, '_>, op: Option<OpId>) -> Option<OpRef> {
        op.map(|o| cx.fd.graph.ir.obank[o].time())
    }

    pub(crate) fn vn_ref(cx: &FuncOpContext<'_, '_, '_>, vn: Option<VarnodeId>) -> Option<VarnodeRef> {
        vn.map(|v| cx.fd.graph.ir.vbank[v].create_index())
    }

    pub(crate) fn type_ref(cx: &FuncOpContext<'_, '_, '_>, ct: crate::decompiler::core::types::TypeId) -> DatatypeRef {
        DatatypeRef::of(cx.types().get(ct))
    }

    // ---- the RPN driver --------------------------------------------------------------------

    /// Push an operator token onto the RPN stack (`pushOp`). Any expression queued behind the
    /// token is expanded first.
    pub(crate) fn push_op(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        tok: &'static OpToken,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        if self.lang.has_unclaimed() {
            self.recurse(cx)?; // Pending varnode pushes before op, so we must recurse
        }
        let r = Self::op_ref(cx, op);
        self.lang.push_op(tok, r);
        Ok(())
    }

    /// Push a single token onto the RPN stack (`pushAtom`).
    pub(crate) fn push_atom(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, atom: Atom) -> CoreResult<()> {
        if self.lang.has_unclaimed() {
            self.recurse(cx)?; // pending varnodes before atom, so we must recurse
        }
        self.lang.push_atom(&atom);
        Ok(())
    }

    /// Queue the expression rooted at a varnode (`pushVn`); inputs of one op are pushed in reverse
    /// order.
    pub(crate) fn push_vn(&mut self, vn: VarnodeId, op: Option<OpId>, m: u32) {
        self.lang.push_vn(vn, op, m);
    }

    /// Emit from the RPN stack as much as possible (`recurse`).
    pub fn recurse(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<()> {
        let modsave = self.lang.mods;
        let last_pending = self.lang.claim_pending(); // Already claimed; lay claim to the rest
        let mut result = Ok(());
        while let Some(node) = self.lang.pop_pending(last_pending) {
            result = self.expand_node(cx, node.vn, node.op);
            if result.is_err() {
                break;
            }
            self.lang.sync_pending();
        }
        self.lang.mods = modsave;
        result
    }

    fn expand_node(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        vn: VarnodeId,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let v = cx.vn(vn);
        if v.is_implied() {
            if v.has_implied_field() {
                self.push_implied_field(cx, vn, op)
            } else {
                let def = v
                    .def()
                    .ok_or_else(|| crate::decompiler::core::error::CoreError::low("Implied varnode has no defining op"))?;
                self.push_op_code(cx, def, op)
            }
        } else {
            self.push_vn_explicit(cx, vn, op)
        }
    }

    /// Push an explicit variable onto the RPN stack as a leaf of the current expression
    /// (`pushVnExplicit`).
    pub(crate) fn push_vn_explicit(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        vn: VarnodeId,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        if cx.vn(vn).is_annotation() {
            return self.push_annotation(cx, vn, op);
        }
        if cx.vn(vn).is_constant() {
            let ct = Self::high_type_read(cx, vn, op)?;
            let fmt = cx.types().get(ct).display_format();
            let val = cx.vn(vn).offset();
            return self.push_constant(cx, val, ct, super::language::AtomType::VarToken, Some(vn), op, fmt);
        }
        self.push_symbol_detail(cx, vn, op, true)
    }

    /// Push the symbol name of a varnode that matches part of a single symbol, with the adornments
    /// that extract the right part (`pushSymbolDetail`).
    pub(crate) fn push_symbol_detail(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        vn: VarnodeId,
        op: Option<OpId>,
        is_read: bool,
    ) -> CoreResult<()> {
        let high = cx.fd.require_high(vn)?;
        let sym = cx.fd.high_symbol(&cx.env.view(), high)?;
        let Some(sym) = sym else {
            let rep = {
                let env = &cx.env;
                let spaces = env.arch.spaces();
                cx.fd.highs.name_representative(high, &cx.fd.graph.ir.vbank, spaces)?
            };
            let addr = cx.vn(rep).addr();
            return self.push_unnamed_location(cx, &addr, Some(vn), op);
        };
        let mut symboloff = cx.fd.highs[high].symbol_offset();
        let sym_type = cx.env.db.symbol(sym).type_id();
        if symboloff == -1 {
            if !cx.types().get(sym_type).needs_resolution() {
                return self.push_symbol(cx, sym, Some(vn), op);
            }
            symboloff = 0;
        }
        let size = cx.vn(vn).size();
        if symboloff + size <= cx.types().get(sym_type).size() {
            let inslot = match (is_read, op) {
                (true, Some(o)) => cx.op(o).get_slot(vn).map_or(-1, |s| s as i32),
                _ => -1,
            };
            self.push_partial_symbol(cx, sym, symboloff, size, Some(vn), op, inslot, is_read)
        } else {
            self.push_mismatch_symbol(cx, sym, symboloff, size, Some(vn), op)
        }
    }

    /// Push a binary operator with both inputs (`opBinary`).
    pub(crate) fn op_binary(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        tok: &'static OpToken,
        op: OpId,
    ) -> CoreResult<()> {
        let mut tok = tok;
        if self.is_set(modifiers::NEGATETOKEN) {
            tok = tok
                .negate
                .ok_or_else(|| crate::decompiler::core::error::CoreError::low("Could not find fliptoken"))?;
            self.lang.unset_mod(modifiers::NEGATETOKEN);
        }
        let (in0, in1) = (cx.input(op, 0)?, cx.input(op, 1)?);
        self.push_op(cx, tok, Some(op))?; // Push on reverse polish notation
        // implied vn's pushed on in reverse order for efficiency
        let m = self.mods();
        self.push_vn(in1, Some(op), m);
        self.push_vn(in0, Some(op), m);
        Ok(())
    }

    /// Push a unary operator with its input (`opUnary`).
    pub(crate) fn op_unary(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        tok: &'static OpToken,
        op: OpId,
    ) -> CoreResult<()> {
        let in0 = cx.input(op, 0)?;
        self.push_op(cx, tok, Some(op))?;
        let m = self.mods();
        self.push_vn(in0, Some(op), m);
        Ok(())
    }

    /// The data-type of a varnode as read by `op`, or the type of its variable if there is no op.
    pub(crate) fn high_type_read(
        cx: &mut FuncOpContext<'_, '_, '_>,
        vn: VarnodeId,
        op: Option<OpId>,
    ) -> CoreResult<crate::decompiler::core::types::TypeId> {
        match op {
            Some(o) => cx.high_type_read_facing(vn, o),
            None => cx.high_type(vn),
        }
    }
}
