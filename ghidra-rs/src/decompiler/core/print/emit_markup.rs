//! `EmitMarkup`: the emitter that encodes every token as an element of a `<clang_document>`.
//!
//! This is the stream the Java `ClangMarkup` classes decode. Element and attribute order follows
//! `prettyprint.cc` exactly (the Java decoder reads `color` first, then everything else by id, and
//! the text last through `XMLcontent`).

use std::io;

use crate::decompiler::core::error::CoreResult;
use crate::program::model::pcode::cached_encoder::CachedEncoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    AttributeId, ElementId, ATTRIB_COLOR, ATTRIB_CONTENT, ATTRIB_ID, ATTRIB_NAME, ATTRIB_OFF, ATTRIB_SPACE, ATTRIB_SYMREF,
    ELEM_BITFIELD, ELEM_BLOCK, ELEM_BREAK, ELEM_CLANG_DOCUMENT, ELEM_COMMENT, ELEM_FIELD, ELEM_FUNCNAME,
    ELEM_FUNCPROTO, ELEM_FUNCTION, ELEM_LABEL, ELEM_OP, ELEM_RETURN_TYPE, ELEM_STATEMENT, ELEM_SYNTAX, ELEM_TYPE,
    ELEM_VALUE, ELEM_VARDECL, ELEM_VARIABLE,
};
use crate::program::model::pcode::packed::PackedEncode;
use crate::program::model::pcode::xml_encode::XmlEncode;

use super::emit::{
    DatatypeRef, Emit, EmitState, OpRef, SpaceTag, SyntaxHighlight, VarnodeRef, ATTRIB_BLOCKREF, ATTRIB_CLOSE,
    ATTRIB_INDENT, ATTRIB_OPEN, ATTRIB_OPREF, ATTRIB_VARREF,
};

/// The two encodings of the markup.
enum MarkupEncoder {
    Packed(PackedEncode<Vec<u8>>),
    Xml(XmlEncode),
}

impl std::fmt::Debug for MarkupEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MarkupEncoder::Packed(_) => f.write_str("MarkupEncoder::Packed"),
            MarkupEncoder::Xml(_) => f.write_str("MarkupEncoder::Xml"),
        }
    }
}

impl MarkupEncoder {
    fn enc(&mut self) -> &mut dyn Encoder {
        match self {
            MarkupEncoder::Packed(p) => p,
            MarkupEncoder::Xml(x) => x,
        }
    }

    fn take(&mut self) -> Vec<u8> {
        match self {
            MarkupEncoder::Packed(p) => std::mem::take(p.output_stream()),
            MarkupEncoder::Xml(x) => {
                let mut out = Vec::new();
                // writing to a Vec cannot fail
                let _ = x.write_to(&mut out);
                x.clear();
                out
            }
        }
    }
}

/// An emitter producing the `<clang_document>` markup (`EmitMarkup`).
#[derive(Debug)]
pub struct EmitMarkup {
    state: EmitState,
    encoder: MarkupEncoder,
    /// Bytes handed over by a previous emitter (see `EmitPrettyPrint::set_markup`).
    carry: Vec<u8>,
}

impl Default for EmitMarkup {
    fn default() -> Self {
        Self::new()
    }
}

impl EmitMarkup {
    /// Construct an emitter writing packed markup.
    pub fn new() -> Self {
        EmitMarkup {
            state: EmitState::default(),
            encoder: MarkupEncoder::Packed(PackedEncode::new(Vec::new())),
            carry: Vec::new(),
        }
    }

    /// Construct an emitter whose output starts with `carry`.
    pub fn with_output(carry: Vec<u8>) -> Self {
        let mut e = Self::new();
        e.carry = carry;
        e
    }

    /// Run encoder writes, remembering the first failure.
    fn put(&mut self, f: impl FnOnce(&mut dyn Encoder) -> io::Result<()>) {
        let result = f(self.encoder.enc()).map_err(Into::into);
        self.state.record(result);
    }

    fn open(&mut self, elem: ElementId) {
        self.put(|e| e.open_element(elem));
    }

    fn close(&mut self, elem: ElementId) {
        self.put(|e| e.close_element(elem));
    }

    fn unsigned(&mut self, attrib: AttributeId, val: u64) {
        self.put(|e| e.write_unsigned_integer(attrib, val));
    }

    fn signed(&mut self, attrib: AttributeId, val: i64) {
        self.put(|e| e.write_signed_integer(attrib, val));
    }

    fn string(&mut self, attrib: AttributeId, val: &str) {
        self.put(|e| e.write_string(attrib, val));
    }

    fn color(&mut self, hl: SyntaxHighlight) {
        if hl != SyntaxHighlight::NoColor {
            self.unsigned(ATTRIB_COLOR, hl.value() as u64);
        }
    }

    fn opref(&mut self, op: Option<OpRef>) {
        if let Some(t) = op {
            self.unsigned(ATTRIB_OPREF, t as u64);
        }
    }

    fn type_id(&mut self, ct: &DatatypeRef) {
        if ct.unsized_id != 0 {
            self.unsigned(ATTRIB_ID, ct.unsized_id);
        }
    }

    fn space(&mut self, spc: &SpaceTag) {
        self.put(|e| e.write_space_indexed(ATTRIB_SPACE, spc.index, &spc.name));
    }
}

impl Emit for EmitMarkup {
    fn state(&self) -> &EmitState {
        &self.state
    }
    fn state_mut(&mut self) -> &mut EmitState {
        &mut self.state
    }

    fn begin_document(&mut self) -> i32 {
        self.open(ELEM_CLANG_DOCUMENT);
        0
    }
    fn end_document(&mut self, _id: i32) {
        self.close(ELEM_CLANG_DOCUMENT);
    }
    fn begin_function(&mut self) -> i32 {
        self.open(ELEM_FUNCTION);
        0
    }
    fn end_function(&mut self, _id: i32) {
        self.close(ELEM_FUNCTION);
    }
    fn begin_block(&mut self, block_index: i32) -> i32 {
        self.open(ELEM_BLOCK);
        self.signed(ATTRIB_BLOCKREF, block_index as i64);
        0
    }
    fn end_block(&mut self, _id: i32) {
        self.close(ELEM_BLOCK);
    }
    fn tag_line(&mut self) {
        self.emit_pending();
        let indent = self.state.indent_level;
        self.open(ELEM_BREAK);
        self.signed(ATTRIB_INDENT, indent as i64);
        self.close(ELEM_BREAK);
    }
    fn tag_line_indent(&mut self, indent: i32) {
        self.emit_pending();
        self.open(ELEM_BREAK);
        self.signed(ATTRIB_INDENT, indent as i64);
        self.close(ELEM_BREAK);
    }
    fn begin_return_type(&mut self, vn: Option<VarnodeRef>) -> i32 {
        self.open(ELEM_RETURN_TYPE);
        if let Some(v) = vn {
            self.unsigned(ATTRIB_VARREF, v as u64);
        }
        0
    }
    fn end_return_type(&mut self, _id: i32) {
        self.close(ELEM_RETURN_TYPE);
    }
    fn begin_var_decl(&mut self, symbol_id: u64) -> i32 {
        self.open(ELEM_VARDECL);
        self.unsigned(ATTRIB_SYMREF, symbol_id);
        0
    }
    fn end_var_decl(&mut self, _id: i32) {
        self.close(ELEM_VARDECL);
    }
    fn begin_statement(&mut self, op: Option<OpRef>) -> i32 {
        self.open(ELEM_STATEMENT);
        self.opref(op);
        0
    }
    fn end_statement(&mut self, _id: i32) {
        self.close(ELEM_STATEMENT);
    }
    fn begin_func_proto(&mut self) -> i32 {
        self.open(ELEM_FUNCPROTO);
        0
    }
    fn end_func_proto(&mut self, _id: i32) {
        self.close(ELEM_FUNCPROTO);
    }
    fn tag_variable(&mut self, name: &str, hl: SyntaxHighlight, vn: Option<VarnodeRef>, op: Option<OpRef>) {
        self.open(ELEM_VARIABLE);
        self.color(hl);
        if let Some(v) = vn {
            self.unsigned(ATTRIB_VARREF, v as u64);
        }
        self.opref(op);
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_VARIABLE);
    }
    fn tag_op(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>) {
        self.open(ELEM_OP);
        self.color(hl);
        self.opref(op);
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_OP);
    }
    fn tag_func_name(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>) {
        self.open(ELEM_FUNCNAME);
        self.color(hl);
        self.opref(op);
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_FUNCNAME);
    }
    fn tag_type(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef) {
        self.open(ELEM_TYPE);
        self.color(hl);
        self.type_id(ct);
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_TYPE);
    }
    fn tag_field(&mut self, name: &str, hl: SyntaxHighlight, ct: Option<&DatatypeRef>, off: i32, op: Option<OpRef>) {
        self.open(ELEM_FIELD);
        self.color(hl);
        if let Some(ct) = ct {
            self.string(ATTRIB_NAME, &ct.name);
            self.type_id(ct);
            self.signed(ATTRIB_OFF, off as i64);
            self.opref(op);
        }
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_FIELD);
    }
    fn tag_bit_field(&mut self, name: &str, hl: SyntaxHighlight, ct: &DatatypeRef, id: i32, op: Option<OpRef>) {
        self.open(ELEM_BITFIELD);
        self.color(hl);
        self.string(ATTRIB_NAME, &ct.name);
        self.type_id(ct);
        self.signed(ATTRIB_OFF, id as i64);
        self.opref(op);
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_BITFIELD);
    }
    fn tag_comment(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64) {
        self.open(ELEM_COMMENT);
        self.color(hl);
        self.space(spc);
        self.unsigned(ATTRIB_OFF, off);
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_COMMENT);
    }
    fn tag_label(&mut self, name: &str, hl: SyntaxHighlight, spc: &SpaceTag, off: u64) {
        self.open(ELEM_LABEL);
        self.color(hl);
        self.space(spc);
        self.unsigned(ATTRIB_OFF, off);
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_LABEL);
    }
    fn tag_case_label(&mut self, name: &str, hl: SyntaxHighlight, op: Option<OpRef>, value: u64) {
        self.open(ELEM_VALUE);
        self.color(hl);
        self.unsigned(ATTRIB_OFF, value);
        self.opref(op);
        self.string(ATTRIB_CONTENT, name);
        self.close(ELEM_VALUE);
    }
    fn print(&mut self, data: &str, hl: SyntaxHighlight) {
        self.open(ELEM_SYNTAX);
        self.color(hl);
        self.string(ATTRIB_CONTENT, data);
        self.close(ELEM_SYNTAX);
    }
    fn open_paren(&mut self, paren: &str, id: i32) -> i32 {
        self.open(ELEM_SYNTAX);
        self.signed(ATTRIB_OPEN, id as i64);
        self.string(ATTRIB_CONTENT, paren);
        self.close(ELEM_SYNTAX);
        self.state.paren_level += 1;
        0
    }
    fn close_paren(&mut self, paren: &str, id: i32) {
        self.open(ELEM_SYNTAX);
        self.signed(ATTRIB_CLOSE, id as i64);
        self.string(ATTRIB_CONTENT, paren);
        self.close(ELEM_SYNTAX);
        self.state.paren_level -= 1;
    }
    fn set_packed_output(&mut self, val: bool) {
        let old = self.encoder.take();
        self.carry.extend(old);
        self.encoder = if val {
            MarkupEncoder::Packed(PackedEncode::new(Vec::new()))
        } else {
            MarkupEncoder::Xml(XmlEncode::new())
        };
    }
    fn take_output(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.carry);
        out.extend(self.encoder.take());
        out
    }
    fn emits_markup(&self) -> bool {
        true
    }
}

/// Convenience used by tests and callers that want the markup of a finished document.
impl EmitMarkup {
    /// Flush and return the output. A shorthand for [`Emit::flush`] followed by
    /// [`Emit::take_output`].
    ///
    /// # Errors
    /// A failure recorded while writing.
    pub fn finish(&mut self) -> CoreResult<Vec<u8>> {
        self.flush()?;
        Ok(self.take_output())
    }
}
