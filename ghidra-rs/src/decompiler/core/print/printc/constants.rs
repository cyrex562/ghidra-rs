//! Constants: integers, floats, characters, booleans, enumerations, strings and function
//! pointers (`push_integer`, `push_float`, `pushConstant`, `pushCharConstant`, ...).

use crate::decompiler::core::address::{calc_mask, sign_extend_sized, Address};
use crate::decompiler::core::database::{category, dispflags, SymbolId, SymbolKind};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatClass;
use crate::decompiler::core::funcdata::FuncOpContext;
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::string_manager::{CharType, StringManager};
use crate::decompiler::core::types::{Metatype, Representation, TypeId};
use crate::decompiler::core::typeop::TypeOpContext;

use crate::decompiler::core::print::emit::SyntaxHighlight;
use crate::decompiler::core::print::language::{modifiers, Atom, AtomType, PrintLanguage};

use super::tokens::*;
use super::PrintC;

impl PrintC {
    /// Print the value using the standard character hexadecimal escape sequence
    /// (`printCharHexEscape`).
    pub fn print_char_hex_escape(out: &mut String, val: i32) {
        if val < 256 {
            out.push_str(&format!("\\x{val:02x}"));
        } else if val < 65536 {
            out.push_str(&format!("\\x{val:04x}"));
        } else {
            out.push_str(&format!("\\x{val:08x}"));
        }
    }

    /// Print a unicode codepoint, using an escape sequence if it needs one (`printUnicode`).
    pub fn print_unicode(&self, out: &mut String, onechar: i32) {
        if PrintLanguage::unicode_needs_escape(onechar) {
            match onechar {
                0 => out.push_str("\\0"),
                7 => out.push_str("\\a"),
                8 => out.push_str("\\b"),
                9 => out.push_str("\\t"),
                10 => out.push_str("\\n"),
                11 => out.push_str("\\v"),
                12 => out.push_str("\\f"),
                13 => out.push_str("\\r"),
                92 => out.push_str("\\\\"),
                34 => out.push_str("\\\""),
                39 => out.push_str("\\'"),
                _ => Self::print_char_hex_escape(out, onechar), // Generic escape code
            }
            return;
        }
        let mut bytes = Vec::new();
        if StringManager::write_utf8(&mut bytes, onechar).is_ok() {
            out.push_str(&String::from_utf8_lossy(&bytes)); // emit normally
        }
    }

    /// Emit a byte buffer as unicode characters until a terminator or `count` bytes are consumed
    /// (`escapeCharacterData`). Returns `true` if a terminator character was reached.
    pub fn escape_character_data(&self, out: &mut String, buf: &[u8], count: usize, charsize: i32, bigend: bool) -> bool {
        let mut i = 0usize;
        let mut codepoint = 0;
        while i < count {
            let Some((cp, skip)) = StringManager::get_codepoint(&buf[i..count.min(buf.len())], charsize, bigend) else {
                codepoint = -1;
                break;
            };
            codepoint = cp;
            if codepoint == 0 || codepoint == -1 {
                break;
            }
            self.print_unicode(out, codepoint);
            i += skip.max(1) as usize;
        }
        codepoint == 0
    }

    /// Print a quoted (unicode) string found at `addr` in the load image (`printCharacterConstant`).
    /// Returns `true` if a proper string was found and written.
    pub(crate) fn print_character_constant(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        out: &mut String,
        addr: &Address,
        char_type: TypeId,
    ) -> CoreResult<bool> {
        let (chartype, size, opaque) = {
            let d = cx.types().get(char_type);
            (CharType::of(d), d.size(), d.is_opaque_string())
        };
        let (data, truncated) = {
            let arch = &*cx.env.arch;
            // `glb->stringManager` is one object in C++: a string registered by a rule
            // (`registerInternalStringData`, the string-copy user-ops) is found in the
            // architecture's manager, anything else is read from the image
            match arch.string_manager().cached(addr) {
                Some(d) => (d.byte_data.clone(), d.is_truncated),
                None => {
                    let d = self.strings.get_string_data(addr, chartype, arch.loader(), arch.spaces())?;
                    (d.byte_data.clone(), d.is_truncated)
                }
            }
        };
        if data.is_empty() {
            return Ok(false);
        }
        if size > 1 && !opaque {
            out.push('L'); // Print symbol indicating wide character
        }
        out.push('"');
        let bigend = cx.env.arch.is_big_endian();
        self.escape_character_data(out, &data, data.len(), 1, bigend);
        if truncated {
            out.push_str("...\" /* TRUNCATED STRING LITERAL */");
        } else {
            out.push('"');
        }
        Ok(true)
    }

    /// Push a constant with an integer data-type, checking for an equate symbol or other
    /// overriding format information (`push_integer`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_integer(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        mut val: u64,
        sz: i32,
        sign: bool,
        tag: AtomType,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
        mut display_format: u32,
    ) -> CoreResult<()> {
        let mut force_unsigned_token = false;
        let mut force_sized_token = false;
        if let Some(v) = vn.filter(|&v| !cx.vn(v).is_annotation()) {
            let high = cx.fd.require_high(v)?;
            if let Some(sym) = cx.fd.high_symbol(&cx.env.view(), high)? {
                let s = cx.env.db.symbol(sym);
                let (equate, fmt) = (s.is_name_locked() && s.category() == category::EQUATE, s.display_format());
                if equate && self.push_equate(cx, val, sz, sym, Some(v), op)? {
                    return Ok(());
                }
                display_format = fmt;
            }
            force_unsigned_token = cx.vn(v).is_unsigned_print();
            force_sized_token = cx.vn(v).is_long_print();
        }
        let print_negsign;
        if sign && display_format != dispflags::FORCE_CHAR {
            // Print the constant as signed
            let mask = calc_mask(sz);
            let flip = val ^ mask;
            print_negsign = flip < val;
            if print_negsign {
                val = flip.wrapping_add(1);
            }
            force_unsigned_token = false;
        } else {
            print_negsign = false;
        }
        // Figure whether to print as hex or decimal
        if display_format != 0 {
            // Format is forced by the Symbol or data-type
        } else if self.mods() & modifiers::FORCE_HEX != 0 {
            display_format = dispflags::FORCE_HEX;
        } else if val <= 10 || self.mods() & modifiers::FORCE_DEC != 0 {
            display_format = dispflags::FORCE_DEC;
        } else {
            // Otherwise decide if dec or hex is more natural
            display_format = if PrintLanguage::most_natural_base(val) == 16 {
                dispflags::FORCE_HEX
            } else {
                dispflags::FORCE_DEC
            };
        }
        let mut t = String::new();
        if print_negsign {
            t.push('-');
        }
        match display_format {
            dispflags::FORCE_HEX => t.push_str(&format!("0x{val:x}")),
            dispflags::FORCE_DEC => t.push_str(&val.to_string()),
            dispflags::FORCE_OCT => t.push_str(&format!("0{val:o}")),
            dispflags::FORCE_CHAR => {
                if sz > 1 {
                    t.push('L'); // Print symbol indicating wide character
                }
                t.push('\''); // char is surrounded with single quotes
                if sz == 1 && val >= 0x80 {
                    Self::print_char_hex_escape(&mut t, val as i32);
                } else {
                    self.print_unicode(&mut t, val as i32);
                }
                t.push('\'');
            }
            _ => {
                // Must be Symbol::force_bin
                t.push_str("0b");
                PrintLanguage::format_binary(&mut t, val);
            }
        }
        if force_unsigned_token {
            t.push('U'); // Force unsignedness explicitly
        }
        if force_sized_token {
            t.push_str(self.size_suffix);
        }
        let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
        self.push_atom(cx, Atom::with_value(&t, tag, SyntaxHighlight::Const, oref, vref, val))
    }

    /// Push a constant with a floating-point data-type (`push_float`).
    pub(crate) fn push_float(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        val: u64,
        sz: i32,
        tag: AtomType,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let token = match cx.env.arch.float_formats().get(sz) {
            None => "FLOAT_UNKNOWN".to_string(),
            Some(format) => {
                let (floatval, class) = format.get_host_float(val);
                match class {
                    FloatClass::Infinity => {
                        if format.extract_sign(val) {
                            "-INFINITY".to_string()
                        } else {
                            "INFINITY".to_string()
                        }
                    }
                    FloatClass::Nan => {
                        if format.extract_sign(val) {
                            "-NAN".to_string()
                        } else {
                            "NAN".to_string()
                        }
                    }
                    _ => {
                        if self.mods() & modifiers::FORCE_SCINOTE != 0 {
                            format.print_decimal(floatval, true)
                        } else {
                            let mut token = format.print_decimal(floatval, false);
                            if !token.chars().any(|c| c == '.' || c == 'e') {
                                token.push_str(".0"); // Force token to look like a floating-point value
                            }
                            token
                        }
                    }
                }
            }
        };
        let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
        self.push_atom(cx, Atom::with_value(&token, tag, SyntaxHighlight::Const, oref, vref, val))
    }

    /// Push a `true` or `false` token (`pushBoolConstant`).
    fn push_bool_constant(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        val: u64,
        tag: AtomType,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
        let nm = if val != 0 { KEYWORD_TRUE } else { KEYWORD_FALSE };
        self.push_atom(cx, Atom::with_value(nm, tag, SyntaxHighlight::Const, oref, vref, val))
    }

    /// Push a single character constant (`pushCharConstant`): usually the character in single
    /// quotes, with the handling of unicode, wide characters and escapes.
    fn push_char_constant(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        val: u64,
        ct: TypeId,
        tag: AtomType,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let mut display_format = 0u32;
        let (ct_size, ct_meta) = {
            let d = cx.types().get(ct);
            (d.size(), d.metatype())
        };
        let is_signed = ct_meta == Metatype::Int;
        if let Some(v) = vn.filter(|&v| !cx.vn(v).is_annotation()) {
            let high = cx.fd.require_high(v)?;
            if let Some(sym) = cx.fd.high_symbol(&cx.env.view(), high)? {
                let s = cx.env.db.symbol(sym);
                let (equate, fmt) = (s.is_name_locked() && s.category() == category::EQUATE, s.display_format());
                if equate {
                    let vsz = cx.vn(v).size();
                    if self.push_equate(cx, val, vsz, sym, Some(v), op)? {
                        return Ok(());
                    }
                }
                display_format = fmt;
            }
            if display_format == 0 {
                let ht = cx.high_type(v)?;
                display_format = cx.types().get(ht).display_format();
            }
        }
        if display_format != 0 && display_format != dispflags::FORCE_CHAR {
            // CastStrategyC never cares about the character representation
            return self.push_integer(cx, val, ct_size, is_signed, tag, vn, op, display_format);
        }
        if ct_size == 1 && val >= 0x80 {
            // For byte characters, the encoding is assumed to be ASCII, UTF-8, or some other
            // code-page that extends ASCII. At 0x80 and above, we cannot treat the value as a
            // unicode code-point. Its either part of a multi-byte UTF-8 encoding or an unknown
            // code-page value. In either case, we print as an integer or an escape sequence.
            if display_format != dispflags::FORCE_HEX && display_format != dispflags::FORCE_CHAR {
                return self.push_integer(cx, val, 1, is_signed, tag, vn, op, display_format);
            }
            display_format = dispflags::FORCE_HEX; // Fallthru but force a hex representation
        }
        // From here we assume, the constant value is a direct unicode code-point. The value could be
        // an illegal code-point (surrogates or beyond the max code-point), but this will just be
        // emitted as an escape sequence.
        let mut t = String::new();
        if ct_size > 1 {
            t.push('L'); // Print symbol indicating wide character
        }
        t.push('\''); // char is surrounded with single quotes
        if display_format == dispflags::FORCE_HEX {
            Self::print_char_hex_escape(&mut t, val as i32);
        } else {
            self.print_unicode(&mut t, val as i32);
        }
        t.push('\'');
        let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
        self.push_atom(cx, Atom::with_value(&t, tag, SyntaxHighlight::Const, oref, vref, val))
    }

    /// Push an enumerated value, built out of several named elements if need be
    /// (`pushEnumConstant`).
    fn push_enum_constant(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        val: u64,
        ct: TypeId,
        tag: AtomType,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let mut rep = Representation::default();
        cx.types().enum_get_matches(ct, val, &mut rep);
        if !rep.matchname.is_empty() {
            if rep.shift_amount != 0 {
                self.push_op(cx, &SHIFT_RIGHT, op)?;
            }
            if rep.complement {
                self.push_op(cx, &BITWISE_NOT, op)?;
            }
            for _ in 1..rep.matchname.len() {
                self.push_op(cx, &ENUM_CAT, op)?;
            }
            let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
            for nm in &rep.matchname {
                self.push_atom(cx, Atom::with_value(nm, tag, SyntaxHighlight::Const, oref, vref, val))?;
            }
            if rep.shift_amount != 0 {
                self.push_integer(cx, rep.shift_amount as u64, 4, false, tag, vn, op, 0)?;
            }
            Ok(())
        } else {
            let (size, fmt) = {
                let d = cx.types().get(ct);
                (d.size(), d.display_format())
            };
            self.push_integer(cx, val, size, false, tag, vn, op, fmt)
        }
    }

    /// Try to push a quoted string for a constant pointer to character data
    /// (`pushPtrCharConstant`); `false` if no string is there.
    fn push_ptr_char_constant(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        val: u64,
        ct: TypeId,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<bool> {
        if val == 0 {
            return Ok(false);
        }
        let spc = cx.env.arch.default_data_space();
        let point = op.map_or_else(Address::invalid, |o| cx.op(o).addr());
        let size = cx.types().get(ct).size();
        let stringaddr = cx.env.arch.resolve_constant(spc, val, size, &point)?.address;
        if stringaddr.is_invalid() {
            return Ok(false);
        }
        let Some(global) = cx.env.db.global_scope() else { return Ok(false) };
        if !cx.env.db.is_read_only(global, &stringaddr, 1, &Address::invalid()) {
            return Ok(false); // Check that string location is readonly
        }
        let Some(subct) = cx.types().get(ct).as_pointer().map(|p| p.ptrto) else { return Ok(false) };
        let mut s = String::new();
        if !self.print_character_constant(cx, &mut s, &stringaddr, subct)? {
            return Ok(false); // Can we get a nice ASCII string
        }
        let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
        self.push_atom(cx, Atom::with_vn(&s, AtomType::VarToken, SyntaxHighlight::Const, oref, vref))?;
        Ok(true)
    }

    /// Try to push the name of the function a constant pointer refers to
    /// (`pushPtrCodeConstant`); `false` if there is none.
    fn push_ptr_code_constant(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        val: u64,
        op: Option<OpId>,
    ) -> CoreResult<bool> {
        let spc = cx.env.arch.default_code_space();
        let val = AddrSpace::address_to_byte(val, cx.env.arch.spaces().space(spc).word_size());
        let Some(global) = cx.env.db.global_scope() else { return Ok(false) };
        let Some(sym) = cx.env.db.query_function(global, &Address::new(spc, val)) else { return Ok(false) };
        let name = cx.env.db.symbol(sym).display_name().to_string();
        let oref = Self::op_ref(cx, op);
        self.push_atom(cx, Atom::with_vn(&name, AtomType::FuncToken, SyntaxHighlight::FuncName, oref, None))?;
        Ok(true)
    }

    /// Push a constant whose data-type is `ct` (`pushConstant`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_constant(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        val: u64,
        ct: TypeId,
        tag: AtomType,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
        display_format: u32,
    ) -> CoreResult<()> {
        let (meta, size, char_print, enum_type) = {
            let d = cx.types().get(ct);
            (d.metatype(), d.size(), d.is_char_print(), d.is_enum_type())
        };
        match meta {
            Metatype::Uint | Metatype::Int => {
                if char_print {
                    return self.push_char_constant(cx, val, ct, tag, vn, op);
                }
                if enum_type {
                    return self.push_enum_constant(cx, val, ct, tag, vn, op);
                }
                return self.push_integer(cx, val, size, meta == Metatype::Int, tag, vn, op, display_format);
            }
            Metatype::Unknown => return self.push_integer(cx, val, size, false, tag, vn, op, display_format),
            Metatype::Bool => return self.push_bool_constant(cx, val, tag, vn, op),
            Metatype::Void => {
                self.clear();
                return Err(CoreError::low("Cannot have a constant of type void"));
            }
            Metatype::Ptr | Metatype::PtrRel => {
                if self.option_null && val == 0 {
                    // A null pointer
                    let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
                    let nt = self.null_token.clone();
                    return self.push_atom(cx, Atom::with_vn(&nt, AtomType::VarToken, SyntaxHighlight::Var, oref, vref));
                }
                if let Some(subtype) = cx.types().get(ct).as_pointer().map(|p| p.ptrto) {
                    let (sub_char, sub_code) = {
                        let s = cx.types().get(subtype);
                        (s.is_char_print(), s.metatype() == Metatype::Code)
                    };
                    if sub_char {
                        if self.push_ptr_char_constant(cx, val, ct, vn, op)? {
                            return Ok(());
                        }
                    } else if sub_code && self.push_ptr_code_constant(cx, val, op)? {
                        return Ok(());
                    }
                }
            }
            Metatype::Float => return self.push_float(cx, val, size, tag, vn, op),
            _ => {}
        }
        // Default printing
        if !self.option_nocasts {
            self.push_op(cx, &TYPECAST, op)?;
            self.push_type(cx, ct)?;
        }
        self.lang.push_mod();
        if !self.is_set(modifiers::FORCE_DEC) {
            self.lang.set_mod(modifiers::FORCE_HEX);
        }
        let r = self.push_integer(cx, val, size, false, tag, vn, op, display_format);
        self.lang.pop_mod();
        r
    }

    /// Push an equate symbol in place of a constant if the symbol's value matches, possibly with
    /// a small adjustment (`pushEquate`). Returns `true` if something was pushed.
    pub(crate) fn push_equate(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        val: u64,
        sz: i32,
        sym: SymbolId,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<bool> {
        let SymbolKind::Equate { value: baseval } = cx.env.db.symbol(sym).kind().clone() else {
            return Ok(false);
        };
        let mask = calc_mask(sz);
        let mut modval = baseval & mask;
        if modval != baseval {
            // If 1-bits are getting masked, make sure we only mask sign extension bits
            if sign_extend_sized(modval, sz, 8) != baseval {
                return Ok(false);
            }
        }
        if modval == val {
            self.push_symbol(cx, sym, vn, op)?;
            return Ok(true);
        }
        modval = (!baseval) & mask;
        if modval == val {
            // Negation
            self.push_op(cx, &BITWISE_NOT, None)?;
            self.push_symbol(cx, sym, vn, op)?;
            return Ok(true);
        }
        modval = baseval.wrapping_neg() & mask;
        if modval == val {
            // twos complement
            self.push_op(cx, &UNARY_MINUS, None)?;
            self.push_symbol(cx, sym, vn, op)?;
            return Ok(true);
        }
        modval = baseval.wrapping_add(1) & mask;
        if modval == val {
            self.push_op(cx, &BINARY_PLUS, None)?;
            self.push_symbol(cx, sym, vn, op)?;
            self.push_integer(cx, 1, sz, false, AtomType::Syntax, None, None, 0)?;
            return Ok(true);
        }
        modval = baseval.wrapping_sub(1) & mask;
        if modval == val {
            self.push_op(cx, &BINARY_MINUS, None)?;
            self.push_symbol(cx, sym, vn, op)?;
            self.push_integer(cx, 1, sz, false, AtomType::Syntax, None, None, 0)?;
            return Ok(true);
        }
        Ok(false)
    }
}
