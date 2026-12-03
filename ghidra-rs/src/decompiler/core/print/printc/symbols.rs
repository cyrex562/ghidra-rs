//! Symbols and storage locations as tokens: `pushSymbol`, `pushPartialSymbol`,
//! `pushMismatchSymbol`, `pushUnnamedLocation`, `pushAnnotation`, `pushImpliedField` and the
//! namespace path of a symbol.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{category, ScopeId, SymbolId};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::FuncOpContext;
use crate::decompiler::core::ir::high_variable::HighEnv;
use crate::decompiler::core::ir::{find_resolve, find_truncation, OpId, UnionContext, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::opcodes::op_code::OpCode;

use crate::decompiler::core::print::emit::{DatatypeRef, SyntaxHighlight};
use crate::decompiler::core::print::language::{Atom, AtomType, NamespaceStrategy, PrintLanguage};

use super::ops::field_of;
use super::tokens::*;
use super::{PartialField, PartialSymbolEntry, PrintC};

impl PrintC {
    /// The number of scope names that distinguish the symbol from the current scope
    /// (`getResolutionDepth` according to the namespace strategy).
    pub(super) fn scope_depth(&self, cx: &FuncOpContext<'_, '_, '_>, sym: SymbolId) -> i32 {
        let db = &*cx.env.db;
        match self.lang.namespc_strategy {
            NamespaceStrategy::Minimal => db.get_resolution_depth(sym, self.lang.curscope),
            NamespaceStrategy::All => {
                if Some(db.symbol(sym).scope()) == self.lang.curscope {
                    0
                } else {
                    db.get_resolution_depth(sym, None)
                }
            }
            NamespaceStrategy::None => 0,
        }
    }

    /// Calculate what elements of the symbol's namespace path distinguish it within the current
    /// scope, and push them (`pushSymbolScope`).
    pub(crate) fn push_symbol_scope(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, sym: SymbolId) -> CoreResult<()> {
        let scopedepth = self.scope_depth(cx, sym);
        if scopedepth == 0 {
            return Ok(());
        }
        let mut scope_list: Vec<ScopeId> = Vec::new();
        let mut point = Some(cx.env.db.symbol(sym).scope());
        for _ in 0..scopedepth {
            let Some(p) = point else { break };
            scope_list.push(p);
            point = cx.env.db.scope(p).parent();
            self.push_op(cx, &SCOPE, None)?;
        }
        for &sc in scope_list.iter().rev() {
            let nm = cx.env.db.scope(sc).display_name().to_string();
            self.push_atom(cx, Atom::plain(&nm, AtomType::Syntax, SyntaxHighlight::Global))?;
        }
        Ok(())
    }

    /// Push a symbol name with the color of its kind (`pushSymbol`).
    pub(crate) fn push_symbol(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        sym: SymbolId,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let (color, display, merge_problems) = {
            let db = &*cx.env.db;
            let s = db.symbol(sym);
            let color = if s.is_volatile() {
                SyntaxHighlight::Special
            } else if db.scope(s.scope()).is_global() {
                SyntaxHighlight::Global
            } else if s.category() == category::FUNCTION_PARAMETER {
                SyntaxHighlight::Param
            } else if s.category() == category::EQUATE {
                SyntaxHighlight::Const
            } else {
                SyntaxHighlight::Var
            };
            (color, s.display_name().to_string(), s.has_merge_problems())
        };
        self.push_symbol_scope(cx, sym)?;
        let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
        if merge_problems {
            if let Some(v) = vn {
                let high = cx.fd.require_high(v)?;
                if cx.fd.highs[high].is_unmerged() {
                    let mut s = display;
                    let entry = {
                        let env = HighEnv { db: cx.env.db, types: cx.env.types, spaces: cx.env.arch.spaces() };
                        cx.fd.highs.symbol_entry(high, &cx.fd.graph.ir.vbank, env)
                    };
                    match entry {
                        Some(e) => {
                            let owner = cx.env.db.entry(e).symbol();
                            let pos = cx.env.db.map_entry_position(owner, e, cx.env.types);
                            s.push_str(&format!("${pos}"));
                        }
                        None => s.push_str("$$"),
                    }
                    return self.push_atom(cx, Atom::with_vn(&s, AtomType::VarToken, color, oref, vref));
                }
            }
        }
        self.push_atom(cx, Atom::with_vn(&display, AtomType::VarToken, color, oref, vref))
    }

    /// Push a name made from the space and offset of a storage location with no symbol
    /// (`pushUnnamedLocation`).
    pub(crate) fn push_unnamed_location(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        addr: &Address,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let spaces = cx.env.arch.spaces();
        let mut s = spaces.space(addr.space).name().to_string();
        addr.print_raw(spaces, &mut s).map_err(|_| CoreError::low("Failed to print an address"))?;
        let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
        self.push_atom(cx, Atom::with_vn(&s, AtomType::VarToken, SyntaxHighlight::Var, oref, vref))
    }

    /// The name of a function with no symbol, from its address (`genericFunctionName`).
    pub fn generic_function_name(&self, cx: &FuncOpContext<'_, '_, '_>, addr: &Address) -> String {
        let mut s = String::from("func_");
        let _ = addr.print_raw(cx.env.arch.spaces(), &mut s);
        s
    }

    /// Push an annotation varnode: the symbol it refers to, or a register or space name
    /// (`pushAnnotation`).
    pub(crate) fn push_annotation(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        vn: VarnodeId,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let op = op.ok_or_else(|| CoreError::low("Annotation without a reading op"))?;
        let sym_scope = cx.fd.local_scope_id()?;
        let mut size = 0;
        if cx.op(op).code() == OpCode::CpuiCallother {
            if let Some((id, site)) = cx.userop_site(op) {
                if let Some(uop) = cx.env.arch.userops().op(id) {
                    size = uop.extract_annotation_size(&site)?;
                }
            }
        }
        let (vaddr, vsize, vspace, voffset) = {
            let v = cx.vn(vn);
            (v.addr(), v.size(), v.space(), v.offset())
        };
        let use_point = cx.op(op).addr();
        let entry = if size != 0 {
            cx.env.db.query_container(sym_scope, &vaddr, size, &use_point)
        } else {
            let e = cx.env.db.query_container(sym_scope, &vaddr, 1, &use_point);
            size = e.map_or(vsize, |e| cx.env.db.entry(e).size());
            e
        };
        if let Some(e) = entry {
            let (esize, efirst, esym) = {
                let ent = cx.env.db.entry(e);
                (ent.size(), ent.first(), ent.symbol())
            };
            if esize == size {
                return self.push_symbol(cx, esym, Some(vn), Some(op));
            }
            let symboloff = voffset.wrapping_sub(efirst) as i32;
            return self.push_partial_symbol(cx, esym, symboloff, size, Some(vn), Some(op), -1, false);
        }
        let mut regname = cx.registers().get_register_name(vspace, voffset, size).unwrap_or_default();
        if regname.is_empty() {
            let spc = cx.spaces().space(vspace);
            let mut spacename = spc.name().to_string();
            if let Some(first) = spacename.get_mut(0..1) {
                first.make_ascii_uppercase(); // Capitalize space
            }
            let width = 2 * spc.addr_size() as usize;
            let off = AddrSpace::byte_to_address(voffset, spc.word_size());
            regname = format!("{spacename}{off:0width$x}");
        }
        let (oref, vref) = (Self::op_ref(cx, Some(op)), Self::vn_ref(cx, Some(vn)));
        self.push_atom(cx, Atom::with_vn(&regname, AtomType::VarToken, SyntaxHighlight::Special, oref, vref))
    }

    /// Push the symbol of a varnode that matches only part of it, drilling down through fields
    /// and array elements to the right component (`pushPartialSymbol`). `slot` is the input slot
    /// of the reading op, or -1; `allow_cast` allows a final truncating cast.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_partial_symbol(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        sym: SymbolId,
        mut off: i32,
        mut sz: i32,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
        slot: i32,
        allow_cast: bool,
    ) -> CoreResult<()> {
        // We need to print "bottom up" in order to get parentheses right, i.e. we want to print
        // globalstruct.arrayfield[0], rather than globalstruct.(arrayfield[0])
        let mut stack: Vec<PartialSymbolEntry> = Vec::new();
        let mut finalcast: Option<TypeId> = None;
        let mut ct: Option<TypeId> = Some(cx.env.db.symbol(sym).type_id());
        let op_code = op.map(|o| cx.op(o).code());

        while let Some(cur) = ct {
            let (cmeta, csize, needs_res) = {
                let d = cx.types().get(cur);
                (d.metatype(), d.size(), d.needs_resolution())
            };
            if off == 0 && (sz == 0 || (sz == csize && (!needs_res || cmeta == Metatype::Ptr))) {
                break;
            }
            let mut succeeded = false;
            if cmeta == Metatype::Struct {
                if needs_res && csize == sz {
                    if let Some(o) = op {
                        let outtype = find_resolve(&*cx, cur, o, slot)?;
                        if outtype == cur {
                            break; // Turns out we don't resolve to the field
                        }
                    }
                }
                let found = match op {
                    Some(o) => find_truncation(&*cx, cur, off as i64, sz, o, slot)?,
                    None => cx.types().find_truncation(cur, off as i64, sz)?,
                };
                match found.and_then(|(idx, newoff)| field_of(cx.types(), cur, idx).map(|f| (f, newoff))) {
                    Some((field, newoff)) => {
                        off = newoff as i32;
                        stack.push(PartialSymbolEntry {
                            token: &OBJECT_MEMBER,
                            field: Some(PartialField {
                                name: field.name,
                                ident: field.ident,
                                parent: Self::type_ref(cx, cur),
                            }),
                            offset: 0,
                            size: 0,
                            hilite: SyntaxHighlight::NoColor,
                        });
                        ct = Some(field.ty);
                        succeeded = true;
                    }
                    None => {
                        if matches!(op_code, Some(OpCode::CpuiZpull | OpCode::CpuiSpull)) {
                            // Cannot resolve final byte field because it is a bit field
                            break; // But we have fully resolved the varnode
                        }
                    }
                }
            } else if cmeta == Metatype::Array {
                if let Some((arrayof, noff, el)) = cx.types().get_array_sub_entry(cur, off, sz) {
                    off = noff;
                    stack.push(PartialSymbolEntry {
                        token: &SUBSCRIPT,
                        field: None,
                        offset: el as i64,
                        size: 0,
                        hilite: SyntaxHighlight::Const,
                    });
                    ct = Some(arrayof);
                    succeeded = true;
                }
            } else if cmeta == Metatype::Union {
                let found = match op {
                    Some(o) => find_truncation(&*cx, cur, off as i64, sz, o, slot)?,
                    None => None,
                };
                match found.and_then(|(idx, newoff)| field_of(cx.types(), cur, idx).map(|f| (f, newoff))) {
                    Some((field, newoff)) => {
                        off = newoff as i32;
                        stack.push(PartialSymbolEntry {
                            token: &OBJECT_MEMBER,
                            field: Some(PartialField {
                                name: field.name,
                                ident: field.ident,
                                parent: Self::type_ref(cx, cur),
                            }),
                            offset: 0,
                            size: 0,
                            hilite: SyntaxHighlight::NoColor,
                        });
                        ct = Some(field.ty);
                        succeeded = true;
                    }
                    None => {
                        if csize == sz {
                            break; // Turns out we don't need to resolve the field
                        }
                    }
                }
            } else if allow_cast {
                let v = vn.ok_or_else(|| CoreError::low("Partial symbol cast without a varnode"))?;
                let outtype = cx.high_type(v)?;
                // The endianness is that of the space of the variable's naming varnode (released 12.2)
                let high = cx.fd.require_high(v)?;
                let name_rep = cx.fd.highs.name_representative(high, &cx.fd.graph.ir.vbank, cx.env.arch.spaces())?;
                let spc = cx.vn(name_rep).space();
                let big = cx.spaces().space(spc).is_big_endian();
                if self.cast.is_subpiece_cast_endian(cx.types(), outtype, cur, off as u32, big) {
                    // Treat truncation as SUBPIECE style cast
                    finalcast = Some(outtype);
                    ct = None;
                    succeeded = true;
                }
            }
            if !succeeded {
                // Subtype was not good
                if sz == 0 {
                    sz = csize - off;
                }
                stack.push(PartialSymbolEntry {
                    token: &OBJECT_MEMBER,
                    field: None,
                    offset: off as i64, // Generate artificial name, based on offset and size of entry
                    size: sz,
                    hilite: SyntaxHighlight::NoColor,
                });
                ct = None;
            }
        }

        if let Some(fc) = finalcast {
            if !self.option_nocasts {
                self.push_op(cx, &TYPECAST, op)?;
                self.push_type(cx, fc)?;
            }
        }
        // Push these on the RPN stack in reverse order
        for e in stack.iter().rev() {
            self.push_op(cx, e.token, op)?;
        }
        self.push_symbol(cx, sym, vn, op)?; // Push base symbol name
        let oref = Self::op_ref(cx, op);
        for e in &stack {
            match &e.field {
                None => {
                    if e.size <= 0 {
                        self.push_integer(cx, e.offset as u64, e.size, e.offset < 0, AtomType::Syntax, None, op, 0)?;
                    } else {
                        let field = PrintLanguage::unnamed_field(e.offset as i32, e.size);
                        self.push_atom(cx, Atom::with_op(&field, AtomType::Syntax, e.hilite, oref))?;
                    }
                }
                Some(f) => {
                    let parent: DatatypeRef = f.parent.clone();
                    self.push_atom(
                        cx,
                        Atom::with_field(&f.name, AtomType::FieldToken, e.hilite, parent, f.ident, oref),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Push a symbol whose size does not match the varnode (`pushMismatchSymbol`): the name with
    /// an underscore prepended if at the same address, the bare location otherwise.
    pub(crate) fn push_mismatch_symbol(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        sym: SymbolId,
        off: i32,
        _sz: i32,
        vn: Option<VarnodeId>,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        if off == 0 {
            // The most common situation is when a user sees a reference to a variable and forces a
            // symbol to be there but guesses the type (or size) incorrectly. The address of the
            // symbol is correct, but the size is too small. We prepend an underscore to indicate a
            // close but not quite match
            let nm = format!("_{}", cx.env.db.symbol(sym).display_name());
            let (oref, vref) = (Self::op_ref(cx, op), Self::vn_ref(cx, vn));
            self.push_atom(cx, Atom::with_vn(&nm, AtomType::VarToken, SyntaxHighlight::Var, oref, vref))
        } else {
            let v = vn.ok_or_else(|| CoreError::low("Mismatched symbol without a varnode"))?;
            let addr = cx.vn(v).addr();
            self.push_unnamed_location(cx, &addr, Some(v), op)
        }
    }

    /// Push the expression of a varnode flagged as an implied field of its union or structure:
    /// the defining op with a field access around it (`pushImpliedField`).
    pub(crate) fn push_implied_field(
        &mut self,
        cx: &mut FuncOpContext<'_, '_, '_>,
        vn: VarnodeId,
        op: Option<OpId>,
    ) -> CoreResult<()> {
        let parent = cx.high_type(vn)?;
        let mut field = None;
        let (needs_res, meta) = {
            let d = cx.types().get(parent);
            (d.needs_resolution(), d.metatype())
        };
        if needs_res && meta != Metatype::Ptr {
            let o = op.ok_or_else(|| CoreError::low("Implied field without a reading op"))?;
            let slot = cx.op(o).get_slot(vn).map_or(-1, |s| s as i32);
            if let Some(res) = cx.get_union_field(parent, o, slot) {
                if res.field_num() >= 0 {
                    if meta == Metatype::Struct && res.field_num() == 0 {
                        field = field_of(cx.types(), parent, 0);
                    } else if meta == Metatype::Union {
                        field = field_of(cx.types(), parent, res.field_num() as usize);
                    }
                }
            }
        }
        let def_op = cx.vn(vn).def().ok_or_else(|| CoreError::low("Implied field has no defining op"))?;
        let Some(field) = field else {
            // Just push original op
            return self.push_op_code(cx, def_op, op);
        };
        self.push_op(cx, &OBJECT_MEMBER, op)?;
        self.push_op_code(cx, def_op, op)?;
        let (oref, pref) = (Self::op_ref(cx, op), Self::type_ref(cx, parent));
        self.push_atom(cx, Atom::with_field(&field.name, AtomType::FieldToken, SyntaxHighlight::NoColor, pref, field.ident, oref))
    }
}
