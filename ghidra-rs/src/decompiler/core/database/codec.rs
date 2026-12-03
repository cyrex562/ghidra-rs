//! Marshalling of the symbol table: the `encode`/`decode` halves of `database.cc`.
//!
//! The stream layout is the C++ one: a `<db>` element with `<property_changepoint>` children and
//! one `<scope>` per global scope, in post order, each with a `<rangelist>` and a `<symbollist>`
//! of `<mapsym>` elements (a symbol element followed by its storage entries).
//!
//! The one thing this layer cannot marshal is the body of a function: a function symbol that has
//! its `Funcdata` encodes through the [`FunctionEncoder`] the caller supplies, and decoding a
//! `<function>` element (as opposed to a `<functionshell>`) is an error until the function layer
//! (D13) decodes it.

use crate::decompiler::core::address::{Address, Range, RangeList, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::{
    decode_integer_format, encode_integer_format, DecodeContext, EncodeContext, Metatype,
    PrototypeCodec, TypeFactory,
};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_ADDRTIED, ATTRIB_CAT, ATTRIB_CONTENT, ATTRIB_FIELD, ATTRIB_FORMAT, ATTRIB_HIDDENRETPARM,
    ATTRIB_ID, ATTRIB_INDEX, ATTRIB_LABEL, ATTRIB_MERGE, ATTRIB_NAME,
    ATTRIB_NAMELOCK, ATTRIB_READONLY, ATTRIB_THISPTR, ATTRIB_TYPE, ATTRIB_TYPELOCK, ATTRIB_VAL,
    ATTRIB_VOLATILE, ELEM_COLLISION, ELEM_DB, ELEM_EQUATESYMBOL, ELEM_EXTERNREFSYMBOL,
    ELEM_FACETSYMBOL, ELEM_FUNCTION, ELEM_FUNCTIONSHELL, ELEM_HASH, ELEM_HOLE, ELEM_LABELSYM,
    ELEM_MAPSYM, ELEM_PARENT, ELEM_PROPERTY_CHANGEPOINT, ELEM_RANGEEQUALSSYMBOLS, ELEM_RANGELIST,
    ELEM_SCOPE, ELEM_SYMBOL, ELEM_SYMBOLLIST, ELEM_VAL, ELEM_VALUE,
};

use super::db::Database;
use super::ids::{FuncId, ScopeId, SymbolId, ATTRIB_INDIRECTSTORAGE, ATTRIB_SCOPEIDBYNAME};
use super::scope::Scope;
use super::symbol::{category, dispflags, Symbol, SymbolKind, SYMBOL_ID_BASE};
use super::symbol_entry::{EntryKind, SymbolEntry};

/// Marshals the body of a function symbol that owns its function (`Funcdata::encode`).
///
/// Whoever owns the functions implements this; [`NoFunctions`] is the encoder of a symbol table
/// where no function symbol has a function yet.
pub trait FunctionEncoder {
    /// Encode the function `function`, whose symbol has the id `symbol_id`, as a `<function>`
    /// element (`Funcdata::encode(encoder, symbolId, false)`).
    fn encode_function(
        &self,
        function: FuncId,
        symbol_id: u64,
        encoder: &mut dyn Encoder,
    ) -> CoreResult<()>;
}

/// The [`FunctionEncoder`] of a symbol table without functions: finding one to encode is an
/// error.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFunctions;

impl FunctionEncoder for NoFunctions {
    fn encode_function(&self, _: FuncId, _: u64, _: &mut dyn Encoder) -> CoreResult<()> {
        Err(CoreError::low("A function symbol has a function but no function encoder was given"))
    }
}

/// What encoding a symbol table needs from its surroundings.
pub struct DbEncodeContext<'a, P: PrototypeCodec + ?Sized> {
    /// The address spaces.
    pub spaces: &'a AddrSpaceManager,
    /// The data-types symbols refer to.
    pub types: &'a TypeFactory,
    /// Marshals the prototypes of code data-types.
    pub protos: &'a P,
    /// Marshals function bodies.
    pub functions: &'a dyn FunctionEncoder,
}

/// What decoding a symbol table needs from its surroundings.
pub struct DbDecodeContext<'a, P: PrototypeCodec + ?Sized> {
    /// The address spaces; mutable because decoding a join address may create join records.
    pub spaces: &'a mut AddrSpaceManager,
    /// Resolves register names in marshalled addresses.
    pub regs: &'a dyn RegisterLookup,
    /// The data-types symbols refer to; new ones may be created.
    pub types: &'a mut TypeFactory,
    /// Unmarshals the prototypes of code data-types.
    pub protos: &'a mut P,
}

impl<P: PrototypeCodec + ?Sized> DbDecodeContext<'_, P> {
    /// The context the data-type decoder wants.
    fn type_ctx(&mut self) -> (&mut TypeFactory, DecodeContext<'_, P>) {
        (
            &mut *self.types,
            DecodeContext { spaces: &mut *self.spaces, regs: self.regs, protos: &mut *self.protos },
        )
    }
}

/// The attributes of a symbol that every symbol element carries (`decodeHeader`).
struct Header {
    name: String,
    display_name: String,
    category: i16,
    symbol_id: u64,
    flags: u32,
    dispflags: u32,
    catindex: u16,
}

fn decode_header(decoder: &dyn Decoder) -> CoreResult<Header> {
    let mut h = Header {
        name: String::new(),
        display_name: String::new(),
        category: category::NO_CATEGORY,
        symbol_id: 0,
        flags: 0,
        dispflags: 0,
        catindex: 0,
    };
    loop {
        let attrib = decoder.get_next_attribute_id()?;
        if attrib == 0 {
            break;
        }
        if attrib == ATTRIB_CAT.id {
            h.category = decoder.read_signed_integer()? as i16;
        } else if attrib == ATTRIB_FORMAT.id {
            h.dispflags |= encode_integer_format(&decoder.read_string()?)?;
        } else if attrib == ATTRIB_HIDDENRETPARM.id {
            if decoder.read_bool()? {
                h.flags |= vf::HIDDENRETPARM;
            }
        } else if attrib == ATTRIB_ID.id {
            h.symbol_id = decoder.read_unsigned_integer()?;
            if (h.symbol_id >> 56) == (SYMBOL_ID_BASE >> 56) {
                h.symbol_id = 0; // Don't keep old internal id's
            }
        } else if attrib == ATTRIB_INDIRECTSTORAGE.id {
            if decoder.read_bool()? {
                h.flags |= vf::INDIRECTSTORAGE;
            }
        } else if attrib == ATTRIB_MERGE.id {
            if !decoder.read_bool()? {
                h.dispflags |= dispflags::ISOLATE;
                h.flags |= vf::TYPELOCK;
            }
        } else if attrib == ATTRIB_NAME.id {
            h.name = decoder.read_string()?;
        } else if attrib == ATTRIB_NAMELOCK.id {
            if decoder.read_bool()? {
                h.flags |= vf::NAMELOCK;
            }
        } else if attrib == ATTRIB_READONLY.id {
            if decoder.read_bool()? {
                h.flags |= vf::READONLY;
            }
        } else if attrib == ATTRIB_TYPELOCK.id {
            if decoder.read_bool()? {
                h.flags |= vf::TYPELOCK;
            }
        } else if attrib == ATTRIB_THISPTR.id {
            if decoder.read_bool()? {
                h.dispflags |= dispflags::IS_THIS_PTR;
            }
        } else if attrib == ATTRIB_VOLATILE.id {
            if decoder.read_bool()? {
                h.flags |= vf::VOLATIL;
            }
        } else if attrib == ATTRIB_LABEL.id {
            h.display_name = decoder.read_string()?;
        }
    }
    if h.category == category::FUNCTION_PARAMETER {
        h.catindex = decoder.read_unsigned_integer_with_id(ATTRIB_INDEX)? as u16;
    }
    if h.display_name.is_empty() {
        h.display_name = h.name.clone();
    }
    Ok(h)
}

impl Header {
    /// A symbol with these properties and data-type, in a scope.
    fn into_symbol(self, scope: ScopeId, type_id: crate::decompiler::core::types::TypeId) -> Symbol {
        let mut s = Symbol::new(scope, &self.name, type_id);
        s.display_name = self.display_name;
        s.category = self.category;
        s.symbol_id = self.symbol_id;
        s.flags = self.flags;
        s.dispflags = self.dispflags;
        s.catindex = self.catindex;
        s
    }
}

impl Database {
    // ---- encode -------------------------------------------------------------------------

    /// Encode the basic properties of a symbol as attributes of the open element
    /// (`Symbol::encodeHeader`).
    fn encode_symbol_header(&self, s: &Symbol, encoder: &mut dyn Encoder) -> CoreResult<()> {
        encoder.write_string(ATTRIB_NAME, &s.name)?;
        encoder.write_unsigned_integer(ATTRIB_ID, s.symbol_id)?;
        if s.flags & vf::NAMELOCK != 0 {
            encoder.write_bool(ATTRIB_NAMELOCK, true)?;
        }
        if s.flags & vf::TYPELOCK != 0 {
            encoder.write_bool(ATTRIB_TYPELOCK, true)?;
        }
        if s.flags & vf::READONLY != 0 {
            encoder.write_bool(ATTRIB_READONLY, true)?;
        }
        if s.flags & vf::VOLATIL != 0 {
            encoder.write_bool(ATTRIB_VOLATILE, true)?;
        }
        if s.flags & vf::INDIRECTSTORAGE != 0 {
            encoder.write_bool(ATTRIB_INDIRECTSTORAGE, true)?;
        }
        if s.flags & vf::HIDDENRETPARM != 0 {
            encoder.write_bool(ATTRIB_HIDDENRETPARM, true)?;
        }
        if s.dispflags & dispflags::ISOLATE != 0 {
            encoder.write_bool(ATTRIB_MERGE, false)?;
        }
        if s.dispflags & dispflags::IS_THIS_PTR != 0 {
            encoder.write_bool(ATTRIB_THISPTR, true)?;
        }
        let format = s.display_format();
        if format != 0 {
            encoder.write_string(ATTRIB_FORMAT, decode_integer_format(format)?)?;
        }
        encoder.write_signed_integer(ATTRIB_CAT, s.category as i64)?;
        if s.category >= 0 {
            encoder.write_unsigned_integer(ATTRIB_INDEX, s.catindex as u64)?;
        }
        Ok(())
    }

    /// Encode a symbol as the element of its kind (`Symbol::encode` and the overrides).
    pub fn encode_symbol<P: PrototypeCodec + ?Sized>(
        &self,
        sym: SymbolId,
        encoder: &mut dyn Encoder,
        ctx: &DbEncodeContext<'_, P>,
    ) -> CoreResult<()> {
        let s = &self.symbols[sym];
        let tctx = EncodeContext { spaces: ctx.spaces, protos: ctx.protos };
        match &s.kind {
            SymbolKind::Plain => {
                encoder.open_element(ELEM_SYMBOL)?;
                self.encode_symbol_header(s, encoder)?;
                ctx.types.encode_ref(s.type_id, encoder, &tctx)?;
                encoder.close_element(ELEM_SYMBOL)?;
            }
            SymbolKind::Function { function: Some(f), .. } => {
                ctx.functions.encode_function(*f, s.symbol_id, encoder)?;
            }
            SymbolKind::Function { function: None, .. } => {
                encoder.open_element(ELEM_FUNCTIONSHELL)?;
                encoder.write_string(ATTRIB_NAME, &s.name)?;
                if s.symbol_id != 0 {
                    encoder.write_unsigned_integer(ATTRIB_ID, s.symbol_id)?;
                }
                encoder.close_element(ELEM_FUNCTIONSHELL)?;
            }
            SymbolKind::Equate { value } => {
                encoder.open_element(ELEM_EQUATESYMBOL)?;
                self.encode_symbol_header(s, encoder)?;
                encoder.open_element(ELEM_VALUE)?;
                encoder.write_unsigned_integer(ATTRIB_CONTENT, *value)?;
                encoder.close_element(ELEM_VALUE)?;
                encoder.close_element(ELEM_EQUATESYMBOL)?;
            }
            SymbolKind::UnionFacet { field_num, .. } => {
                encoder.open_element(ELEM_FACETSYMBOL)?;
                self.encode_symbol_header(s, encoder)?;
                encoder.write_signed_integer(ATTRIB_FIELD, *field_num as i64)?;
                // C++ writes `true` here whatever `addrBased` is
                encoder.write_bool(ATTRIB_ADDRTIED, true)?;
                ctx.types.encode_ref(s.type_id, encoder, &tctx)?;
                encoder.close_element(ELEM_FACETSYMBOL)?;
            }
            SymbolKind::Label => {
                encoder.open_element(ELEM_LABELSYM)?;
                self.encode_symbol_header(s, encoder)?; // We never set category
                encoder.close_element(ELEM_LABELSYM)?;
            }
            SymbolKind::ExternRef { ref_addr } => {
                encoder.open_element(ELEM_EXTERNREFSYMBOL)?;
                encoder.write_string(ATTRIB_NAME, &s.name)?;
                ref_addr.encode(encoder, ctx.spaces)?;
                encoder.close_element(ELEM_EXTERNREFSYMBOL)?;
            }
        }
        Ok(())
    }

    /// Encode the elements internal to a `<mapsym>` for one storage entry: the address, or the
    /// `<hash>` of a dynamic entry, and the use limit (`MapEntry::encode`, `DynamicEntry::encode`).
    /// A piece of a join is not saved. An entry with conflicts is saved as an incomplete dynamic
    /// entry, with a hash of zero (`MapEntryConflict::encode`).
    pub fn encode_entry(
        &self,
        entry: &SymbolEntry,
        encoder: &mut dyn Encoder,
        spaces: &AddrSpaceManager,
    ) -> CoreResult<()> {
        if entry.is_piece() {
            return Ok(()); // Don't save a piece
        }
        match entry.kind() {
            EntryKind::Map => entry.addr.encode(encoder, spaces)?,
            EntryKind::Conflict | EntryKind::Dynamic => {
                encoder.open_element(ELEM_HASH)?;
                let hash = if entry.is_conflict() { 0 } else { entry.hash };
                encoder.write_unsigned_integer(ATTRIB_VAL, hash)?;
                encoder.close_element(ELEM_HASH)?;
            }
        }
        entry.uselimit.encode(encoder, spaces)
    }

    /// Encode one scope as a `<scope>` element (`ScopeInternal::encode`).
    pub fn encode_scope<P: PrototypeCodec + ?Sized>(
        &self,
        scope: ScopeId,
        encoder: &mut dyn Encoder,
        ctx: &DbEncodeContext<'_, P>,
    ) -> CoreResult<()> {
        let sc = &self.scopes[scope];
        encoder.open_element(ELEM_SCOPE)?;
        encoder.write_string(ATTRIB_NAME, &sc.name)?;
        encoder.write_unsigned_integer(ATTRIB_ID, sc.unique_id)?;
        if let Some(par) = sc.parent {
            encoder.open_element(ELEM_PARENT)?;
            encoder.write_unsigned_integer(ATTRIB_ID, self.scopes[par].unique_id)?;
            encoder.close_element(ELEM_PARENT)?;
        }
        sc.rangetree.encode(encoder, ctx.spaces)?;
        if !sc.nametree.is_empty() {
            encoder.open_element(ELEM_SYMBOLLIST)?;
            for &sym in sc.nametree.values() {
                let s = &self.symbols[sym];
                if s.category == category::UNION_FACET {
                    continue; // Don't save override
                }
                encoder.open_element(ELEM_MAPSYM)?;
                self.encode_symbol(sym, encoder, ctx)?;
                for &e in &s.mapentry {
                    self.encode_entry(&self.entries[e], encoder, ctx.spaces)?;
                }
                encoder.close_element(ELEM_MAPSYM)?;
            }
            encoder.close_element(ELEM_SYMBOLLIST)?;
        }
        encoder.close_element(ELEM_SCOPE)?;
        Ok(())
    }

    /// Encode a scope, then each of its sub-scopes in id order and recursively, as a sequence
    /// of `<scope>` elements (`encodeRecursive`). `only_global` saves only non-local scopes.
    pub fn encode_recursive<P: PrototypeCodec + ?Sized>(
        &self,
        scope: ScopeId,
        only_global: bool,
        encoder: &mut dyn Encoder,
        ctx: &DbEncodeContext<'_, P>,
    ) -> CoreResult<()> {
        if only_global && !self.scopes[scope].is_global() {
            return Ok(()); // Only save global scopes
        }
        self.encode_scope(scope, encoder, ctx)?;
        for c in self.scopes[scope].children.values().copied().collect::<Vec<_>>() {
            self.encode_recursive(c, only_global, encoder, ctx)?;
        }
        Ok(())
    }

    /// Encode the whole symbol table as one `<db>` element (`Database::encode`): the memory
    /// property change points, then the global scopes.
    pub fn encode<P: PrototypeCodec + ?Sized>(
        &self,
        encoder: &mut dyn Encoder,
        ctx: &DbEncodeContext<'_, P>,
    ) -> CoreResult<()> {
        encoder.open_element(ELEM_DB)?;
        if self.id_by_name_hash {
            encoder.write_bool(ATTRIB_SCOPEIDBYNAME, true)?;
        }
        for (addr, &val) in self.flagbase.iter() {
            encoder.open_element(ELEM_PROPERTY_CHANGEPOINT)?;
            ctx.spaces.encode_attributes(encoder, addr.space, addr.offset, None)?;
            encoder.write_unsigned_integer(ATTRIB_VAL, val as u64)?;
            encoder.close_element(ELEM_PROPERTY_CHANGEPOINT)?;
        }
        if let Some(g) = self.global {
            self.encode_recursive(g, true, encoder, ctx)?; // Save the global scopes
        }
        encoder.close_element(ELEM_DB)?;
        Ok(())
    }

    // ---- decode -------------------------------------------------------------------------

    /// Decode the next element as a symbol to be put in `scope` (`Symbol::decode` and the
    /// overrides, with the constructors `Scope::addMapSym` picks). The caller names the scope the
    /// symbol will *report* (the scope's [`owner_of`](Database::owner_of)).
    ///
    /// # Errors
    /// A malformed element; a `<function>` element, which belongs to the function layer; an
    /// element that is not a symbol.
    pub fn decode_symbol<P: PrototypeCodec + ?Sized>(
        &mut self,
        owner: ScopeId,
        decoder: &dyn Decoder,
        ctx: &mut DbDecodeContext<'_, P>,
    ) -> CoreResult<Symbol> {
        let sub_id = decoder.peek_element()?;
        if sub_id == ELEM_SYMBOL.id {
            let elem = decoder.open_element_with_id(ELEM_SYMBOL)?;
            let h = decode_header(decoder)?;
            let ty = {
                let (types, mut tctx) = ctx.type_ctx();
                types.decode_type(decoder, &mut tctx)?
            };
            let mut s = h.into_symbol(owner, ty);
            s.check_size_type_lock(ctx.types);
            decoder.close_element(elem)?;
            Ok(s)
        } else if sub_id == ELEM_EQUATESYMBOL.id {
            let elem = decoder.open_element_with_id(ELEM_EQUATESYMBOL)?;
            let h = decode_header(decoder)?;
            let sub = decoder.open_element_with_id(ELEM_VALUE)?;
            let value = decoder.read_unsigned_integer_with_id(ATTRIB_CONTENT)?;
            decoder.close_element(sub)?;
            let ty = ctx.types.get_base(1, Metatype::Unknown)?;
            let mut s = h.into_symbol(owner, ty);
            s.kind = SymbolKind::Equate { value };
            decoder.close_element(elem)?;
            Ok(s)
        } else if sub_id == ELEM_FUNCTIONSHELL.id {
            let elem = decoder.open_element_with_id(ELEM_FUNCTIONSHELL)?;
            let mut name = String::new();
            let mut display = String::new();
            let mut symbol_id = 0;
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_NAME.id {
                    name = decoder.read_string()?;
                } else if attrib == ATTRIB_ID.id {
                    symbol_id = decoder.read_unsigned_integer()?;
                } else if attrib == ATTRIB_LABEL.id {
                    display = decoder.read_string()?;
                }
            }
            decoder.close_element(elem)?;
            let mut s = Symbol::function(owner, &name, self.min_funcsymbol_size, ctx.types)?;
            s.symbol_id = symbol_id;
            if !display.is_empty() {
                s.display_name = display;
            }
            Ok(s)
        } else if sub_id == ELEM_FUNCTION.id {
            Err(CoreError::low(
                "Decoding a <function> element belongs to the function layer, which is not ported",
            ))
        } else if sub_id == ELEM_LABELSYM.id {
            let elem = decoder.open_element_with_id(ELEM_LABELSYM)?;
            let h = decode_header(decoder)?;
            decoder.close_element(elem)?;
            let ty = ctx.types.get_base(1, Metatype::Unknown)?;
            let mut s = h.into_symbol(owner, ty);
            s.kind = SymbolKind::Label;
            Ok(s)
        } else if sub_id == ELEM_EXTERNREFSYMBOL.id {
            let elem = decoder.open_element_with_id(ELEM_EXTERNREFSYMBOL)?;
            let mut name = String::new();
            let mut display = String::new();
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_NAME.id {
                    name = decoder.read_string()?; // Unless we see it explicitly, name is empty
                } else if attrib == ATTRIB_LABEL.id {
                    display = decoder.read_string()?;
                }
            }
            let refaddr = Address::decode(decoder, &mut *ctx.spaces, ctx.regs)?;
            decoder.close_element(elem)?;
            let mut s = Symbol::extern_ref(owner, refaddr, &name, ctx.types, ctx.spaces)?;
            if !display.is_empty() {
                s.display_name = display;
            }
            Ok(s)
        } else if sub_id == ELEM_FACETSYMBOL.id {
            let elem = decoder.open_element_with_id(ELEM_FACETSYMBOL)?;
            let h = decode_header(decoder)?;
            let field_num = decoder.read_signed_integer_with_id(ATTRIB_FIELD)? as i32;
            let addr_based = decoder.read_bool_with_id(ATTRIB_ADDRTIED)?;
            let ty = {
                let (types, mut tctx) = ctx.type_ctx();
                types.decode_type(decoder, &mut tctx)?
            };
            decoder.close_element(elem)?;
            let mut test = ty;
            if let Some(p) = ctx.types.get(test).as_pointer() {
                if ctx.types.get(test).metatype() == Metatype::Ptr {
                    test = p.ptrto;
                }
            }
            if ctx.types.get(test).metatype() != Metatype::Union {
                return Err(CoreError::low("<unionfacetsymbol> does not have a union type"));
            }
            if field_num < -1 || field_num >= ctx.types.num_depend(test) as i32 {
                return Err(CoreError::low("<unionfacetsymbol> field attribute is out of bounds"));
            }
            let mut s = h.into_symbol(owner, ty);
            s.kind = SymbolKind::UnionFacet { field_num, addr_based };
            s.check_size_type_lock(ctx.types);
            Ok(s)
        } else {
            Err(CoreError::low("Unknown symbol type"))
        }
    }

    /// Decode the elements internal to a `<mapsym>` for one storage entry of `sym`
    /// (`MapEntry::decode` or `DynamicEntry::decode`, by whether a `<hash>` comes next): an address
    /// or a `<hash>`, then the use limit.
    ///
    /// # Errors
    /// A malformed element, or an address that is invalid.
    pub fn decode_entry<P: PrototypeCodec + ?Sized>(
        &mut self,
        sym: SymbolId,
        decoder: &dyn Decoder,
        ctx: &mut DbDecodeContext<'_, P>,
    ) -> CoreResult<SymbolEntry> {
        let mut entry;
        if decoder.peek_element()? == ELEM_HASH.id {
            entry = SymbolEntry::unplaced_dynamic(sym);
            let elem = decoder.open_element_with_id(ELEM_HASH)?;
            entry.hash = decoder.read_unsigned_integer_with_id(ATTRIB_VAL)?;
            decoder.close_element(elem)?;
        } else {
            entry = SymbolEntry::unplaced(sym);
            entry.addr = Address::decode(decoder, &mut *ctx.spaces, ctx.regs)?;
            if entry.addr.is_invalid() {
                return Err(CoreError::low("Invalid address decoding MapEntry"));
            }
        }
        entry.uselimit.decode(decoder, ctx.spaces, ctx.regs)?;
        Ok(entry)
    }

    /// Decode a `<mapsym>`: a symbol followed by its storage entries, integrated into the scope
    /// (`Scope::addMapSym`). Returns `None` if the symbol had an invalid mapping and was thrown
    /// out (with a warning).
    ///
    /// # Errors
    /// A malformed element, or a symbol that cannot be added.
    pub fn add_map_sym<P: PrototypeCodec + ?Sized>(
        &mut self,
        scope: ScopeId,
        decoder: &dyn Decoder,
        ctx: &mut DbDecodeContext<'_, P>,
    ) -> CoreResult<Option<SymbolId>> {
        let elem = decoder.open_element_with_id(ELEM_MAPSYM)?;
        let owner = self.owner_of(scope);
        let sym = self.decode_symbol(owner, decoder, ctx)?;
        let sid = self.add_symbol_internal(scope, sym, ctx.types)?;
        let mut failed = false;
        while decoder.peek_element()? != 0 {
            let integrated = match self.decode_entry(sid, decoder, ctx) {
                Ok(entry) if entry.is_dynamic() => self.add_dynamic(scope, entry, ctx.types),
                Ok(entry) => self.add_map(scope, entry, ctx.spaces, ctx.types),
                Err(e) => Err(e),
            };
            if integrated.is_err() {
                failed = true;
                break;
            }
        }
        if failed {
            let msg = format!("Throwing out symbol with invalid mapping: {}", self.symbols[sid].name);
            self.warnings.push(msg);
            self.remove_symbol(scope, sid);
            decoder.close_element_skipping(elem)?;
            return Ok(None);
        }
        decoder.close_element(elem)?;
        Ok(Some(sid))
    }

    /// Decode a `<hole>`: boolean properties of a memory range that belong to the database, not
    /// to the scope (`ScopeInternal::decodeHole`).
    fn decode_hole<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        ctx: &mut DbDecodeContext<'_, P>,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_HOLE)?;
        let mut flags = 0;
        let range = Range::decode_from_attributes(decoder, ctx.spaces, ctx.regs)?;
        decoder.rewind_attributes();
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_READONLY.id && decoder.read_bool()? {
                flags |= vf::READONLY;
            } else if attrib == ATTRIB_VOLATILE.id && decoder.read_bool()? {
                flags |= vf::VOLATIL;
            }
        }
        if flags != 0 {
            self.set_property_range(flags, &range, ctx.spaces);
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// Decode a `<collision>`: a named symbol with no storage or data-type information, which
    /// makes the name occupied (`ScopeInternal::decodeCollision`). It becomes an unmapped
    /// symbol of type `int1`.
    fn decode_collision<P: PrototypeCodec + ?Sized>(
        &mut self,
        scope: ScopeId,
        decoder: &dyn Decoder,
        ctx: &mut DbDecodeContext<'_, P>,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_COLLISION)?;
        let nm = decoder.read_string_with_id(ATTRIB_NAME)?;
        decoder.close_element(elem)?;
        if self.find_by_name(scope, &nm).is_empty() {
            let ct = ctx.types.get_base(1, Metatype::Int)?;
            self.add_symbol(scope, &nm, ct, ctx.types)?;
        }
        Ok(())
    }

    /// Decode the content of a `<scope>` element, after its attributes, into a scope that
    /// already exists (`ScopeInternal::decode`).
    ///
    /// A `<scope>` with no symbols has no `<symbollist>`; C++ then fails to decode what it
    /// encoded, this reads it as an empty scope.
    pub fn decode_scope_contents<P: PrototypeCodec + ?Sized>(
        &mut self,
        scope: ScopeId,
        decoder: &dyn Decoder,
        ctx: &mut DbDecodeContext<'_, P>,
    ) -> CoreResult<()> {
        let mut rangeequalssymbols = false;
        let mut sub = decoder.peek_element()?;
        if sub == ELEM_PARENT.id {
            let e = decoder.open_element()?; // Skip <parent> tag processed elsewhere
            decoder.close_element_skipping(e)?;
            sub = decoder.peek_element()?;
        }
        if sub == ELEM_RANGELIST.id {
            let mut newrangetree = RangeList::new();
            newrangetree.decode(decoder, ctx.spaces, ctx.regs)?;
            self.set_range(scope, &newrangetree);
        } else if sub == ELEM_RANGEEQUALSSYMBOLS.id {
            let e = decoder.open_element()?;
            decoder.close_element(e)?;
            rangeequalssymbols = true;
        }
        if decoder.peek_element()? == ELEM_SYMBOLLIST.id {
            let list = decoder.open_element()?;
            loop {
                let sym_id = decoder.peek_element()?;
                if sym_id == 0 {
                    break;
                }
                if sym_id == ELEM_MAPSYM.id {
                    let Some(sym) = self.add_map_sym(scope, decoder, ctx)? else { continue };
                    if rangeequalssymbols {
                        let e = &self.entries[self.first_whole_map(sym)?];
                        if !e.is_dynamic() {
                            let (space, first, last) = (e.addr.space, e.first(), e.last());
                            self.add_range(scope, space, first, last);
                        }
                    }
                    let props = self.symbols[sym].flags & (vf::READONLY | vf::VOLATIL);
                    if props != 0 {
                        let e = &self.entries[self.first_whole_map(sym)?];
                        if !e.is_dynamic() {
                            let rng = Range::new(e.addr.space, e.first(), e.last());
                            self.set_property_range(props, &rng, ctx.spaces);
                        }
                    }
                } else if sym_id == ELEM_HOLE.id {
                    self.decode_hole(decoder, ctx)?;
                } else if sym_id == ELEM_COLLISION.id {
                    self.decode_collision(scope, decoder, ctx)?;
                } else {
                    return Err(CoreError::low("Unknown symbollist tag"));
                }
            }
            decoder.close_element(list)?;
        }
        self.category_sanity(scope);
        Ok(())
    }

    /// Decode a `<parent>` element for the scope id of the parent namespace, and find that scope
    /// (`parseParentTag`).
    fn parse_parent_tag(&self, decoder: &dyn Decoder) -> CoreResult<ScopeId> {
        let elem = decoder.open_element_with_id(ELEM_PARENT)?;
        let id = decoder.read_unsigned_integer_with_id(ATTRIB_ID)?;
        let res = self
            .resolve_scope_id(id)
            .ok_or_else(|| CoreError::low("Could not find scope matching id"))?;
        decoder.close_element(elem)?;
        Ok(res)
    }

    /// Decode a `<db>` element, recovering scopes and symbols (`Database::decode`). The global
    /// scope must already exist.
    ///
    /// # Errors
    /// A malformed element, or a scope whose parent is unknown.
    pub fn decode<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        ctx: &mut DbDecodeContext<'_, P>,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_DB)?;
        self.id_by_name_hash = false; // Default
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_SCOPEIDBYNAME.id {
                self.id_by_name_hash = decoder.read_bool()?;
            }
        }
        while decoder.peek_element()? == ELEM_PROPERTY_CHANGEPOINT.id {
            let sub = decoder.open_element()?;
            let val = decoder.read_unsigned_integer_with_id(ATTRIB_VAL)? as u32;
            let vdata = VarnodeData::decode_from_attributes(decoder, ctx.spaces, ctx.regs)?;
            decoder.close_element(sub)?;
            *self.flagbase.split(&vdata.addr()) = val;
        }
        while decoder.peek_element()? == ELEM_SCOPE.id {
            let sub = decoder.open_element()?;
            let mut name = String::new(); // Name of global scope by default
            let mut display_name = String::new();
            let mut id = 0u64; // Id of global scope by default
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_NAME.id {
                    name = decoder.read_string()?;
                } else if attrib == ATTRIB_ID.id {
                    id = decoder.read_unsigned_integer()?;
                } else if attrib == ATTRIB_LABEL.id {
                    display_name = decoder.read_string()?;
                }
            }
            let parent = if decoder.peek_element()? == ELEM_PARENT.id {
                Some(self.parse_parent_tag(decoder)?)
            } else {
                None
            };
            let new_scope = self.find_create_scope(id, &name, parent)?;
            if !display_name.is_empty() {
                self.set_scope_display_name(new_scope, &display_name);
            }
            self.decode_scope_contents(new_scope, decoder, ctx)?;
            decoder.close_element(sub)?;
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// Register and fill out a single, empty scope from a `<scope>` element, or from another
    /// element that wraps one as its first child (`decodeScope`). This allows the database to be
    /// built incrementally from several streams.
    pub fn decode_scope<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        new_scope: Scope,
        ctx: &mut DbDecodeContext<'_, P>,
    ) -> CoreResult<ScopeId> {
        let mut new_scope = new_scope;
        let elem = decoder.open_element()?;
        let id;
        if elem == ELEM_SCOPE.id {
            let parent = self.parse_parent_tag(decoder)?;
            id = self.attach_scope(new_scope, Some(parent))?;
            self.decode_scope_contents(id, decoder, ctx)?;
        } else {
            // `decodeWrappingAttributes` has nothing to read for an in-memory scope
            if matches!(new_scope.backing, super::scope::ScopeBacking::Local(_)) {
                super::local_scope::decode_local_wrapping(&mut new_scope, decoder, ctx.spaces)?;
            }
            let sub = decoder.open_element_with_id(ELEM_SCOPE)?;
            let parent = self.parse_parent_tag(decoder)?;
            id = self.attach_scope(new_scope, Some(parent))?;
            self.decode_scope_contents(id, decoder, ctx)?;
            decoder.close_element(sub)?;
        }
        decoder.close_element(elem)?;
        if self.local_scope(id).is_some() {
            self.collect_name_recs(id, ctx.types)?; // `ScopeLocal::decode`
        }
        Ok(id)
    }

    /// Decode a namespace path and make sure each namespace in it exists (`decodeScopePath`).
    ///
    /// # Errors
    /// A malformed element, or a path entry with no id.
    pub fn decode_scope_path(&mut self, decoder: &dyn Decoder) -> CoreResult<ScopeId> {
        let mut curscope = self.global.ok_or_else(|| CoreError::low("There is no global scope"))?;
        let elem = decoder.open_element_with_id(ELEM_PARENT)?;
        let sub = decoder.open_element()?;
        decoder.close_element_skipping(sub)?; // Skip element describing the root scope
        while decoder.peek_element()? == ELEM_VAL.id {
            let sub = decoder.open_element()?;
            let mut display_name = String::new();
            let mut scope_id = 0u64;
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_ID.id {
                    scope_id = decoder.read_unsigned_integer()?;
                } else if attrib == ATTRIB_LABEL.id {
                    display_name = decoder.read_string()?;
                }
            }
            let name = decoder.read_string_with_id(ATTRIB_CONTENT)?;
            if scope_id == 0 {
                return Err(CoreError::low("Missing name and id in scope"));
            }
            curscope = self.find_create_scope(scope_id, &name, Some(curscope))?;
            if !display_name.is_empty() {
                self.set_scope_display_name(curscope, &display_name);
            }
            decoder.close_element(sub)?;
        }
        decoder.close_element(elem)?;
        Ok(curscope)
    }
}
