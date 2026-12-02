//! `ProtoStore`, `ProtoStoreInternal` and `ProtoStoreSymbol` (`fspec.hh/.cc`): the collection of
//! parameter descriptions that make up a function prototype.
//!
//! The C++ base class has two implementers, so the store is an enum. An *internal* store keeps
//! its parameters itself; a *symbol* store keeps only the return value and finds the input
//! parameters as the `FUNCTION_PARAMETER` category of a function scope in the symbol table.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{category, Database, ScopeId, SymbolId, ATTRIB_INDIRECTSTORAGE};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::types::{DecodeContext, EncodeContext, PrototypeCodec, TypeFactory, TypeId};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_FIRST, ATTRIB_HIDDENRETPARM, ATTRIB_NAME, ATTRIB_NAMELOCK, ATTRIB_THISPTR, ATTRIB_TYPELOCK, ELEM_INTERNALLIST,
    ELEM_PARAM, ELEM_RETPARAM,
};

use super::pieces::{piece_flags, ParameterPieces, PrototypePieces};
use super::proto_env::{ProtoEnv, ProtoEnvMut, StoreEnv};
use super::proto_model::ModelId;
use super::proto_param::{ParameterBasic, ParameterSymbol, ProtoParameter, ProtoParameterMut};

/// The data-type of a piece, which must have been assigned.
fn piece_type(pieces: &ParameterPieces) -> CoreResult<TypeId> {
    pieces.ty.ok_or_else(|| CoreError::low("Parameter has no data-type"))
}

/// Parameter descriptions without backing symbols (`ProtoStoreInternal`): stored internally to
/// the object and not mirrored by a symbol table.
#[derive(Clone, Debug)]
pub struct ProtoStoreInternal {
    voidtype: TypeId,
    inparam: Vec<Option<ParameterBasic>>,
    outparam: ParameterBasic,
}

impl ProtoStoreInternal {
    /// A store with no inputs and a `void` return value; `vt` is the `void` data-type
    /// (`ProtoStoreInternal(vt)`).
    pub fn new(vt: TypeId) -> ProtoStoreInternal {
        ProtoStoreInternal { voidtype: vt, inparam: Vec::new(), outparam: ParameterBasic::new("", Address::invalid(), vt, 0) }
    }

    fn set_input(&mut self, i: usize, nm: &str, pieces: &ParameterPieces) -> CoreResult<()> {
        let ty = piece_type(pieces)?;
        while self.inparam.len() <= i {
            self.inparam.push(None);
        }
        self.inparam[i] = Some(ParameterBasic::new(nm, pieces.addr, ty, pieces.flags));
        Ok(())
    }

    fn clear_input(&mut self, i: usize) {
        let sz = self.inparam.len();
        if i >= sz {
            return;
        }
        self.inparam[i] = None;
        for j in i + 1..sz {
            // Renumber parameters with index > i
            self.inparam[j - 1] = self.inparam[j].take();
        }
        while matches!(self.inparam.last(), Some(None)) {
            self.inparam.pop();
        }
    }

    fn set_output(&mut self, piece: &ParameterPieces) -> CoreResult<()> {
        self.outparam = ParameterBasic::new("", piece.addr, piece_type(piece)?, piece.flags);
        Ok(())
    }
}

/// Parameter descriptions backed by the symbols of a function scope (`ProtoStoreSymbol`). Input
/// parameters are the symbols of category 0; the return value is stored internally.
#[derive(Clone, Debug)]
pub struct ProtoStoreSymbol {
    scope: ScopeId,
    restricted_usepoint: Address,
    outparam: ParameterBasic,
}

impl ProtoStoreSymbol {
    /// A store backed by the scope `sc`, whose symbols are given the use point `usepoint`
    /// (usually the function entry minus one) when no scope owns their storage
    /// (`ProtoStoreSymbol(sc, usepoint)`). The return value starts as `void`.
    ///
    /// # Errors
    /// The factory cannot build `void`.
    pub fn new(sc: ScopeId, usepoint: Address, types: &mut TypeFactory) -> CoreResult<ProtoStoreSymbol> {
        let void = types.get_type_void()?;
        Ok(ProtoStoreSymbol { scope: sc, restricted_usepoint: usepoint, outparam: ParameterBasic::void(void) })
    }

    /// The scope that backs the input parameters.
    pub fn scope(&self) -> ScopeId {
        self.scope
    }

    fn input_symbol(&self, db: &Database, i: usize) -> Option<SymbolId> {
        db.scope(self.scope).category_symbol(i32::from(category::FUNCTION_PARAMETER), i32::try_from(i).ok()?)
    }

    fn set_input(&mut self, i: usize, nm: &str, pieces: &ParameterPieces, env: &mut StoreEnv<'_>) -> CoreResult<()> {
        let ty = piece_type(pieces)?;
        let tsize = env.types.get(ty).size();
        let mut sym = self.input_symbol(env.db, i);

        let isindirect = pieces.flags & piece_flags::INDIRECTSTORAGE != 0;
        let ishidden = pieces.flags & piece_flags::HIDDENRETPARM != 0;
        let istypelock = pieces.flags & piece_flags::TYPELOCK != 0;
        let isnamelock = pieces.flags & piece_flags::NAMELOCK != 0;
        if let Some(s) = sym {
            let entry = env.db.entry(env.db.first_whole_map(s)?);
            if *entry.addr() != pieces.addr || entry.size() != tsize {
                env.db.remove_symbol(self.scope, s);
                sym = None;
            }
        }
        let Some(sym) = sym else {
            let mut usepoint = Address::invalid();
            if env.db.discover_scope(self.scope, &pieces.addr, tsize, &usepoint).is_none() {
                usepoint = self.restricted_usepoint;
            }
            let eid = env.db.add_symbol_at(self.scope, nm, ty, &pieces.addr, &usepoint, env.spaces, env.types)?;
            let sym = env.db.entry(eid).symbol();
            env.db.set_category(self.scope, sym, category::FUNCTION_PARAMETER, i as u16);
            if isindirect || ishidden || istypelock || isnamelock {
                let mut mirror = 0;
                if isindirect {
                    mirror |= vf::INDIRECTSTORAGE;
                }
                if ishidden {
                    mirror |= vf::HIDDENRETPARM;
                }
                if istypelock {
                    mirror |= vf::TYPELOCK;
                }
                if isnamelock {
                    mirror |= vf::NAMELOCK;
                }
                env.db.set_attribute(sym, mirror, env.types);
            }
            return Ok(());
        };
        let s = env.db.symbol(sym);
        let (cur_indirect, cur_hidden, cur_tlock, cur_nlock) =
            (s.is_indirect_storage(), s.is_hidden_return(), s.is_type_locked(), s.is_name_locked());
        for (cur, want, attr) in [
            (cur_indirect, isindirect, vf::INDIRECTSTORAGE),
            (cur_hidden, ishidden, vf::HIDDENRETPARM),
            (cur_tlock, istypelock, vf::TYPELOCK),
            (cur_nlock, isnamelock, vf::NAMELOCK),
        ] {
            if cur != want {
                if want {
                    env.db.set_attribute(sym, attr, env.types);
                } else {
                    env.db.clear_attribute(sym, attr, env.types);
                }
            }
        }
        let s = env.db.symbol(sym);
        if !nm.is_empty() && nm != s.name() {
            env.db.rename_symbol(self.scope, sym, nm)?;
        }
        if ty != env.db.symbol(sym).type_id() {
            env.db.retype_symbol(self.scope, sym, ty, env.spaces, env.types)?;
        }
        Ok(())
    }

    fn clear_input(&mut self, i: usize, env: &mut StoreEnv<'_>) {
        if let Some(sym) = self.input_symbol(env.db, i) {
            env.db.set_category(self.scope, sym, category::NO_CATEGORY, 0); // Remove it from category list
            env.db.remove_symbol(self.scope, sym); // Remove it altogether
        }
        // Renumber any category 0 symbol with index greater than i
        let sz = env.db.scope(self.scope).category_size(i32::from(category::FUNCTION_PARAMETER));
        for j in i + 1..sz {
            if let Some(sym) = self.input_symbol(env.db, j) {
                env.db.set_category(self.scope, sym, category::FUNCTION_PARAMETER, (j - 1) as u16);
            }
        }
    }
}

/// A collection of parameter descriptions making up a function prototype (`ProtoStore`).
///
/// A unified interface for accessing descriptions of individual parameters. Both input
/// parameters and the return value are described.
#[derive(Clone, Debug)]
pub enum ProtoStore {
    /// Parameters held by the store.
    Internal(ProtoStoreInternal),
    /// Parameters held as symbols of a scope.
    Symbol(ProtoStoreSymbol),
}

impl ProtoStore {
    /// Establish name, data-type and storage of a specific input parameter (`setInput`). This
    /// either allocates a new parameter or replaces the existing one at the input slot `i`; with
    /// a backing symbol table a symbol is created or modified.
    ///
    /// # Errors
    /// The piece has no data-type, or the symbol table refuses the symbol.
    pub fn set_input(&mut self, i: usize, nm: &str, pieces: &ParameterPieces, env: &mut StoreEnv<'_>) -> CoreResult<()> {
        match self {
            ProtoStore::Internal(s) => s.set_input(i, nm, pieces),
            ProtoStore::Symbol(s) => s.set_input(i, nm, pieces, env),
        }
    }

    /// Clear the input parameter at slot `i`, shifting the following parameters to fill its spot
    /// (`clearInput`). A backing symbol is removed from the symbol table.
    pub fn clear_input(&mut self, i: usize, env: &mut StoreEnv<'_>) {
        match self {
            ProtoStore::Internal(s) => s.clear_input(i),
            ProtoStore::Symbol(s) => s.clear_input(i, env),
        }
    }

    /// Clear all input parameters, and any backing symbols (`clearAllInputs`).
    pub fn clear_all_inputs(&mut self, env: &mut StoreEnv<'_>) {
        match self {
            ProtoStore::Internal(s) => s.inparam.clear(),
            ProtoStore::Symbol(s) => env.db.clear_category(s.scope, i32::from(category::FUNCTION_PARAMETER)),
        }
    }

    /// The number of input parameters (`getNumInputs`).
    pub fn num_inputs(&self, db: &Database) -> usize {
        match self {
            ProtoStore::Internal(s) => s.inparam.len(),
            ProtoStore::Symbol(s) => db.scope(s.scope).category_size(i32::from(category::FUNCTION_PARAMETER)),
        }
    }

    /// The `i`-th input parameter, `None` if there is none (`getInput`).
    pub fn input<'a>(&'a self, i: usize, db: &Database) -> Option<ProtoParameter<'a>> {
        match self {
            ProtoStore::Internal(s) => s.inparam.get(i)?.as_ref().map(ProtoParameter::Basic),
            ProtoStore::Symbol(s) => s.input_symbol(db, i).map(|sym| ProtoParameter::Symbol(ParameterSymbol::new(sym))),
        }
    }

    /// The `i`-th input parameter for changing, `None` if there is none.
    pub fn input_mut<'a>(&'a mut self, i: usize, db: &Database) -> Option<ProtoParameterMut<'a>> {
        match self {
            ProtoStore::Internal(s) => s.inparam.get_mut(i)?.as_mut().map(ProtoParameterMut::Basic),
            ProtoStore::Symbol(s) => s.input_symbol(db, i).map(|sym| ProtoParameterMut::Symbol(ParameterSymbol::new(sym))),
        }
    }

    /// Establish the data-type and storage of the return value (`setOutput`). A `void` return
    /// value is an invalid address with a `void` data-type.
    ///
    /// # Errors
    /// The piece has no data-type.
    pub fn set_output(&mut self, piece: &ParameterPieces) -> CoreResult<()> {
        match self {
            ProtoStore::Internal(s) => s.set_output(piece),
            ProtoStore::Symbol(s) => {
                s.outparam = ParameterBasic::new("", piece.addr, piece_type(piece)?, piece.flags);
                Ok(())
            }
        }
    }

    /// Clear the return value to `void` (`clearOutput`).
    ///
    /// # Errors
    /// The factory cannot build `void`.
    pub fn clear_output(&mut self, env: &mut StoreEnv<'_>) -> CoreResult<()> {
        match self {
            ProtoStore::Internal(s) => {
                s.outparam = ParameterBasic::void(s.voidtype);
                Ok(())
            }
            ProtoStore::Symbol(s) => {
                let void = env.types.get_type_void()?;
                s.outparam = ParameterBasic::new("", Address::invalid(), void, 0);
                Ok(())
            }
        }
    }

    /// The return value description (`getOutput`).
    pub fn output(&self) -> &ParameterBasic {
        match self {
            ProtoStore::Internal(s) => &s.outparam,
            ProtoStore::Symbol(s) => &s.outparam,
        }
    }

    /// The return value description, for changing.
    pub fn output_mut(&mut self) -> &mut ParameterBasic {
        match self {
            ProtoStore::Internal(s) => &mut s.outparam,
            ProtoStore::Symbol(s) => &mut s.outparam,
        }
    }

    /// Encode the parameters that are not backed by symbols (`encode`): an `<internallist>` for an
    /// internal store, nothing for a symbol store, whose symbols are stored with the scope.
    ///
    /// # Errors
    /// An encoder failure, or a hole among the input parameters.
    pub fn encode<P: PrototypeCodec + ?Sized>(
        &self,
        encoder: &mut dyn Encoder,
        env: &ProtoEnv<'_, '_>,
        protos: &P,
    ) -> CoreResult<()> {
        let ProtoStore::Internal(s) = self else { return Ok(()) };
        let spaces = env.arch.spaces();
        let ctx = EncodeContext { spaces, protos };
        encoder.open_element(ELEM_INTERNALLIST)?;
        encoder.open_element(ELEM_RETPARAM)?;
        if s.outparam.is_type_locked() {
            encoder.write_bool(ATTRIB_TYPELOCK, true)?;
        }
        s.outparam.address().encode(encoder, spaces)?;
        env.types.encode_ref(s.outparam.ty(), encoder, &ctx)?;
        encoder.close_element(ELEM_RETPARAM)?;

        for param in &s.inparam {
            let param = param.as_ref().ok_or_else(|| CoreError::low("Missing input parameter in prototype"))?;
            encoder.open_element(ELEM_PARAM)?;
            if !param.name().is_empty() {
                encoder.write_string(ATTRIB_NAME, param.name())?;
            }
            if param.is_type_locked() {
                encoder.write_bool(ATTRIB_TYPELOCK, true)?;
            }
            if param.is_name_locked() {
                encoder.write_bool(ATTRIB_NAMELOCK, true)?;
            }
            if param.is_this_pointer() {
                encoder.write_bool(ATTRIB_THISPTR, true)?;
            }
            if param.is_indirect_storage() {
                encoder.write_bool(ATTRIB_INDIRECTSTORAGE, true)?;
            }
            if param.is_hidden_return() {
                encoder.write_bool(ATTRIB_HIDDENRETPARM, true)?;
            }
            param.address().encode(encoder, spaces)?;
            env.types.encode_ref(param.ty(), encoder, &ctx)?;
            encoder.close_element(ELEM_PARAM)?;
        }
        encoder.close_element(ELEM_INTERNALLIST)?;
        Ok(())
    }

    /// Restore the parameter descriptions from an `<internallist>` element (`decode`). `model`
    /// determines the storage of parameters whose addresses are not given.
    ///
    /// # Errors
    /// A symbol store cannot be decoded ("Do not decode symbol-backed prototype through this
    /// interface"), a malformed element, a data-type that does not resolve, or storage that
    /// cannot be assigned.
    pub fn decode<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        model: ModelId,
        env: &mut ProtoEnvMut<'_, '_>,
        protos: &mut P,
    ) -> CoreResult<()> {
        let ProtoStore::Internal(s) = self else {
            return Err(CoreError::low("Do not decode symbol-backed prototype through this interface"));
        };
        let mut proto = PrototypePieces {
            model: Some(model),
            name: String::new(),
            outtype: s.outparam.ty(),
            intypes: Vec::new(),
            innames: Vec::new(),
            first_var_arg_slot: -1,
        };
        let mut addressesdetermined = true;

        let mut pieces: Vec<ParameterPieces> = Vec::new();
        // Placeholder for the output pieces
        let mut out = ParameterPieces { addr: Address::invalid(), ty: Some(s.outparam.ty()), flags: 0 };
        if s.outparam.is_type_locked() {
            out.flags |= piece_flags::TYPELOCK;
        }
        if s.outparam.is_indirect_storage() {
            out.flags |= piece_flags::INDIRECTSTORAGE;
        }
        if s.outparam.address().is_invalid() {
            addressesdetermined = false;
        }
        pieces.push(out);

        let elem = decoder.open_element_with_id(ELEM_INTERNALLIST)?;
        if decoder.get_next_attribute_id()? == ATTRIB_FIRST.id {
            proto.first_var_arg_slot = decoder.read_signed_integer()? as i32;
        }
        while decoder.peek_element()? != 0 {
            // This is only the input params
            let sub = decoder.open_element()?; // <retparam> or <param>
            if sub == ELEM_RETPARAM.id {
                // `encode` writes the return value here, but it is restored from <returnsym>;
                // C++ reads it as one more input parameter, so its own output does not round trip
                decoder.close_element_skipping(sub)?;
                continue;
            }
            let mut name = String::new();
            let mut flags = 0u32;
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_NAME.id {
                    name = decoder.read_string()?;
                } else if attrib == ATTRIB_TYPELOCK.id {
                    if decoder.read_bool()? {
                        flags |= piece_flags::TYPELOCK;
                    }
                } else if attrib == ATTRIB_NAMELOCK.id {
                    if decoder.read_bool()? {
                        flags |= piece_flags::NAMELOCK;
                    }
                } else if attrib == ATTRIB_THISPTR.id {
                    if decoder.read_bool()? {
                        flags |= piece_flags::ISTHIS;
                    }
                } else if attrib == ATTRIB_INDIRECTSTORAGE.id {
                    if decoder.read_bool()? {
                        flags |= piece_flags::INDIRECTSTORAGE;
                    }
                } else if attrib == ATTRIB_HIDDENRETPARM.id && decoder.read_bool()? {
                    flags |= piece_flags::HIDDENRETPARM;
                }
            }
            if flags & piece_flags::HIDDENRETPARM == 0 {
                proto.innames.push(name);
            }
            let regs = env.arch.program();
            let addr = Address::decode(decoder, env.arch.spaces_mut(), regs)?;
            let mut ctx = DecodeContext { spaces: env.arch.spaces_mut(), regs, protos: &mut *protos };
            let ty = env.types.decode_type(decoder, &mut ctx)?;
            if addr.is_invalid() {
                addressesdetermined = false;
            }
            pieces.push(ParameterPieces { addr, ty: Some(ty), flags });
            decoder.close_element(sub)?;
        }
        decoder.close_element(elem)?;

        if !addressesdetermined {
            // If addresses for parameters are not provided, use the model to derive them from type info
            proto.outtype = piece_type(&pieces[0])?;
            for p in &pieces[1..] {
                proto.intypes.push(piece_type(p)?); // Save off the decoded types
            }
            let mut addr_pieces = Vec::new();
            env.arch.assign_parameter_storage(model, env.types, &proto, &mut addr_pieces, true)?;
            std::mem::swap(&mut addr_pieces, &mut pieces);
            let mut k = 0;
            for p in pieces.iter_mut() {
                if p.flags & piece_flags::HIDDENRETPARM != 0 {
                    continue; // Increment i but not k
                }
                let orig = addr_pieces.get(k).ok_or_else(|| CoreError::low("Parameter count changed during storage assignment"))?;
                p.flags = orig.flags; // Use the original flags
                k += 1;
            }
            if pieces[0].addr.is_invalid() {
                // If could not get valid storage for output, treat as unlocked void
                pieces[0].flags &= !piece_flags::TYPELOCK;
            }
            s.set_output(&pieces[0])?;
            let lock = pieces[0].flags & piece_flags::TYPELOCK != 0;
            s.outparam.set_type_lock(lock, env.types);
        }
        let mut j = 0;
        for i in 1..pieces.len() {
            if pieces[i].flags & piece_flags::HIDDENRETPARM != 0 {
                s.set_input(i - 1, "rethidden", &pieces[i])?;
                // Has output's typelock
                let lock = pieces[0].flags & piece_flags::TYPELOCK != 0;
                if let Some(Some(p)) = s.inparam.get_mut(i - 1) {
                    p.set_type_lock(lock, env.types);
                }
                continue; // increment i but not j
            }
            let name = proto.innames.get(j).ok_or_else(|| CoreError::low("Missing parameter name in prototype"))?;
            s.set_input(i - 1, name, &pieces[i])?;
            if let Some(Some(p)) = s.inparam.get_mut(i - 1) {
                p.set_type_lock(pieces[i].flags & piece_flags::TYPELOCK != 0, env.types);
                p.set_name_lock(pieces[i].flags & piece_flags::NAMELOCK != 0);
            }
            j += 1;
        }
        Ok(())
    }
}
