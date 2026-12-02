//! `ProtoParameter`, `ParameterBasic` and `ParameterSymbol` (`fspec.hh/.cc`): a function
//! parameter viewed as a name, a data-type and a storage address.
//!
//! The C++ base class has two implementers: [`ParameterBasic`], which owns its data, and
//! [`ParameterSymbol`], whose data is a symbol in the symbol table. Both input parameters and
//! return values can be described. See `docs/decompiler-shapes.md` (D10).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{Database, SymbolId};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};

use super::pieces::piece_flags;
use super::proto_env::{ParamEnv, StoreEnv};

/// A stand-alone parameter with no backing symbol (`ParameterBasic`).
///
/// Name, data-type and storage location are stored in the object. This is suitable for return
/// values, function pointer prototypes, or functions that have not been fully analyzed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterBasic {
    name: String,
    addr: Address,
    ty: TypeId,
    flags: u32,
}

impl ParameterBasic {
    /// A parameter from its components (`ParameterBasic(nm, ad, tp, fl)`); `flags` are
    /// [`piece_flags`].
    pub fn new(name: &str, addr: Address, ty: TypeId, flags: u32) -> ParameterBasic {
        ParameterBasic { name: name.to_string(), addr, ty, flags }
    }

    /// A *void* parameter: no name, no storage, no properties (`ParameterBasic(tp)`).
    pub fn void(ty: TypeId) -> ParameterBasic {
        ParameterBasic { name: String::new(), addr: Address::invalid(), ty, flags: 0 }
    }

    /// The name of the parameter, empty for an undefined name or a return value (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The data-type (`getType`).
    pub fn ty(&self) -> TypeId {
        self.ty
    }

    /// The storage address (`getAddress`).
    pub fn address(&self) -> Address {
        self.addr
    }

    /// The lock and other properties, [`piece_flags`].
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// The number of bytes occupied: the size of the data-type (`getSize`).
    pub fn size(&self, types: &TypeFactory) -> i32 {
        types.get(self.ty).size()
    }

    /// Is the data-type locked (`isTypeLocked`)?
    pub fn is_type_locked(&self) -> bool {
        self.flags & piece_flags::TYPELOCK != 0
    }

    /// Is the name locked (`isNameLocked`)?
    pub fn is_name_locked(&self) -> bool {
        self.flags & piece_flags::NAMELOCK != 0
    }

    /// Is the size locked (`isSizeTypeLocked`)?
    pub fn is_size_type_locked(&self) -> bool {
        self.flags & piece_flags::SIZELOCK != 0
    }

    /// Is this the `this` pointer of a class method (`isThisPointer`)?
    pub fn is_this_pointer(&self) -> bool {
        self.flags & piece_flags::ISTHIS != 0
    }

    /// Is this really a pointer to the true parameter (`isIndirectStorage`)?
    pub fn is_indirect_storage(&self) -> bool {
        self.flags & piece_flags::INDIRECTSTORAGE != 0
    }

    /// Is this a pointer to storage for a return value (`isHiddenReturn`)?
    pub fn is_hidden_return(&self) -> bool {
        self.flags & piece_flags::HIDDENRETPARM != 0
    }

    /// Is the name undefined (`isNameUndefined`)?
    pub fn is_name_undefined(&self) -> bool {
        self.name.is_empty()
    }

    /// Toggle the lock on the data-type (`setTypeLock`). Locking a parameter of an `unknown`
    /// data-type also size-locks it.
    pub fn set_type_lock(&mut self, val: bool, types: &TypeFactory) {
        if val {
            self.flags |= piece_flags::TYPELOCK;
            if types.get(self.ty).metatype() == Metatype::Unknown {
                self.flags |= piece_flags::SIZELOCK; // Check if we are locking TYPE_UNKNOWN
            }
        } else {
            self.flags &= !(piece_flags::TYPELOCK | piece_flags::SIZELOCK);
        }
    }

    /// Toggle the lock on the name (`setNameLock`).
    pub fn set_name_lock(&mut self, val: bool) {
        if val {
            self.flags |= piece_flags::NAMELOCK;
        } else {
            self.flags &= !piece_flags::NAMELOCK;
        }
    }

    /// Toggle whether this is the `this` pointer of a class method (`setThisPointer`).
    pub fn set_this_pointer(&mut self, val: bool) {
        if val {
            self.flags |= piece_flags::ISTHIS;
        } else {
            self.flags &= !piece_flags::ISTHIS;
        }
    }

    /// Change (override) the data-type of a size-locked parameter (`overrideSizeLockType`). The
    /// new data-type must have the same size.
    ///
    /// # Errors
    /// The parameter is not size locked, or the sizes differ.
    pub fn override_size_lock_type(&mut self, ct: TypeId, types: &TypeFactory) -> CoreResult<()> {
        if types.get(self.ty).size() == types.get(ct).size() {
            if !self.is_size_type_locked() {
                return Err(CoreError::low("Overriding parameter that is not size locked"));
            }
            self.ty = ct;
            return Ok(());
        }
        Err(CoreError::low("Overriding parameter with different type size"))
    }

    /// Clear the data-type back to an `unknown` of the same size, preserving any size lock
    /// (`resetSizeLockType`).
    ///
    /// # Errors
    /// The factory cannot build the `unknown` data-type.
    pub fn reset_size_lock_type(&mut self, types: &mut TypeFactory) -> CoreResult<()> {
        let dt = types.get(self.ty);
        if dt.metatype() == Metatype::Unknown {
            return Ok(()); // Nothing to do
        }
        let size = dt.size();
        self.ty = types.get_base(size, Metatype::Unknown)?;
        Ok(())
    }
}

/// A parameter backed by a formal symbol in the symbol table (`ParameterSymbol`). Everything
/// is read from, and changed in, the symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSymbol {
    sym: SymbolId,
}

impl ParameterSymbol {
    /// The parameter described by a symbol.
    pub fn new(sym: SymbolId) -> ParameterSymbol {
        ParameterSymbol { sym }
    }

    /// The backing symbol (`getSymbol`).
    pub fn symbol(&self) -> SymbolId {
        self.sym
    }

    /// The first whole mapping of the symbol, if it has one.
    fn first_map(&self, db: &Database) -> Option<(Address, i32)> {
        let eid = db.first_whole_map(self.sym).ok()?;
        let e = db.entry(eid);
        Some((*e.addr(), e.size()))
    }

    /// Toggle the lock on the data-type, and on the name unless it is undefined (`setTypeLock`).
    pub fn set_type_lock(&self, val: bool, env: &mut StoreEnv<'_>) {
        let mut attrs = vf::TYPELOCK;
        if !env.db.symbol(self.sym).is_name_undefined() {
            attrs |= vf::NAMELOCK;
        }
        if val {
            env.db.set_attribute(self.sym, attrs, env.types);
        } else {
            env.db.clear_attribute(self.sym, attrs, env.types);
        }
    }

    /// Toggle the lock on the name (`setNameLock`).
    pub fn set_name_lock(&self, val: bool, env: &mut StoreEnv<'_>) {
        if val {
            env.db.set_attribute(self.sym, vf::NAMELOCK, env.types);
        } else {
            env.db.clear_attribute(self.sym, vf::NAMELOCK, env.types);
        }
    }

    /// Toggle whether this is the `this` pointer of a class method (`setThisPointer`).
    pub fn set_this_pointer(&self, val: bool, env: &mut StoreEnv<'_>) {
        env.db.set_this_pointer(self.sym, val);
    }

    /// Change the data-type of a size-locked symbol (`overrideSizeLockType`).
    ///
    /// # Errors
    /// The symbol is not size locked, or the sizes differ.
    pub fn override_size_lock_type(&self, ct: TypeId, env: &mut StoreEnv<'_>) -> CoreResult<()> {
        env.db.override_size_lock_type(self.sym, ct, env.types)
    }

    /// Clear the data-type back to an `unknown` of the same size (`resetSizeLockType`).
    ///
    /// # Errors
    /// The factory cannot build the `unknown` data-type.
    pub fn reset_size_lock_type(&self, env: &mut StoreEnv<'_>) -> CoreResult<()> {
        env.db.reset_size_lock_type(self.sym, env.types)
    }
}

/// A read-only view of one parameter of a prototype (`ProtoParameter *`).
#[derive(Clone, Copy, Debug)]
pub enum ProtoParameter<'a> {
    /// A parameter whose data lives in the store.
    Basic(&'a ParameterBasic),
    /// A parameter whose data is a symbol.
    Symbol(ParameterSymbol),
}

impl<'a> ProtoParameter<'a> {
    /// The name of the parameter, empty for a return value (`getName`).
    pub fn name(&self, env: ParamEnv<'a>) -> &'a str {
        match self {
            ProtoParameter::Basic(p) => p.name(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).name(),
        }
    }

    /// The data-type (`getType`).
    pub fn ty(&self, env: ParamEnv<'a>) -> TypeId {
        match self {
            ProtoParameter::Basic(p) => p.ty(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).type_id(),
        }
    }

    /// The storage address (`getAddress`); invalid for a symbol with no storage.
    pub fn address(&self, env: ParamEnv<'a>) -> Address {
        match self {
            ProtoParameter::Basic(p) => p.address(),
            ProtoParameter::Symbol(p) => p.first_map(env.db).map_or_else(Address::invalid, |m| m.0),
        }
    }

    /// The number of bytes occupied (`getSize`).
    pub fn size(&self, env: ParamEnv<'a>) -> i32 {
        match self {
            ProtoParameter::Basic(p) => p.size(env.types),
            ProtoParameter::Symbol(p) => p.first_map(env.db).map_or(0, |m| m.1),
        }
    }

    /// Is the data-type locked (`isTypeLocked`)?
    pub fn is_type_locked(&self, env: ParamEnv<'a>) -> bool {
        match self {
            ProtoParameter::Basic(p) => p.is_type_locked(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).is_type_locked(),
        }
    }

    /// Is the name locked (`isNameLocked`)?
    pub fn is_name_locked(&self, env: ParamEnv<'a>) -> bool {
        match self {
            ProtoParameter::Basic(p) => p.is_name_locked(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).is_name_locked(),
        }
    }

    /// Is the size locked (`isSizeTypeLocked`)?
    pub fn is_size_type_locked(&self, env: ParamEnv<'a>) -> bool {
        match self {
            ProtoParameter::Basic(p) => p.is_size_type_locked(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).is_size_type_locked(),
        }
    }

    /// Is this the `this` pointer of a class method (`isThisPointer`)?
    pub fn is_this_pointer(&self, env: ParamEnv<'a>) -> bool {
        match self {
            ProtoParameter::Basic(p) => p.is_this_pointer(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).is_this_pointer(),
        }
    }

    /// Is this really a pointer to the true parameter (`isIndirectStorage`)?
    pub fn is_indirect_storage(&self, env: ParamEnv<'a>) -> bool {
        match self {
            ProtoParameter::Basic(p) => p.is_indirect_storage(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).is_indirect_storage(),
        }
    }

    /// Is this a pointer to storage for a return value (`isHiddenReturn`)?
    pub fn is_hidden_return(&self, env: ParamEnv<'a>) -> bool {
        match self {
            ProtoParameter::Basic(p) => p.is_hidden_return(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).is_hidden_return(),
        }
    }

    /// Is the name undefined (`isNameUndefined`)?
    pub fn is_name_undefined(&self, env: ParamEnv<'a>) -> bool {
        match self {
            ProtoParameter::Basic(p) => p.is_name_undefined(),
            ProtoParameter::Symbol(p) => env.db.symbol(p.sym).is_name_undefined(),
        }
    }

    /// The formal symbol behind the parameter (`getSymbol`).
    ///
    /// # Errors
    /// "Parameter is not a real symbol" for a stand-alone parameter.
    pub fn symbol(&self) -> CoreResult<SymbolId> {
        match self {
            ProtoParameter::Basic(_) => Err(CoreError::low("Parameter is not a real symbol")),
            ProtoParameter::Symbol(p) => Ok(p.sym),
        }
    }

    /// Do the two parameters share a data-type and a storage location (`operator==`)?
    pub fn same_storage_and_type(&self, op2: &ProtoParameter<'_>, env: ParamEnv<'a>) -> bool {
        self.address(env) == op2.address(env) && self.ty(env) == op2.ty(env)
    }
}

/// A mutable view of one parameter of a prototype (`ProtoParameter *`, for the setters).
#[derive(Debug)]
pub enum ProtoParameterMut<'a> {
    /// A parameter whose data lives in the store.
    Basic(&'a mut ParameterBasic),
    /// A parameter whose data is a symbol.
    Symbol(ParameterSymbol),
}

impl ProtoParameterMut<'_> {
    /// Toggle the lock on the data-type (`setTypeLock`).
    pub fn set_type_lock(&mut self, val: bool, env: &mut StoreEnv<'_>) {
        match self {
            ProtoParameterMut::Basic(p) => p.set_type_lock(val, env.types),
            ProtoParameterMut::Symbol(p) => p.set_type_lock(val, env),
        }
    }

    /// Toggle the lock on the name (`setNameLock`).
    pub fn set_name_lock(&mut self, val: bool, env: &mut StoreEnv<'_>) {
        match self {
            ProtoParameterMut::Basic(p) => p.set_name_lock(val),
            ProtoParameterMut::Symbol(p) => p.set_name_lock(val, env),
        }
    }

    /// Toggle whether this is the `this` pointer of a class method (`setThisPointer`).
    pub fn set_this_pointer(&mut self, val: bool, env: &mut StoreEnv<'_>) {
        match self {
            ProtoParameterMut::Basic(p) => p.set_this_pointer(val),
            ProtoParameterMut::Symbol(p) => p.set_this_pointer(val, env),
        }
    }

    /// Change (override) the data-type of a size-locked parameter (`overrideSizeLockType`).
    ///
    /// # Errors
    /// The parameter is not size locked, or the sizes differ.
    pub fn override_size_lock_type(&mut self, ct: TypeId, env: &mut StoreEnv<'_>) -> CoreResult<()> {
        match self {
            ProtoParameterMut::Basic(p) => p.override_size_lock_type(ct, env.types),
            ProtoParameterMut::Symbol(p) => p.override_size_lock_type(ct, env),
        }
    }

    /// Clear the data-type back to an `unknown` of the same size (`resetSizeLockType`).
    ///
    /// # Errors
    /// The factory cannot build the `unknown` data-type.
    pub fn reset_size_lock_type(&mut self, env: &mut StoreEnv<'_>) -> CoreResult<()> {
        match self {
            ProtoParameterMut::Basic(p) => p.reset_size_lock_type(env.types),
            ProtoParameterMut::Symbol(p) => p.reset_size_lock_type(env),
        }
    }
}
