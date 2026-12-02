//! The environments that function prototypes read and change.
//!
//! C++ prototypes reach the architecture (`model->getArch()`: address spaces, data-types, models)
//! and the symbol table (the `Scope *` of a `ProtoStoreSymbol`) through pointers. Here a
//! prototype holds only ids; the caller, which owns the architecture, the [`Database`] and the
//! [`TypeFactory`], lends them for the duration of a call through one of these bundles.

use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::database::Database;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::TypeFactory;

/// What reading a parameter needs: the symbol table (a symbol-backed parameter reads its name,
/// type and storage from there) and the data-types (a size is the size of a data-type).
#[derive(Clone, Copy)]
pub struct ParamEnv<'e> {
    /// The symbol table.
    pub db: &'e Database,
    /// The data-types.
    pub types: &'e TypeFactory,
}

/// What changing a parameter or a parameter store needs.
pub struct StoreEnv<'e> {
    /// The symbol table, changed by symbol-backed stores.
    pub db: &'e mut Database,
    /// The address spaces (symbols are mapped to addresses).
    pub spaces: &'e AddrSpaceManager,
    /// The data-types (the `void` type, `unknown` types of a size).
    pub types: &'e mut TypeFactory,
}

impl StoreEnv<'_> {
    /// The read-only view of this environment.
    pub fn params(&self) -> ParamEnv<'_> {
        ParamEnv { db: self.db, types: self.types }
    }
}

/// What a prototype query needs: the architecture (models and address spaces), the symbol table
/// and the data-types.
#[derive(Clone, Copy)]
pub struct ProtoEnv<'e, 'a> {
    /// The architecture that owns the prototype models and the address spaces.
    pub arch: &'e Architecture<'a>,
    /// The symbol table.
    pub db: &'e Database,
    /// The data-types.
    pub types: &'e TypeFactory,
}

impl<'e, 'a> ProtoEnv<'e, 'a> {
    /// Bundle the three.
    pub fn new(arch: &'e Architecture<'a>, db: &'e Database, types: &'e TypeFactory) -> Self {
        ProtoEnv { arch, db, types }
    }

    /// The part of the environment that parameters read.
    pub fn params(&self) -> ParamEnv<'e> {
        ParamEnv { db: self.db, types: self.types }
    }
}

/// What a prototype change needs: as [`ProtoEnv`], but each part mutably, because assigning
/// storage creates join records and data-types and a symbol-backed store creates symbols.
pub struct ProtoEnvMut<'e, 'a> {
    /// The architecture that owns the prototype models and the address spaces.
    pub arch: &'e mut Architecture<'a>,
    /// The symbol table.
    pub db: &'e mut Database,
    /// The data-types.
    pub types: &'e mut TypeFactory,
}

impl<'e, 'a> ProtoEnvMut<'e, 'a> {
    /// Bundle the three.
    pub fn new(arch: &'e mut Architecture<'a>, db: &'e mut Database, types: &'e mut TypeFactory) -> Self {
        ProtoEnvMut { arch, db, types }
    }

    /// A read-only view.
    pub fn view(&self) -> ProtoEnv<'_, 'a> {
        ProtoEnv { arch: &*self.arch, db: &*self.db, types: &*self.types }
    }

    /// The part of the environment that stores change. The address spaces stay borrowed shared,
    /// the symbol table and data-types are borrowed mutably until the result is dropped.
    pub fn store_env(&mut self) -> StoreEnv<'_> {
        StoreEnv { db: &mut *self.db, spaces: self.arch.spaces(), types: &mut *self.types }
    }
}
