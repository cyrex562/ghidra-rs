//! The environments that function prototypes read and change.
//!
//! C++ prototypes reach the architecture (`model->getArch()`: address spaces, data-types, models)
//! and the symbol table (the `Scope *` of a `ProtoStoreSymbol`) through pointers. Here a
//! prototype holds only ids; the caller, which owns the architecture, the [`Database`] and the
//! [`TypeFactory`], lends them for the duration of a call through one of these bundles.

use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{Database, EntryId, GhidraEnv, ScopeId, SymbolId};
use crate::decompiler::core::error::CoreResult;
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

    /// Let a program-backed global scope fetch what the program maps over a range before the
    /// symbol table is read (`ScopeGhidra::findContainer` asks the client on a cache miss; the
    /// plain queries of [`Database`] read the cache only). Nothing happens when the global scope
    /// is not a program scope.
    ///
    /// # Errors
    /// The program's answer cannot be turned into a symbol.
    pub fn fetch_container(&mut self, scope: ScopeId, addr: &Address, size: i32, usepoint: &Address) -> CoreResult<()> {
        if !self.db.global_scope().is_some_and(|g| self.db.is_program_scope(g)) {
            return Ok(());
        }
        let mut genv = GhidraEnv { program: self.arch.program(), spaces: self.arch.spaces(), types: &mut *self.types };
        self.db.ghidra_query_container(&mut genv, scope, addr, size, usepoint)?;
        Ok(())
    }

    /// Fetch the function symbol at `addr` from a program-backed global scope when it is not
    /// cached (`ScopeGhidra::findFunction`), like [`fetch_container`](Self::fetch_container).
    ///
    /// # Errors
    /// As [`fetch_container`](Self::fetch_container).
    pub fn fetch_function(&mut self, scope: ScopeId, addr: &Address) -> CoreResult<()> {
        if !self.db.global_scope().is_some_and(|g| self.db.is_program_scope(g)) {
            return Ok(());
        }
        let mut genv = GhidraEnv { program: self.arch.program(), spaces: self.arch.spaces(), types: &mut *self.types };
        self.db.ghidra_query_function(&mut genv, scope, addr)?;
        Ok(())
    }

    /// `Scope::queryCodeLabel` with the fetch built in: the code label at `addr`, asking the
    /// program-backed global scope when it is not cached (`ScopeGhidra::findCodeLabel`; the program
    /// names a referenced address with no label of its own by its default label, `LAB_<address>`).
    /// With a global scope that is not backed by a program this is
    /// [`Database::query_code_label`].
    ///
    /// # Errors
    /// As [`fetch_container`](Self::fetch_container).
    pub fn fetch_code_label(&mut self, scope: ScopeId, addr: &Address) -> CoreResult<Option<SymbolId>> {
        if !self.db.global_scope().is_some_and(|g| self.db.is_program_scope(g)) {
            return Ok(self.db.query_code_label(scope, addr));
        }
        let mut genv = GhidraEnv { program: self.arch.program(), spaces: self.arch.spaces(), types: &mut *self.types };
        self.db.ghidra_query_code_label(&mut genv, scope, addr)
    }

    /// `Database::query_properties` after fetching what the program maps over the range.
    ///
    /// # Errors
    /// As [`fetch_container`](Self::fetch_container).
    pub fn query_properties(
        &mut self,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> CoreResult<(Option<EntryId>, u32)> {
        self.fetch_container(scope, addr, size, usepoint)?;
        Ok(self.db.query_properties(scope, addr, size, usepoint))
    }

    /// `Database::query_container` after fetching what the program maps over the range.
    ///
    /// # Errors
    /// As [`fetch_container`](Self::fetch_container).
    pub fn query_container(
        &mut self,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> CoreResult<Option<EntryId>> {
        self.fetch_container(scope, addr, size, usepoint)?;
        Ok(self.db.query_container(scope, addr, size, usepoint))
    }

    /// The entry before `addr` that is valid at `usepoint` (`Scope::findSymbolBefore`): in a
    /// program-backed scope, found by asking the program about the bytes below; in any other, by
    /// walking the scope's own maps.
    ///
    /// # Errors
    /// As [`fetch_container`](Self::fetch_container).
    pub fn find_symbol_before(
        &mut self,
        scope: ScopeId,
        addr: &Address,
        usepoint: &Address,
    ) -> CoreResult<Option<EntryId>> {
        if !self.db.is_program_scope(scope) {
            return Ok(self.db.find_symbol_before(scope, addr, usepoint));
        }
        let mut genv = GhidraEnv { program: self.arch.program(), spaces: self.arch.spaces(), types: &mut *self.types };
        self.db.ghidra_find_symbol_before(&mut genv, scope, addr, usepoint)
    }

    /// The entry after `addr` that is valid at `usepoint` (`Scope::findSymbolAfter`): in a
    /// program-backed scope, found by asking the program about the bytes above; in any other, by
    /// walking the scope's own maps.
    ///
    /// # Errors
    /// As [`fetch_container`](Self::fetch_container).
    pub fn find_symbol_after(
        &mut self,
        scope: ScopeId,
        addr: &Address,
        usepoint: &Address,
    ) -> CoreResult<Option<EntryId>> {
        if !self.db.is_program_scope(scope) {
            return Ok(self.db.find_symbol_after(scope, addr, usepoint));
        }
        let highest = self.arch.spaces().space(addr.space).highest();
        let mut genv = GhidraEnv { program: self.arch.program(), spaces: self.arch.spaces(), types: &mut *self.types };
        self.db.ghidra_find_symbol_after(&mut genv, scope, addr, usepoint, highest)
    }

    /// `Database::is_read_only` after fetching what the program maps at the address.
    ///
    /// # Errors
    /// As [`fetch_container`](Self::fetch_container).
    pub fn is_read_only(&mut self, scope: ScopeId, addr: &Address, size: i32, usepoint: &Address) -> CoreResult<bool> {
        self.fetch_container(scope, addr, size, usepoint)?;
        Ok(self.db.is_read_only(scope, addr, size, usepoint))
    }
}
