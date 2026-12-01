//! Typed ids for the symbol table arenas, and the marshalling id this layer adds.

use crate::program::model::pcode::ids::AttributeId;

slotmap::new_key_type! {
    /// Handle to a [`Scope`](super::scope::Scope) in the [`Database`](super::Database) that owns it.
    pub struct ScopeId;
    /// Handle to a [`Symbol`](super::symbol::Symbol) in the [`Database`](super::Database) that owns it.
    pub struct SymbolId;
    /// Handle to a [`SymbolEntry`](super::symbol_entry::SymbolEntry) (a storage location of a
    /// symbol) in the [`Database`](super::Database) that owns it. This is what a `Varnode`'s
    /// `mapentry` link will hold.
    pub struct EntryId;
    /// Identity of a function (`Funcdata`). The symbol table only needs to know *which*
    /// function a function symbol or a function-local scope belongs to; task D13 owns the
    /// `SlotMap<FuncId, Funcdata>` and allocates these.
    pub struct FuncId;
}

/// `ATTRIB_SCOPEIDBYNAME` (`scopeidbyname`) of the `<db>` element. Not in the shared table;
/// numbered locally like the ids of the data-type layer.
pub const ATTRIB_SCOPEIDBYNAME: AttributeId = AttributeId::new("scopeidbyname", 1101);

/// `ATTRIB_INDIRECTSTORAGE` (`indirectstorage`) of a symbol element. Not in the shared table;
/// numbered locally.
pub const ATTRIB_INDIRECTSTORAGE: AttributeId = AttributeId::new("indirectstorage", 1102);
