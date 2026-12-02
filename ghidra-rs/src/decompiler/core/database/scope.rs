//! A collection of symbols within a single namespace or function (`Scope`, `ScopeInternal`).

use std::collections::BTreeMap;

use crate::decompiler::core::address::RangeList;

use super::ids::{EntryId, FuncId, ScopeId, SymbolId};
use super::local_scope::LocalScope;
use super::program_scope::ProgramScope;
use super::range_map::RangeMap;
use super::symbol_entry::EntrySubsort;

/// The rangemap of the storage entries of one address space (`EntryMap`).
pub type EntryMap = RangeMap<u64, EntrySubsort, EntryId>;

/// A set of symbols sorted by name and a de-duplication id (`SymbolNameTree`, ordered by
/// `SymbolCompareName`).
pub type NameTree = BTreeMap<(String, u32), SymbolId>;

/// How a scope is implemented.
///
/// C++ has the abstract `Scope` and the subclasses `ScopeInternal` (in memory), `ScopeLocal`
/// (a function's local variables, D12) and `ScopeGhidra`/`ScopeGhidraNamespace` (fill the scope
/// lazily from the program, D11b). That is a closed set, so all of them are one [`Scope`]
/// struct distinguished by this enum. The in-memory tables of `ScopeInternal` are present in
/// every scope, because `ScopeLocal` extends it and `ScopeGhidra` embeds one as its cache;
/// a variant adds only what the subclass adds, and the match arms where behaviour differs.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ScopeBacking {
    /// `ScopeInternal`: everything is held in memory.
    Internal,
    /// `ScopeGhidra`: the global scope of a program whose symbols are fetched, on demand, from
    /// the [`DecompilerProgram`](crate::decompiler::core::arch::DecompilerProgram) and cached in a
    /// hidden `ScopeInternal`. See [`ProgramScope`].
    Program(ProgramScope),
    /// `ScopeGhidraNamespace`: a namespace scope below a [`Program`](Self::Program) scope. It is
    /// a `ScopeInternal` whose ownership range grows with the symbols placed in it, and whose
    /// `isNameUsed` asks the program.
    ProgramNamespace,
    /// `ScopeLocal`: the scope of a function's local variables and parameters, which also tracks the
    /// stack layout of its address space. See [`LocalScope`].
    Local(LocalScope),
}

/// A scope of symbols (`Scope` + `ScopeInternal`).
///
/// Scopes live in a [`Database`](super::Database), form a tree through [`parent`](Self::parent)
/// and [`children`](Self::children), and are referred to by [`ScopeId`]. All operations that
/// need the symbols or other scopes are methods of the database.
#[derive(Clone, Debug)]
pub struct Scope {
    pub(crate) rangetree: RangeList,
    pub(crate) parent: Option<ScopeId>,
    /// The scope the symbols of this one report as their scope: `None` means itself. A scope
    /// used as a cache by another scope names that scope here (`Scope::owner`).
    pub(crate) owner: Option<ScopeId>,
    pub(crate) children: BTreeMap<u64, ScopeId>,
    pub(crate) name: String,
    pub(crate) display_name: String,
    pub(crate) function: Option<FuncId>,
    pub(crate) unique_id: u64,
    pub(crate) backing: ScopeBacking,
    /// `nametree`: the symbols, sorted by name.
    pub(crate) nametree: NameTree,
    /// `maptable`: one rangemap of storage entries per address space, indexed by space index.
    pub(crate) maptable: Vec<Option<EntryMap>>,
    /// `category`: symbols organised by category; a hole is a removed symbol.
    pub(crate) category: Vec<Vec<Option<SymbolId>>>,
    /// `dynamicentry`: the dynamic storage entries.
    pub(crate) dynamicentry: Vec<EntryId>,
    /// `multiEntrySet`: symbols with more than one entire mapping, sorted by name.
    pub(crate) multi_entry_set: NameTree,
    /// `nextUniqueId`: the next available symbol id.
    pub(crate) next_unique_id: u64,
}

impl Scope {
    /// An empty in-memory scope (`ScopeInternal(id, nm, g)`).
    pub fn new_internal(unique_id: u64, name: &str) -> Self {
        Scope {
            rangetree: RangeList::new(),
            parent: None,
            owner: None,
            children: BTreeMap::new(),
            name: name.to_string(),
            display_name: name.to_string(),
            function: None,
            unique_id,
            backing: ScopeBacking::Internal,
            nametree: NameTree::new(),
            maptable: Vec::new(),
            category: Vec::new(),
            dynamicentry: Vec::new(),
            multi_entry_set: NameTree::new(),
            next_unique_id: 0,
        }
    }

    /// An empty in-memory scope that acts as a cache for `owner` (`ScopeInternal(id, nm, g, own)`):
    /// the symbols created in it report `owner` as their scope.
    pub fn new_cache(unique_id: u64, name: &str, owner: ScopeId) -> Self {
        let mut s = Scope::new_internal(unique_id, name);
        s.owner = Some(owner);
        s
    }

    /// The name of the scope (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The name displayed in output (`getDisplayName`).
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The globally unique id (`getId`).
    pub fn id(&self) -> u64 {
        self.unique_id
    }

    /// The parent scope, `None` for the global scope (`getParent`).
    pub fn parent(&self) -> Option<ScopeId> {
        self.parent
    }

    /// The child scopes in order of their unique id (`childrenBegin`..`childrenEnd`).
    pub fn children(&self) -> impl Iterator<Item = ScopeId> + '_ {
        self.children.values().copied()
    }

    /// Is this scope global, i.e. not the local scope of a function (`isGlobal`)? Namespace
    /// scopes are global in this sense.
    pub fn is_global(&self) -> bool {
        self.function.is_none()
    }

    /// The function this is the local scope of (`fd`), if any.
    pub fn function(&self) -> Option<FuncId> {
        self.function
    }

    /// The data addresses owned by this scope (`getRangeTree`).
    pub fn range_tree(&self) -> &RangeList {
        &self.rangetree
    }

    /// How the scope is implemented.
    pub fn backing(&self) -> &ScopeBacking {
        &self.backing
    }

    /// The symbols of the scope in name order (`nametree`).
    pub fn symbols(&self) -> impl Iterator<Item = SymbolId> + '_ {
        self.nametree.values().copied()
    }

    /// The dynamic storage entries in creation order (`beginDynamic`..`endDynamic`).
    pub fn dynamic_entries(&self) -> &[EntryId] {
        &self.dynamicentry
    }

    /// The symbols that have more than one entire mapping, in name order
    /// (`beginMultiEntry`..`endMultiEntry`).
    pub fn multi_entry_symbols(&self) -> impl Iterator<Item = SymbolId> + '_ {
        self.multi_entry_set.values().copied()
    }

    /// The number of symbols in the given category (`getCategorySize`).
    pub fn category_size(&self, cat: i32) -> usize {
        if cat < 0 {
            return 0;
        }
        self.category.get(cat as usize).map_or(0, Vec::len)
    }

    /// The symbol at an index within a category, `None` if there is none (`getCategorySymbol`).
    pub fn category_symbol(&self, cat: i32, ind: i32) -> Option<SymbolId> {
        if cat < 0 || ind < 0 {
            return None;
        }
        self.category.get(cat as usize)?.get(ind as usize).copied().flatten()
    }

    /// The storage entries of every address space, spaces in index order and each space's
    /// entries in rangemap list order (`begin`..`end`, the `MapIterator`).
    pub fn entries(&self) -> impl Iterator<Item = EntryId> + '_ {
        self.maptable.iter().flatten().flat_map(|m| m.records())
    }

    /// Let the scope adjust its caches after the architecture configuration is complete: make
    /// room for `num_spaces` address spaces (`adjustCaches`).
    pub fn adjust_caches(&mut self, num_spaces: usize) {
        if self.maptable.len() < num_spaces {
            self.maptable.resize_with(num_spaces, || None);
        }
    }

    /// The rangemap of an address space, if any entry was mapped there.
    pub(crate) fn entry_map(&self, space_index: usize) -> Option<&EntryMap> {
        self.maptable.get(space_index).and_then(Option::as_ref)
    }

    /// The rangemap of an address space, created on demand.
    pub(crate) fn entry_map_mut(&mut self, space_index: usize) -> &mut EntryMap {
        if self.maptable.len() <= space_index {
            self.maptable.resize_with(space_index + 1, || None);
        }
        self.maptable[space_index].get_or_insert_with(EntryMap::new)
    }
}
