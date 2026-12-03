//! The local-variable scope of a function (`ScopeLocal`, from `varmap.hh` / `varmap.cc`).
//!
//! A [`LocalScope`] is the extra state of a [`ScopeBacking::Local`] scope: the address space that
//! holds the function's locals and parameters (usually the stack), the name and data-type
//! recommendations carried over from unlocked symbols, and what the last restructuring learned. The
//! operations are methods of [`Database`] taking the [`ScopeId`], like the other scope operations.
//!
//! What C++ reads through its `Funcdata *fd` is passed in: the prototype's ranges as a
//! [`LocalLayout`], the IR as a [`VarnodeBank`] and an [`OpView`], see [`RestructureInput`]. The
//! pieces that need the function itself are listed in `docs/decompiler-shapes.md` (D12).

use crate::decompiler::core::address::{sign_extend, Address, RangeList};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{DefClass, OpId, OpView, Varnode, VarnodeBank, VarnodeId};
use crate::decompiler::core::space::{AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{AttributeId, ELEM_LOCALDB};

use super::codec::DbEncodeContext;
use super::db::Database;
use super::ids::{EntryId, FuncId, ScopeId, SymbolId};
use super::names::NameEnv;
use super::scope::{Scope, ScopeBacking};
use super::symbol::category;
use super::varmap::{find_spacebase_input, GuardView, LocalLayout, MapState, RangeHint, RangeType};
use crate::decompiler::core::types::PrototypeCodec;

/// `ATTRIB_LOCK` (`lock`) of the `<localdb>` element. Not in the shared table; numbered locally.
pub const ATTRIB_LOCK: AttributeId = AttributeId::new("lock", 1103);

/// `ATTRIB_MAIN` (`main`) of the `<localdb>` element. Not in the shared table; numbered locally.
pub const ATTRIB_MAIN: AttributeId = AttributeId::new("main", 1104);

/// A symbol name recommendation with its storage location (`NameRecommend`). Symbols that are still
/// unnamed at the end of decompilation take this name if their storage matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameRecommend {
    addr: Address,
    useaddr: Address,
    size: i32,
    name: String,
    symbol_id: u64,
}

impl NameRecommend {
    /// A recommendation for storage at `addr`, used at `useaddr`, of an optional `size`.
    pub fn new(addr: Address, useaddr: Address, size: i32, name: &str, symbol_id: u64) -> Self {
        NameRecommend { addr, useaddr, size, name: name.to_string(), symbol_id }
    }
    /// The starting address of the storage (`getAddr`).
    pub fn addr(&self) -> &Address {
        &self.addr
    }
    /// The code address at the point of use (`getUseAddr`).
    pub fn use_addr(&self) -> &Address {
        &self.useaddr
    }
    /// The optional size of the variable (`getSize`).
    pub fn size(&self) -> i32 {
        self.size
    }
    /// The recommended name (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The id of the symbol the name came from (`getSymbolId`).
    pub fn symbol_id(&self) -> u64 {
        self.symbol_id
    }
}

/// A name recommendation for a dynamic storage location, identified by a
/// [`DynamicHash`](crate::decompiler::core::ir::DynamicHash) that may or may not match anything
/// (`DynamicRecommend`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicRecommend {
    use_point: Address,
    hash: u64,
    name: String,
    symbol_id: u64,
}

impl DynamicRecommend {
    /// A recommendation for the dynamic storage `hash` at `use_point`.
    pub fn new(use_point: Address, hash: u64, name: &str, symbol_id: u64) -> Self {
        DynamicRecommend { use_point, hash, name: name.to_string(), symbol_id }
    }
    /// The use point of the symbol (`getAddress`).
    pub fn address(&self) -> &Address {
        &self.use_point
    }
    /// The hash encoding the symbol's data-flow environment (`getHash`).
    pub fn hash(&self) -> u64 {
        self.hash
    }
    /// The recommended name (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The id of the symbol the name came from (`getSymbolId`).
    pub fn symbol_id(&self) -> u64 {
        self.symbol_id
    }
}

/// A data-type for a storage location that has no symbol (yet): fed to an input varnode there
/// (`TypeRecommend`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeRecommend {
    addr: Address,
    data_type: TypeId,
}

impl TypeRecommend {
    /// A recommendation of `data_type` for the storage at `addr`.
    pub fn new(addr: Address, data_type: TypeId) -> Self {
        TypeRecommend { addr, data_type }
    }
    /// The storage address (`getAddress`).
    pub fn address(&self) -> &Address {
        &self.addr
    }
    /// The data-type (`getType`).
    pub fn data_type(&self) -> TypeId {
        self.data_type
    }
}

/// The state `ScopeLocal` adds to `ScopeInternal`: the variant of [`ScopeBacking::Local`].
#[derive(Clone, Debug)]
pub struct LocalScope {
    space: SpaceId,
    name_recommend: Vec<NameRecommend>,
    dyn_recommend: Vec<DynamicRecommend>,
    type_recommend: Vec<TypeRecommend>,
    min_param_offset: u64,
    max_param_offset: u64,
    stack_grows_negative: bool,
    range_locked: bool,
    overlap_problems: bool,
    /// Has a reference into the stack region reserved for parameters been seen (`openParamRefs`)?
    open_param_refs: bool,
    /// The prototype's local range as of the last [`reset_local_window`](Database::reset_local_window)
    /// or [`set_local_range`](Database::set_local_range): what the virtual `buildVariableName` reads
    /// from the function prototype in C++.
    local_range: RangeList,
}

impl LocalScope {
    /// The address space holding the local variables (`getSpaceId`).
    pub fn space(&self) -> SpaceId {
        self.space
    }
    /// Did the last restructure find overlapping variables that could not be reconciled
    /// (`hasOverlapProbems`)?
    pub fn has_overlap_problems(&self) -> bool {
        self.overlap_problems
    }
    /// Have references into the stack region reserved for parameters been seen by the last
    /// restructure (`hasOpenParamRefs`)?
    pub fn has_open_param_refs(&self) -> bool {
        self.open_param_refs
    }
    /// Is the set of addresses mapped to the scope locked?
    pub fn is_range_locked(&self) -> bool {
        self.range_locked
    }
    /// Lock or unlock the mapped addresses (`rangeLocked`).
    pub fn set_range_locked(&mut self, locked: bool) {
        self.range_locked = locked;
    }
    /// Does the stack grow towards smaller offsets?
    pub fn stack_grows_negative(&self) -> bool {
        self.stack_grows_negative
    }
    /// The minimum offset of a parameter passed on the stack to a called function (`minParamOffset`).
    pub fn min_param_offset(&self) -> u64 {
        self.min_param_offset
    }
    /// The maximum offset of a parameter passed on the stack to a called function (`maxParamOffset`).
    pub fn max_param_offset(&self) -> u64 {
        self.max_param_offset
    }
    /// The symbol name recommendations (`nameRecommend`).
    pub fn name_recommendations(&self) -> &[NameRecommend] {
        &self.name_recommend
    }
    /// The recommendations for dynamic storage (`dynRecommend`).
    pub fn dynamic_recommendations(&self) -> &[DynamicRecommend] {
        &self.dyn_recommend
    }
    /// The data-types recommended for storage locations (`typeRecommend`).
    pub fn type_recommendations(&self) -> &[TypeRecommend] {
        &self.type_recommend
    }
    /// Are there data-type recommendations (`hasTypeRecommendations`)?
    pub fn has_type_recommendations(&self) -> bool {
        !self.type_recommend.is_empty()
    }
}

impl Scope {
    /// An empty local scope for a function (`ScopeLocal(id, spc, fd, g)`): the in-memory tables of a
    /// `ScopeInternal` named `name` (the function's name), restricted to `function`, with `space` as
    /// the space that holds the locals.
    pub fn new_local(unique_id: u64, name: &str, space: SpaceId, function: FuncId) -> Self {
        let mut s = Scope::new_internal(unique_id, name);
        s.function = Some(function); // restrictScope(fd)
        s.backing = ScopeBacking::Local(LocalScope {
            space,
            name_recommend: Vec::new(),
            dyn_recommend: Vec::new(),
            type_recommend: Vec::new(),
            min_param_offset: !0u64,
            max_param_offset: 0,
            stack_grows_negative: true,
            range_locked: false,
            overlap_problems: false,
            open_param_refs: false,
            local_range: RangeList::new(),
        });
        s
    }
}

/// The function context [`Database::restructure_varnode`] reads (what `ScopeLocal` gets from its
/// `Funcdata`).
pub struct RestructureInput<'a, O: OpView + ?Sized, G: GuardView> {
    /// The prototype's ranges and stack direction.
    pub layout: LocalLayout<'a>,
    /// How strongly a locked data-type blocks aliases: 0 none, 1 structures, 2 plus arrays, 3 all
    /// (`Architecture::alias_block_level`).
    pub alias_block_level: i32,
    /// The function's varnodes.
    pub vbank: &'a VarnodeBank,
    /// The function's ops.
    pub ops: &'a O,
    /// The `LOAD` guards (`getLoadGuards`).
    pub load_guards: &'a [G],
    /// The `STORE` guards (`getStoreGuards`).
    pub store_guards: &'a [G],
    /// The first `RETURN` op, if any (`getFirstReturnOp`).
    pub first_return_op: Option<OpId>,
}

/// What [`Database::restructure_varnode`] leaves for its caller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestructureOutput {
    /// The sorted alias starting offsets. If the first is 0 the zero offset of the stack pointer is
    /// used and the caller must run `annotateRawStackPtr` (the last step of the C++ method, which
    /// needs the function).
    pub alias: Vec<u64>,
    /// Messages for the function header (`warningHeader`).
    pub warnings: Vec<String>,
}

impl Database {
    /// The local-scope state of a scope, `None` if it is another kind of scope.
    pub fn local_scope(&self, scope: ScopeId) -> Option<&LocalScope> {
        match &self.scopes.get(scope)?.backing {
            ScopeBacking::Local(l) => Some(l),
            _ => None,
        }
    }

    /// The local-scope state of a scope, mutable.
    pub fn local_scope_mut(&mut self, scope: ScopeId) -> Option<&mut LocalScope> {
        match &mut self.scopes.get_mut(scope)?.backing {
            ScopeBacking::Local(l) => Some(l),
            _ => None,
        }
    }

    fn local_ref(&self, scope: ScopeId) -> CoreResult<&LocalScope> {
        self.local_scope(scope).ok_or_else(|| CoreError::low("Scope is not a local scope"))
    }

    fn local_mut(&mut self, scope: ScopeId) -> CoreResult<&mut LocalScope> {
        self.local_scope_mut(scope).ok_or_else(|| CoreError::low("Scope is not a local scope"))
    }

    /// Is this varnode a storage location for unaffected registers (`isUnaffectedStorage`)? Any
    /// varnode in the scope's space is.
    pub fn is_unaffected_storage(&self, scope: ScopeId, vn: &Varnode) -> CoreResult<bool> {
        Ok(vn.space() == self.local_ref(scope)?.space)
    }

    /// Should this unmapped varnode be treated as unaliased (`isUnmappedUnaliased`)? All unmapped
    /// varnodes are, unless the varnode is in the space and the location is also used to pass
    /// parameters. Not to be used before the second pass, so that
    /// [`mark_not_mapped`](Self::mark_not_mapped) has had its chance.
    pub fn is_unmapped_unaliased(&self, scope: ScopeId, vn: &Varnode) -> CoreResult<bool> {
        let l = self.local_ref(scope)?;
        if vn.space() != l.space {
            return Ok(false); // Must be in mapped local (stack) space
        }
        if l.max_param_offset < l.min_param_offset {
            return Ok(true); // If no min/max, then we have no know stack parameters
        }
        Ok(vn.offset() < l.min_param_offset || vn.offset() > l.max_param_offset)
    }

    /// Record that a range can no longer hold a mapped local variable, because it is used for
    /// temporary storage (`markNotMapped`). Symbols under the range go away unless they are
    /// type-locked. `parameter` says the range stores a sub-function parameter. Returns the warning
    /// for the function header, if one was issued.
    ///
    /// # Errors
    /// The scope is not a local scope.
    pub fn mark_not_mapped(
        &mut self,
        scope: ScopeId,
        spc: SpaceId,
        first: u64,
        sz: i32,
        parameter: bool,
        spaces: &AddrSpaceManager,
    ) -> CoreResult<Option<String>> {
        let space = self.local_ref(scope)?.space;
        if space != spc {
            return Ok(None);
        }
        let mut last = first.wrapping_add(sz as i64 as u64).wrapping_sub(1);
        // Do not allow the range to cover the split point between "negative" and "positive" stack offsets
        let highest = spaces.space(spc).highest();
        if last < first {
            last = highest; // Check for possible wrap around
        } else if last > highest {
            last = highest;
        }
        if parameter {
            // Everything above parameter
            let l = self.local_mut(scope)?;
            if first < l.min_param_offset {
                l.min_param_offset = first;
            }
            if last > l.max_param_offset {
                l.max_param_offset = last;
            }
        }
        let addr = Address::new(space, first);
        // Remove any symbols under range
        while let Some(overlap) = self.find_overlap(scope, &addr, sz) {
            // For every overlapping entry
            let sym = self.entries[overlap].symbol();
            let s = &self.symbols[sym];
            if s.flags & vf::TYPELOCK != 0 {
                // If the symbol and the use are both as parameters this is likely the special case of
                // a shared return call sharing the parameter location of the original function in
                // which case we don't print a warning
                if !parameter || s.category != category::FUNCTION_PARAMETER {
                    return Ok(Some(format!("Variable defined which should be unmapped: {}", s.name)));
                }
                return Ok(None);
            } else if s.category == category::FAKE_INPUT {
                return Ok(None); // Inputs in the stack space should not be unmapped
            }
            self.remove_symbol(scope, sym);
        }
        self.remove_range(scope, space, first, last);
        Ok(None)
    }

    /// Reset the set of addresses mapped by the scope to the default (`resetLocalWindow`): the
    /// prototype's local and parameter ranges, unless the range is locked. Any analysis that removed
    /// ranges with [`mark_not_mapped`](Self::mark_not_mapped) is cleared.
    ///
    /// # Errors
    /// The scope is not a local scope.
    pub fn reset_local_window(&mut self, scope: ScopeId, layout: &LocalLayout<'_>) -> CoreResult<()> {
        let l = self.local_mut(scope)?;
        l.stack_grows_negative = layout.stack_grows_negative;
        l.min_param_offset = !0u64;
        l.max_param_offset = 0;
        l.local_range = layout.local_range.clone();
        if l.range_locked {
            return Ok(());
        }
        let mut newrange = RangeList::new();
        for r in layout.local_range.iter() {
            newrange.insert_range(r.space, r.first, r.last);
        }
        for r in layout.param_range.iter() {
            newrange.insert_range(r.space, r.first, r.last);
        }
        self.set_range(scope, &newrange);
        Ok(())
    }

    /// Replace the copy of the prototype's local range that [`build_variable_name`]
    /// (Self::build_variable_name) uses; call it when the prototype changes without a
    /// [`reset_local_window`](Self::reset_local_window).
    ///
    /// # Errors
    /// The scope is not a local scope.
    pub fn set_local_range(&mut self, scope: ScopeId, local_range: &RangeList) -> CoreResult<()> {
        self.local_mut(scope)?.local_range = local_range.clone();
        Ok(())
    }

    /// The name of a mapped, address-tied local in the scope's space (`ScopeLocal::buildVariableName`):
    /// the data-type's name base, the capitalised space name, `X` for space the caller allocated
    /// (at or below the base), `Y` for an unusual region beyond the stack parameters, and the offset
    /// from the frame base in hex. `None` if the scope is not local or the variable does not qualify,
    /// in which case the general naming applies.
    pub(crate) fn local_variable_name(
        &self,
        scope: ScopeId,
        addr: &Address,
        ct: Option<TypeId>,
        flags: u32,
        env: &NameEnv<'_>,
    ) -> CoreResult<Option<String>> {
        let Some(l) = self.local_scope(scope) else { return Ok(None) };
        if flags & (vf::ADDRTIED | vf::PERSIST) != vf::ADDRTIED || addr.space != l.space {
            return Ok(None);
        }
        if !l.local_range.in_range(addr, 1) {
            return Ok(None);
        }
        let space = env.spaces.space(l.space);
        let mut start = AddrSpace::byte_to_address(addr.offset, space.word_size()) as i64;
        start = sign_extend(start, addr.addr_size(env.spaces) as i32 * 8 - 1);
        if l.stack_grows_negative {
            start = start.wrapping_neg();
        }
        let mut s = String::new();
        if let Some(t) = ct {
            let _ = env.types.print_name_base(t, &mut s);
        }
        let mut chars = space.name().chars();
        if let Some(f) = chars.next() {
            s.push(f.to_ascii_uppercase());
            s.push_str(chars.as_str());
        }
        if start <= 0 {
            s.push('X'); // Indicate local stack space allocated by caller
            start = start.wrapping_neg();
        } else if l.min_param_offset < l.max_param_offset
            && (if l.stack_grows_negative {
                addr.offset < l.min_param_offset
            } else {
                addr.offset > l.max_param_offset
            })
        {
            s.push('Y'); // Indicate unusual region of stack
        }
        s.push('_');
        s.push_str(&format!("{start:x}"));
        Ok(Some(self.make_name_unique(scope, &s)?))
    }

    /// Associate a data-type with a storage address (`addTypeRecommendation`): an input varnode there
    /// that has no other information gets the data-type.
    ///
    /// # Errors
    /// The scope is not a local scope.
    pub fn add_type_recommendation(&mut self, scope: ScopeId, addr: Address, dt: TypeId) -> CoreResult<()> {
        self.local_mut(scope)?.type_recommend.push(TypeRecommend::new(addr, dt));
        Ok(())
    }

    /// Turn a symbol into a name recommendation and remove it (`addRecommendName`). Recommendations
    /// attach either to a storage address and use point, or to a dynamic hash. A symbol in a category
    /// (a parameter, an equate) is kept.
    ///
    /// # Errors
    /// The scope is not local, or the symbol has no mapping.
    pub fn add_recommend_name(&mut self, scope: ScopeId, sym: SymbolId) -> CoreResult<()> {
        let eid = self.first_whole_map(sym)?;
        let entry = &self.entries[eid];
        let s = &self.symbols[sym];
        let (name, id) = (s.name.clone(), s.symbol_id);
        if entry.is_dynamic() {
            let rec = DynamicRecommend::new(entry.first_use_address(), entry.hash(), &name, id);
            self.local_mut(scope)?.dyn_recommend.push(rec);
        } else {
            let mut usepoint = Address::invalid();
            if let Some(range) = entry.use_limit().first_range() {
                usepoint = Address::new(range.space, range.first);
            }
            let rec = NameRecommend::new(*entry.addr(), usepoint, entry.size(), &name, id);
            self.local_mut(scope)?.name_recommend.push(rec);
        }
        if self.symbols[sym].category < 0 {
            self.remove_symbol(scope, sym);
        }
        Ok(())
    }

    /// Turn the symbols that are name-locked but not type-locked into name recommendations, removing
    /// them (`collectNameRecs`). This lets the decompiler lay out the stack without being forced to
    /// map those symbols, but a variable it creates at the location takes the original name. A `this`
    /// pointer to a structure keeps its data-type as a type recommendation.
    ///
    /// # Errors
    /// The scope is not local, or a symbol has no mapping.
    pub fn collect_name_recs(&mut self, scope: ScopeId, types: &TypeFactory) -> CoreResult<()> {
        {
            let l = self.local_mut(scope)?;
            l.name_recommend.clear(); // Clear out any old name recommendations
            l.dyn_recommend.clear();
        }
        let syms: Vec<SymbolId> = self.scopes[scope].nametree.values().copied().collect();
        for sym in syms {
            let s = &self.symbols[sym];
            if s.is_name_locked() && !s.is_type_locked() {
                if s.is_this_pointer() {
                    // If there is a "this" pointer
                    let dt = s.type_id;
                    let is_class_ptr = types.get(dt).as_pointer().is_some_and(|p| {
                        types.get(dt).metatype() == Metatype::Ptr && types.get(p.ptrto).metatype() == Metatype::Struct
                    });
                    if is_class_ptr {
                        // If the "this" pointer points to a class, try to preserve the data-type
                        // even though the symbol is not preserved.
                        let eid = self.first_whole_map(sym)?;
                        if !self.entries[eid].is_dynamic() {
                            let addr = *self.entries[eid].addr();
                            self.add_type_recommendation(scope, addr, dt)?;
                        }
                    }
                }
                self.add_recommend_name(scope, sym)?; // This deletes the symbol
            }
        }
        Ok(())
    }

    /// Change the primary mapping of a symbol to a storage address and use point, removing any other
    /// mapping (`remapSymbol`). Returns the new mapping, or the existing one if it already matches.
    ///
    /// # Errors
    /// The symbol has no mapping, or the new mapping is invalid.
    pub fn remap_symbol(
        &mut self,
        scope: ScopeId,
        sym: SymbolId,
        addr: &Address,
        usepoint: &Address,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        let eid = self.first_whole_map(sym)?;
        let entry = &self.entries[eid];
        let size = entry.size();
        if !entry.is_dynamic() && entry.addr() == addr {
            let first_use = entry.first_use_address();
            if usepoint.is_invalid() && first_use.is_invalid() {
                return Ok(eid);
            }
            if first_use == *usepoint {
                return Ok(eid);
            }
        }
        self.remove_symbol_mappings(scope, sym);
        let mut rnglist = RangeList::new();
        if !usepoint.is_invalid() {
            rnglist.insert_range(usepoint.space, usepoint.offset, usepoint.offset);
        }
        self.add_map_internal(scope, sym, vf::MAPPED, addr, 0, size, rnglist, spaces, types)
    }

    /// Make the primary mapping of a symbol dynamic, with a hash and use point, removing any other
    /// mapping (`remapSymbolDynamic`). Returns the new mapping, or the existing one if it matches.
    ///
    /// # Errors
    /// The symbol has no mapping.
    pub fn remap_symbol_dynamic(
        &mut self,
        scope: ScopeId,
        sym: SymbolId,
        hash: u64,
        usepoint: &Address,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        let eid = self.first_whole_map(sym)?;
        let entry = &self.entries[eid];
        let size = entry.size();
        if entry.is_dynamic() && entry.hash() == hash && entry.first_use_address() == *usepoint {
            return Ok(eid);
        }
        self.remove_symbol_mappings(scope, sym);
        let mut rnglist = RangeList::new();
        if !usepoint.is_invalid() {
            rnglist.insert_range(usepoint.space, usepoint.offset, usepoint.offset);
        }
        self.add_dynamic_map_internal(scope, sym, vf::MAPPED, hash, 0, size, rnglist, types)
    }

    /// Shrink a hint so it fits the mapped region of the scope without overlapping another symbol
    /// (`adjustFit`). Returns `false` if that is not possible.
    fn adjust_fit(&self, scope: ScopeId, a: &mut RangeHint, types: &TypeFactory) -> CoreResult<bool> {
        let space = self.local_ref(scope)?.space;
        if a.size == 0 {
            return Ok(false); // Nothing to fit
        }
        if a.is_type_lock() {
            return Ok(false); // Already entered
        }
        let addr = Address::new(space, a.start);
        let mut maxsize = self.scopes[scope].rangetree.longest_fit(&addr, a.size as i64 as u64);
        if maxsize == 0 {
            return Ok(false);
        }
        let tysize = types.get(a.ty).size() as i64 as u64;
        if maxsize < a.size as i64 as u64 {
            // Suggested range doesn't fit
            if maxsize < tysize {
                return Ok(false); // Can't shrink that match
            }
            a.size = maxsize as i32;
        }
        // We want ANY symbol that might be within this range
        let Some(eid) = self.find_overlap(scope, &addr, a.size) else { return Ok(true) };
        let entry = &self.entries[eid];
        if *entry.addr() <= addr {
            // < generally shouldn't be possible
            // == we might want to check for anything in -a- after -entry-
            return Ok(false);
        }
        maxsize = entry.addr().offset.wrapping_sub(a.start);
        if maxsize < tysize {
            return Ok(false); // Can't shrink for this type
        }
        a.size = maxsize as i32;
        Ok(true)
    }

    /// Create a symbol, with a name and data-type chosen for a fitted hint (`createEntry`).
    fn create_entry(
        &mut self,
        scope: ScopeId,
        a: &RangeHint,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
    ) -> CoreResult<()> {
        let space = self.local_ref(scope)?.space;
        let addr = Address::new(space, a.start);
        let usepoint = Address::invalid();
        let mut ct = types.concretize(a.ty)?;
        let align = types.get(ct).align_size();
        let num = a.size.checked_div(align).ok_or_else(|| CoreError::low("Data-type with zero alignment size"))?;
        if num > 1 {
            ct = types.get_type_array(num, ct)?;
        }
        self.add_symbol_at(scope, "", ct, &addr, &usepoint, spaces, types)?;
        Ok(())
    }

    /// Merge the hints of a collection into a definitive set of symbols for the scope
    /// (`restructure`): overlapping or open hints are adjusted into a disjoint cover of the mapped
    /// addresses, and a symbol is created for each element. Returns `true` if overlaps could not be
    /// reconciled.
    ///
    /// # Errors
    /// Locked data-types that cannot be reconciled, or a symbol that cannot be created.
    pub fn restructure(
        &mut self,
        scope: ScopeId,
        state: &mut MapState,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
    ) -> CoreResult<bool> {
        // This implementation does not allow a range to contain both ~0 and 0
        let mut overlap_problems = false;
        if !state.initialize(spaces, types) {
            return Ok(overlap_problems); // No references to stack at all
        }
        let mut cur = *state.next();
        while state.get_next() {
            let mut next = *state.next();
            if next.sstart < cur.sstart + cur.size as i64 {
                // Do the ranges intersect
                if cur.merge(&next, types)? {
                    // Union them
                    overlap_problems = true;
                }
            } else if !cur.attempt_join(&mut next, types)? {
                if cur.range_type == RangeType::Open {
                    cur.size = (next.sstart - cur.sstart) as i32;
                    if cur.size < 0 {
                        cur.size = 0x7fff_ffff; // Maximum size for a data-type
                    }
                }
                if self.adjust_fit(scope, &mut cur, types)? {
                    self.create_entry(scope, &cur, spaces, types)?;
                }
                cur = next;
            }
        }
        // The last range is artificial so we don't build an entry for it
        Ok(overlap_problems)
    }

    /// Mark the symbols that no pointer can alias (`markUnaliased`). Given the starting offsets of
    /// the aliased regions, decide for each symbol of the scope's space whether a pointer might
    /// reach it, using locked data-type information where available (`alias_block_level`) and
    /// otherwise a distance heuristic, and set `nolocalalias` on the others.
    ///
    /// # Errors
    /// The scope is not a local scope.
    pub fn mark_unaliased(
        &mut self,
        scope: ScopeId,
        alias: &[u64],
        alias_block_level: i32,
        types: &TypeFactory,
    ) -> CoreResult<()> {
        let space = self.local_ref(scope)?.space;
        let Some(rangemap) = self.scopes[scope].entry_map(space.index()) else { return Ok(()) };
        let eids: Vec<EntryId> = rangemap.records().collect();
        let ranges: Vec<_> = self.scopes[scope].rangetree.iter().collect();
        let mut range_i = 0;

        let mut aliason = false;
        let mut curalias = 0u64;
        let mut i = 0;
        for eid in eids {
            let entry = &self.entries[eid];
            let curoff = entry.addr().offset.wrapping_add(entry.size() as i64 as u64).wrapping_sub(1);
            let sym = entry.symbol();
            while i < alias.len() && alias[i] <= curoff {
                aliason = true;
                curalias = alias[i];
                i += 1;
            }
            // Aliases shouldn't go thru unmapped regions of the local variables
            while range_i < ranges.len() {
                let rng = &ranges[range_i];
                if rng.space == space {
                    if rng.first > curalias && curoff >= rng.first {
                        aliason = false;
                    }
                    if rng.last >= curoff {
                        break; // Check if symbol past end of mapped range
                    }
                    if rng.last > curalias {
                        // If past end of range AND past last alias offset
                        aliason = false; //    turn aliases off
                    }
                }
                range_i += 1;
            }
            // Test if there is enough distance between symbol and last alias to warrant ignoring the
            // alias. NOTE: this is primarily to reset aliasing between stack parameters and stack locals
            if aliason && curoff.wrapping_sub(curalias) > 0xffff {
                aliason = false;
            }
            if !aliason {
                self.set_attribute(sym, vf::NOLOCALALIAS, types);
            }
            let s = &self.symbols[sym];
            if s.is_type_locked() && alias_block_level != 0 {
                if alias_block_level == 3 {
                    aliason = false; // For this level, all locked data-types block aliases
                } else {
                    let meta = types.get(s.type_id).metatype();
                    if meta == Metatype::Struct {
                        aliason = false; // Only structures block aliases
                    } else if meta == Metatype::Array && alias_block_level > 1 {
                        aliason = false; // Only arrays (and structures) block aliases
                    }
                }
            }
        }
        Ok(())
    }

    /// Give every input varnode in the scope's space that could be a parameter but is not in the
    /// formal prototype a symbol (`fakeInputSymbols`); the formal ones are already in the scope as
    /// category 0. Returns the messages for symbols that could not be created.
    ///
    /// # Errors
    /// The scope is not a local scope, or no unknown data-type of the needed size.
    pub fn fake_input_symbols(
        &mut self,
        scope: ScopeId,
        param_range: &RangeList,
        vbank: &VarnodeBank,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
    ) -> CoreResult<Vec<String>> {
        let space = self.local_ref(scope)?.space;
        let mut warnings = Vec::new();
        let lockedinputs = self.scopes[scope].category_size(category::FUNCTION_PARAMETER as i32);
        let inputs: Vec<VarnodeId> = vbank
            .def_iter(vbank.begin_def_class(DefClass::Input), vbank.end_def_class(DefClass::Input))
            .collect();
        let mut pos = 0;
        while pos < inputs.len() {
            let mut vn = &vbank[inputs[pos]];
            pos += 1;
            let mut locked = vn.is_type_lock();
            let addr = vn.addr();
            if addr.space != space {
                continue;
            }
            // Only allow offsets which can be parameters
            if !param_range.in_range(&addr, 1) {
                continue;
            }
            let mut endpoint = addr.offset.wrapping_add(vn.size() as i64 as u64).wrapping_sub(1);
            while pos < inputs.len() {
                vn = &vbank[inputs[pos]];
                if vn.space() != space {
                    break;
                }
                if endpoint < vn.offset() {
                    break;
                }
                let newendpoint = vn.offset().wrapping_add(vn.size() as i64 as u64).wrapping_sub(1);
                if endpoint < newendpoint {
                    endpoint = newendpoint;
                }
                if vn.is_type_lock() {
                    locked = true;
                }
                pos += 1;
            }
            if !locked {
                let usepoint = Address::invalid();
                // Double check to make sure vn doesn't already have a representative symbol. If the
                // input prototype is locked but one of the types is TYPE_UNKNOWN, then the
                // corresponding varnodes won't get typelocked. `vn` is whichever varnode the scan
                // above stopped on, as in C++.
                if lockedinputs != 0 {
                    let (found, _) = self.query_properties(scope, &vn.addr(), vn.size(), &usepoint);
                    if let Some(e) = found {
                        if self.symbols[self.entries[e].symbol()].category == category::FUNCTION_PARAMETER {
                            continue; // Found a matching symbol
                        }
                    }
                }
                let size = endpoint.wrapping_sub(addr.offset).wrapping_add(1) as i32;
                let ct = types.get_base(size, Metatype::Unknown)?;
                match self.add_symbol_at(scope, "", ct, &addr, &usepoint, spaces, types) {
                    Ok(e) => {
                        let sym = self.entries[e].symbol();
                        self.set_category(scope, sym, category::FAKE_INPUT, 0);
                    }
                    Err(err) => warnings.push(err.to_string()),
                }
            }
        }
        Ok(warnings)
    }

    /// If the return value is passed in a location of the scope's space, assume it is unmapped unless
    /// an alias reaches it, and mark the range not mapped (`checkUnaliasedReturn`). Returns the
    /// warning [`mark_not_mapped`](Self::mark_not_mapped) may issue.
    ///
    /// # Errors
    /// The scope is not a local scope.
    pub fn check_unaliased_return<O: OpView + ?Sized>(
        &mut self,
        scope: ScopeId,
        alias: &[u64],
        first_return_op: Option<OpId>,
        vbank: &VarnodeBank,
        ops: &O,
        spaces: &AddrSpaceManager,
    ) -> CoreResult<Option<String>> {
        let space = self.local_ref(scope)?.space;
        let Some(ret) = first_return_op else { return Ok(None) };
        if ops.num_input(ret) < 2 {
            return Ok(None);
        }
        let Some(vnid) = ops.input(ret, 1) else { return Ok(None) };
        let vn = &vbank[vnid];
        if vn.space() != space {
            return Ok(None);
        }
        // Assume vn is mapped. Cannot check vn->isMapped() as we are in the middle of restructuring.
        let idx = alias.partition_point(|&a| a < vn.offset());
        if let Some(&a) = alias.get(idx) {
            // Alias is greater than or equal to vn offset
            if a <= vn.offset().wrapping_add(vn.size() as i64 as u64).wrapping_sub(1) {
                return Ok(None); // Alias into return storage, don't continue
            }
        }
        self.mark_not_mapped(scope, space, vn.offset(), vn.size(), false, spaces)
    }

    /// Define the scope's symbols from the varnodes of the function (`restructureVarnode`).
    ///
    /// May be called repeatedly during decompilation; it helps propagate data-types. Unaliased
    /// symbols are marked only if `aliasyes` (usually later, to allow removing `INDIRECT` ops).
    /// The sorted alias offsets are returned; if the first is 0 the caller still has to run
    /// `annotateRawStackPtr`, the final step of the C++ method, which needs the function.
    ///
    /// # Errors
    /// The scope is not local, the space has no base register, a symbol cannot be created, or
    /// locked data-types overlap.
    pub fn restructure_varnode<O: OpView + ?Sized, G: GuardView>(
        &mut self,
        scope: ScopeId,
        aliasyes: bool,
        input: &RestructureInput<'_, O, G>,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
    ) -> CoreResult<RestructureOutput> {
        let space = self.local_ref(scope)?.space;
        let mut out = RestructureOutput::default();
        self.clear_unlocked_category(scope, -1, types)?; // Clear out any unlocked entries
        let unknown1 = types.get_base(1, Metatype::Unknown)?;
        // Organize list of ranges to insert
        let mut state = MapState::new(space, &self.scopes[scope].rangetree, input.layout.param_range, unknown1);

        state.gather_varnodes(input.vbank, input.ops, spaces, types)?; // Gather stack type information from varnodes
        let spacebase = find_spacebase_input(input.vbank, spaces, space)?;
        state.gather_open(
            input.vbank,
            input.ops,
            spaces,
            types,
            &input.layout,
            spacebase,
            input.load_guards,
            input.store_guards,
        )?;
        state.gather_symbols(self, spaces, types, self.scopes[scope].entry_map(space.index()));
        self.local_mut(scope)?.open_param_refs = state.has_param_range_hit();
        let overlap = self.restructure(scope, &mut state, spaces, types)?;
        self.local_mut(scope)?.overlap_problems = overlap;

        // At some point, processing mapped input symbols may be folded into the above
        // gather/restructure process, but for now we just define fake symbols so that
        // mark_unaliased will work
        self.clear_unlocked_category(scope, category::FUNCTION_PARAMETER as i32, types)?;
        self.clear_category(scope, category::FAKE_INPUT as i32);
        out.warnings = self.fake_input_symbols(scope, input.layout.param_range, input.vbank, spaces, types)?;

        state.sort_alias();
        if aliasyes {
            self.mark_unaliased(scope, state.alias(), input.alias_block_level, types)?;
            let w = self.check_unaliased_return(
                scope,
                state.alias(),
                input.first_return_op,
                input.vbank,
                input.ops,
                spaces,
            )?;
            out.warnings.extend(w);
        }
        out.alias = state.alias().to_vec();
        Ok(out)
    }

    /// Encode a local scope as a `<localdb>` element (`ScopeLocal::encode`): the space and lock
    /// attributes wrapped around the usual `<scope>` element.
    ///
    /// # Errors
    /// The scope is not local, or encoding fails.
    pub fn encode_local_scope<P: PrototypeCodec + ?Sized>(
        &self,
        scope: ScopeId,
        encoder: &mut dyn Encoder,
        ctx: &DbEncodeContext<'_, P>,
    ) -> CoreResult<()> {
        let l = self.local_ref(scope)?;
        encoder.open_element(ELEM_LOCALDB)?;
        encoder.write_space_indexed(ATTRIB_MAIN, l.space.0 as i32, ctx.spaces.space(l.space).name())?;
        encoder.write_bool(ATTRIB_LOCK, l.range_locked)?;
        self.encode_scope(scope, encoder, ctx)?;
        encoder.close_element(ELEM_LOCALDB)?;
        Ok(())
    }
}

/// Read the attributes of the `<localdb>` wrapper element into a new local scope
/// (`ScopeLocal::decodeWrappingAttributes`).
pub(crate) fn decode_local_wrapping(
    scope: &mut Scope,
    decoder: &dyn Decoder,
    spaces: &AddrSpaceManager,
) -> CoreResult<()> {
    let ScopeBacking::Local(l) = &mut scope.backing else {
        return Err(CoreError::low("Scope is not a local scope"));
    };
    l.range_locked = false;
    if decoder.read_bool_with_id(ATTRIB_LOCK)? {
        l.range_locked = true;
    }
    l.space = spaces.decode_space_ref_with_id(decoder, ATTRIB_MAIN)?;
    Ok(())
}
