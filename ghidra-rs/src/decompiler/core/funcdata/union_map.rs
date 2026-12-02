//! `Funcdata::applyUnionFacet`: put the union-resolution that a `UnionFacetSymbol` forces into the
//! function's cache.
//!
//! The cache itself (`ResolvedUnion`, `ResolveEdge`, `UnionResolutionCache`) and its methods are
//! task DY's (`core/ir/union_resolve.rs`, provided by [`UnionContext`]); `Funcdata` owns the cache
//! and [`FuncOpContext`](super::FuncOpContext) is its `UnionContext`.

use crate::decompiler::core::database::{EntryId, SymbolKind};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{DynamicHash, ResolvedUnion, UnionContext};
use crate::decompiler::core::types::Metatype;

use super::FuncOpContext;

impl FuncOpContext<'_, '_, '_> {
    /// Apply a union-facet symbol: force the field it names at the place its hash identifies
    /// (`applyUnionFacet`). Returns `true` if the cache changed.
    ///
    /// # Errors
    /// The symbol is not a union facet or a resolution cannot be built.
    pub fn apply_union_facet(&mut self, entry: EntryId) -> CoreResult<bool> {
        let sym = self.env.db.symbol(self.env.db.entry(entry).symbol());
        let SymbolKind::UnionFacet { field_num, addr_based } = *sym.kind() else {
            return Err(CoreError::low("Symbol is not a union facet"));
        };
        let sym_type = sym.type_id();
        let (hash, use_addr) = (self.env.db.entry(entry).hash(), self.env.db.entry(entry).first_use_address());
        let slot = DynamicHash::get_slot_from_hash(hash);
        if addr_based {
            let mut resolve = ResolvedUnion::with_field(self.env.types, sym_type, field_num)?;
            resolve.set_lock(true);
            return Ok(self.set_address_based_union_field(sym_type, &use_addr, resolve));
        }
        let mut dhash = DynamicHash::new();
        let Some(op) = dhash.find_op(&self.fd.graph.ir, self.env.arch.spaces(), &use_addr, hash) else {
            return Ok(false);
        };
        if let Some(res) = self.get_union_resolution(sym_type, op, slot) {
            if res.field_num() == field_num {
                return Ok(false);
            }
        }
        let o = &self.fd.graph.ir.obank[op];
        let vn = if slot < 0 { o.output() } else { o.input(slot as usize) }
            .ok_or_else(|| CoreError::low("Facing varnode does not exist"))?;
        let mut unres_type = sym_type;
        let dt = self.fd.graph.ir.vbank[vn].ty();
        let d = self.env.types.get(dt);
        let matches_parent = match d.metatype() {
            Metatype::Ptr => d.as_pointer().is_some_and(|p| p.ptrto == unres_type),
            Metatype::PartialStruct => d.as_partial_struct().is_some_and(|p| p.container == unres_type),
            Metatype::PartialUnion => d.as_partial_union().is_some_and(|p| p.container == unres_type),
            _ => false,
        };
        if matches_parent {
            unres_type = dt;
        }
        let mut resolve = ResolvedUnion::with_field(self.env.types, unres_type, field_num)?;
        resolve.set_lock(true);
        self.set_union_field(unres_type, op, slot, resolve);
        Ok(true)
    }
}
