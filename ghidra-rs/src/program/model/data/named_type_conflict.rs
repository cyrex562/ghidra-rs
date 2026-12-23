//! Conflict naming for the named types of a program's data type store: what
//! `DataTypeManagerDB.resolve(dataType, DWARFDataTypeConflictHandler.INSTANCE)` does when the
//! category already holds a type of the name the added type has.
//!
//! # Rust shape
//!
//! Java resolves a type against the live `DataTypeDB` objects of the manager. The named types of
//! the store here are plain [`NamedTypeDefinition`] values (see [`NamedTypeStore`]), so the same
//! decisions are made over values: [`NamedTypeStore::resolve`] answers the name the added type
//! ends up under -- its own, the name of an equivalent type already there, or a `.conflict` name
//! -- and the caller names the type by it.
//!
//! The parts of Java ported, in the order `resolve` runs them:
//!
//! 1. `findEquivalentDataTypeSameLocation`: an existing type of the same category whose name is
//!    the added name, or the added name with a conflict suffix, and that is equivalent
//!    (`TypedefDB.isEquivalent`: a typedef is equivalent when its target is the same, or when the
//!    handler would use the existing type) is the type.
//! 2. `findDataTypeSameLocation`: otherwise the existing type of the same kind (the type of the
//!    exact name if it is of the kind, else the first related by name) is the conflict.
//! 3. `DWARFDataTypeConflictHandler.resolveConflict`: use the existing type, replace it, or
//!    `RENAME_AND_ADD`, where the new type takes `getUnusedConflictName` -- `name.conflict`, then
//!    `name.conflict1`, `name.conflict2`, ...
//!
//! The handler's comparison is [`NamedTypeStore::resolve_conflict`]: typedefs are unwrapped on
//! either side (`doRelaxedCompare`), pointers, arrays and function definitions compare their
//! parts, and structures and unions match by size and by their defined components being a subset
//! of the other's (`isStructurePart`, `isUnionPart`).
//!
//! Not ported: the delayed `conflictQueue` pass of `DataTypeManagerDB`, which looks again for an
//! equivalent type once a conflict type's components have been resolved. A typedef's target is
//! complete when the typedef is resolved, so that pass cannot change a typedef's name.

use std::collections::{HashMap, HashSet};

use once_cell::sync::Lazy;
use regex::Regex;

use super::data_type_conflict_handler::ConflictResult;
use super::function_definition_value::{
    CompositeValue, ComponentValue, FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, SignatureDataType,
};
use super::named_type_store::NamedTypeStore;

/// `DataType.CONFLICT_SUFFIX`.
pub const CONFLICT_SUFFIX: &str = ".conflict";

/// The character that ends the real category path of a *provisional* type: a type of a DWARF import
/// session that is not in the store yet. Java compares the "impl" types of the graph being resolved
/// with the types in the manager; here such a type is a [`NamedTypeDefinition`] in a
/// [`PendingTypes`] map, named by a category path made unique by this character and a number
/// (`/DWARF/stdio.h` is `/DWARF/stdio.h\u{1}7`), so that two types of one name in one session stay
/// apart until [`NamedTypeStore::decide`] gives each its final name.
pub const PROVISIONAL_MARK: char = '\u{1}';

/// The types of a resolve in progress, by (provisional category path, name): the "impl" side of the
/// comparison [`NamedTypeStore::decide`] makes.
pub type PendingTypes = HashMap<(String, String), NamedTypeDefinition>;

/// Whether the category path is a provisional one (see [`PROVISIONAL_MARK`]).
pub fn is_provisional(category: &str) -> bool {
    category.contains(PROVISIONAL_MARK)
}

/// The real category path of a possibly provisional one.
pub fn plain_category(category: &str) -> &str {
    category.split(PROVISIONAL_MARK).next().unwrap_or(category)
}

/// What [`NamedTypeStore::decide`] decided for an added type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveDecision {
    /// An existing type of this name is used; the added type is discarded.
    UseExisting(String),
    /// The added type replaces the existing type of this name (its definition is filed there).
    ReplaceExisting(String),
    /// The added type is new, filed under this name (the type's own, or a `.conflict` name).
    Create(String),
}

static BASE_DATATYPE_CONFLICT_PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(&format!("{}(_?\\d+)?$", regex::escape(CONFLICT_SUFFIX))).expect("a valid pattern"));

/// How deep a chain of typedefs is followed before it is taken for a loop.
const MAX_TYPEDEF_DEPTH: usize = 64;

/// `DataTypeUtilities.getNameWithoutConflict(String)` for the name of a named type (one with no
/// pointer or array decoration): the name with a trailing `.conflict` and its optional number
/// removed.
pub fn get_name_without_conflict(name: &str) -> String {
    BASE_DATATYPE_CONFLICT_PATTERN.replace_all(name, "").into_owned()
}

/// The conflict names of the base name `base`, in the order `getUnusedConflictName` tries them:
/// `base`, `base.conflict`, `base.conflict1`, `base.conflict2`, ...
fn conflict_name(base: &str, count: usize) -> String {
    match count {
        0 => base.to_string(),
        1 => format!("{base}{CONFLICT_SUFFIX}"),
        n => format!("{base}{CONFLICT_SUFFIX}{}", n - 1),
    }
}

/// The kind a stored definition is, as `isSameKindDataType` tells types apart.
fn kind_of(definition: &NamedTypeDefinition) -> NamedTypeKind {
    match definition {
        NamedTypeDefinition::Typedef { .. } => NamedTypeKind::Typedef,
        NamedTypeDefinition::FunctionDefinition(_) => NamedTypeKind::FunctionDefinition,
        NamedTypeDefinition::Structure(_) => NamedTypeKind::Structure,
        NamedTypeDefinition::Union(_) => NamedTypeKind::Union,
        NamedTypeDefinition::Enum { .. } => NamedTypeKind::Enum,
    }
}

/// `Composite.isNotYetDefined`: a composite with no size and no components.
fn is_not_yet_defined(composite: &CompositeValue) -> bool {
    composite.length == 0 && composite.components.is_empty()
}

/// `isCompositeDefault`: empty or with no defined components.
fn is_composite_default(composite: &CompositeValue) -> bool {
    is_not_yet_defined(composite) || composite.components.is_empty()
}

/// `isSizeCompatible(src, target)`: whether `src` can overwrite `target` based on size.
fn is_size_compatible(src: &CompositeValue, target: &CompositeValue) -> bool {
    is_not_yet_defined(target) || src.length == target.length
}

/// A comparison in progress: the store the types are looked up in, and the (added, existing)
/// pairs already compared, which stop a recursive type from being compared forever
/// (`visitedDataTypes`).
struct Comparison<'a> {
    store: &'a NamedTypeStore,
    pending: &'a PendingTypes,
    visited: HashSet<(SignatureDataType, SignatureDataType)>,
}

impl Comparison<'_> {
    /// The definition of a named type: a provisional one is a pending type, any other is in the store.
    fn lookup(&self, category: &str, name: &str) -> Option<&NamedTypeDefinition> {
        if is_provisional(category) {
            self.pending.get(&(category.to_string(), name.to_string()))
        } else {
            self.store.get(category, name)
        }
    }

    /// The type a typedef named by `sig` stands for, when `sig` names a typedef of the store.
    fn typedef_target(&self, sig: &SignatureDataType) -> Option<&SignatureDataType> {
        let SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } = sig else { return None };
        match self.lookup(category, name) {
            Some(NamedTypeDefinition::Typedef { target, .. }) => Some(target),
            _ => None,
        }
    }

    fn composite_of(&self, sig: &SignatureDataType) -> Option<&NamedTypeDefinition> {
        let SignatureDataType::Named { kind: NamedTypeKind::Structure | NamedTypeKind::Union, category, name } = sig else {
            return None;
        };
        self.lookup(category, name)
    }

    fn function_definition_of(&self, sig: &SignatureDataType) -> Option<&FunctionDefinitionValue> {
        let SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, category, name } = sig else { return None };
        match self.lookup(category, name) {
            Some(NamedTypeDefinition::FunctionDefinition(definition)) => Some(definition),
            _ => None,
        }
    }

    /// `doRelaxedCompare`: typedefs are skipped, asymmetrically if need be, to compare the types
    /// they hide.
    fn relaxed(&mut self, added: &SignatureDataType, existing: &SignatureDataType, depth: usize) -> ConflictResult {
        if depth > MAX_TYPEDEF_DEPTH {
            return ConflictResult::RenameAndAdd;
        }
        if let Some(target) = self.typedef_target(added) {
            let target = target.clone();
            return self.relaxed(&target, existing, depth + 1);
        }
        if let Some(target) = self.typedef_target(existing) {
            let target = target.clone();
            return self.relaxed(added, &target, depth + 1);
        }
        self.strict(added, existing, depth)
    }

    /// `doStrictCompare`: the types themselves are compared; their contents with relaxed typedef
    /// checking.
    fn strict(&mut self, added: &SignatureDataType, existing: &SignatureDataType, depth: usize) -> ConflictResult {
        if added == existing || !self.visited.insert((added.clone(), existing.clone())) {
            return ConflictResult::UseExisting;
        }
        if let (Some(existing_def), Some(added_def)) = (self.composite_of(existing), self.composite_of(added)) {
            let (existing_def, added_def) = (existing_def.clone(), added_def.clone());
            return self.compare_composites(&added_def, &existing_def, depth);
        }
        match (added, existing) {
            (
                SignatureDataType::Array { element: added_element, count: added_count },
                SignatureDataType::Array { element: existing_element, count: existing_count },
            ) => {
                if added_count != existing_count {
                    return ConflictResult::RenameAndAdd;
                }
                self.relaxed(added_element, existing_element, depth + 1)
            }
            (
                SignatureDataType::Pointer { target: added_target, .. },
                SignatureDataType::Pointer { target: existing_target, .. },
            ) => match (added_target, existing_target) {
                (Some(added_target), Some(existing_target)) => self.relaxed(added_target, existing_target, depth + 1),
                (None, None) => ConflictResult::UseExisting,
                _ => ConflictResult::RenameAndAdd,
            },
            _ => {
                if let (Some(added_def), Some(existing_def)) =
                    (self.function_definition_of(added), self.function_definition_of(existing))
                {
                    let (added_def, existing_def) = (added_def.clone(), existing_def.clone());
                    return self.compare_function_definitions(&added_def, &existing_def, depth);
                }
                if self.is_equivalent_named(added, existing) {
                    ConflictResult::UseExisting
                } else {
                    ConflictResult::RenameAndAdd
                }
            }
        }
    }

    /// `compareFuncDef`.
    fn compare_function_definitions(
        &mut self,
        added: &FunctionDefinitionValue,
        existing: &FunctionDefinitionValue,
        depth: usize,
    ) -> ConflictResult {
        if self.relaxed(&added.return_type, &existing.return_type, depth + 1) == ConflictResult::RenameAndAdd {
            return ConflictResult::RenameAndAdd;
        }
        if added.parameters.len() != existing.parameters.len() {
            return ConflictResult::RenameAndAdd;
        }
        for (added_param, existing_param) in added.parameters.iter().zip(&existing.parameters) {
            if self.relaxed(&added_param.data_type, &existing_param.data_type, depth + 1) == ConflictResult::RenameAndAdd {
                return ConflictResult::RenameAndAdd;
            }
        }
        ConflictResult::UseExisting
    }

    /// The composite arm of `doStrictCompare`.
    fn compare_composites(&mut self, added: &NamedTypeDefinition, existing: &NamedTypeDefinition, depth: usize) -> ConflictResult {
        let (Some(added_body), Some(existing_body)) = (composite_body(added), composite_body(existing)) else {
            return ConflictResult::RenameAndAdd;
        };
        // adding a default/empty data type
        if is_composite_default(added_body) && is_size_compatible(existing_body, added_body) {
            return ConflictResult::UseExisting;
        }
        // the existing type is a default/empty data type
        if is_composite_default(existing_body) && is_size_compatible(added_body, existing_body) {
            return ConflictResult::ReplaceExisting;
        }
        // the added type is part of the existing type first, for more USE_EXISTINGs
        if self.is_composite_part(existing, added, depth) {
            return ConflictResult::UseExisting;
        }
        if self.is_composite_part(added, existing, depth) {
            return ConflictResult::ReplaceExisting;
        }
        ConflictResult::RenameAndAdd
    }

    /// `isCompositePart`.
    fn is_composite_part(&mut self, full: &NamedTypeDefinition, part: &NamedTypeDefinition, depth: usize) -> bool {
        match (full, part) {
            (NamedTypeDefinition::Structure(full), NamedTypeDefinition::Structure(part)) => {
                self.is_structure_part(full, part, depth)
            }
            (NamedTypeDefinition::Union(full), NamedTypeDefinition::Union(part)) => self.is_union_part(full, part, depth),
            _ => false,
        }
    }

    /// `isUnionPart`: every defined component of `part` is in `full` under the same name and has
    /// a compatible type; order is ignored, and an unnamed component is named for its ordinal.
    fn is_union_part(&mut self, full: &CompositeValue, part: &CompositeValue, depth: usize) -> bool {
        if full.length < part.length {
            return false;
        }
        let name_of = |component: &ComponentValue| {
            component.field_name.clone().unwrap_or_else(|| format!("field{}", component.ordinal))
        };
        for component in &part.components {
            let name = name_of(component);
            let Some(full_component) = full.components.iter().rev().find(|c| name_of(c) == name) else { return false };
            if self.relaxed(&component.data_type, &full_component.data_type, depth + 1) == ConflictResult::RenameAndAdd {
                return false;
            }
        }
        true
    }

    /// `isStructurePart`: the structures are the same length and every defined component of
    /// `part` that has a length is in `full` at its offset, with its name and a compatible type.
    fn is_structure_part(&mut self, full: &CompositeValue, part: &CompositeValue, depth: usize) -> bool {
        if full.length != part.length {
            return false;
        }
        for part_component in &part.components {
            if part_component.length == 0 && part_component.bit_field.is_none() {
                // don't try to match zero length fields
                continue;
            }
            let full_component = match part_component.bit_field {
                Some(part_bits) => full.components.iter().find(|c| {
                    c.offset == part_component.offset && c.bit_field == Some(part_bits)
                }),
                None => full
                    .components
                    .iter()
                    .find(|c| c.offset == part_component.offset && c.bit_field.is_none() && c.length != 0),
            };
            let Some(full_component) = full_component else { return false };
            if full_component.offset != part_component.offset || full_component.field_name != part_component.field_name {
                return false;
            }
            if !self.is_member_field_partially_compatible(full_component, part_component, depth) {
                return false;
            }
        }
        true
    }

    /// `isMemberFieldPartiallyCompatible`.
    fn is_member_field_partially_compatible(
        &mut self,
        full: &ComponentValue,
        part: &ComponentValue,
        depth: usize,
    ) -> bool {
        match self.relaxed(&part.data_type, &full.data_type, depth + 1) {
            ConflictResult::RenameAndAdd => false,
            ConflictResult::ReplaceExisting => full.length >= part.length,
            ConflictResult::UseExisting => true,
        }
    }
}

fn composite_body(definition: &NamedTypeDefinition) -> Option<&CompositeValue> {
    match definition {
        NamedTypeDefinition::Structure(body) | NamedTypeDefinition::Union(body) => Some(body),
        _ => None,
    }
}

impl Comparison<'_> {
    /// `DataType.isEquivalent` of two types that name something of the store the comparison above
    /// does not look into: the same kind of type of the same category, whose names are equal ignoring
    /// a conflict suffix (`DataTypeUtilities.equalsIgnoreConflict`), and, when the store has both,
    /// whose definitions are equal.
    fn is_equivalent_named(&self, added: &SignatureDataType, existing: &SignatureDataType) -> bool {
        let (
            SignatureDataType::Named { kind: added_kind, category: added_category, name: added_name },
            SignatureDataType::Named { kind: existing_kind, category: existing_category, name: existing_name },
        ) = (added, existing)
        else {
            return false;
        };
        if added_kind != existing_kind
            || plain_category(added_category) != plain_category(existing_category)
            || get_name_without_conflict(added_name) != get_name_without_conflict(existing_name)
        {
            return false;
        }
        match (self.lookup(added_category, added_name), self.lookup(existing_category, existing_name)) {
            (Some(added_def), Some(existing_def)) => added_def == existing_def,
            _ => false,
        }
    }
}

impl NamedTypeStore {
    /// `DWARFDataTypeConflictHandler.resolveConflict(addedDataType, existingDataType)`: what to do
    /// with `added`, a type whose name `existing` already has.
    pub fn resolve_conflict(&self, added: &NamedTypeDefinition, existing: &NamedTypeDefinition) -> ConflictResult {
        self.resolve_conflict_with(&PendingTypes::new(), added, existing)
    }

    /// [`resolve_conflict`](Self::resolve_conflict) where `added` (and the types of the store that
    /// were filed with it) may name the provisional types of `pending`.
    pub fn resolve_conflict_with(
        &self,
        pending: &PendingTypes,
        added: &NamedTypeDefinition,
        existing: &NamedTypeDefinition,
    ) -> ConflictResult {
        self.resolve_conflict_between(pending, None, added, existing)
    }

    /// [`resolve_conflict_with`](Self::resolve_conflict_with) where `roots` are the types `added` and
    /// `existing` are the definitions of (as a signature names them): `resolveConflict` is
    /// `doStrictCompare` of the two types, which records the pair as visited first, so that a type
    /// whose own definition names itself (a function pointer member taking a pointer to the
    /// structure) compares the pair once and not again from inside.
    fn resolve_conflict_between(
        &self,
        pending: &PendingTypes,
        roots: Option<(SignatureDataType, SignatureDataType)>,
        added: &NamedTypeDefinition,
        existing: &NamedTypeDefinition,
    ) -> ConflictResult {
        let mut comparison = Comparison { store: self, pending, visited: HashSet::new() };
        if let Some(roots) = roots {
            comparison.visited.insert(roots);
        }
        match (added, existing) {
            (
                NamedTypeDefinition::Typedef { target: added_target, .. },
                NamedTypeDefinition::Typedef { target: existing_target, .. },
            ) => comparison.relaxed(added_target, existing_target, 0),
            (NamedTypeDefinition::Structure(_), NamedTypeDefinition::Structure(_))
            | (NamedTypeDefinition::Union(_), NamedTypeDefinition::Union(_)) => comparison.compare_composites(added, existing, 0),
            (NamedTypeDefinition::FunctionDefinition(added), NamedTypeDefinition::FunctionDefinition(existing)) => {
                comparison.compare_function_definitions(added, existing, 0)
            }
            _ if added == existing => ConflictResult::UseExisting,
            _ => ConflictResult::RenameAndAdd,
        }
    }

    /// `getUnusedConflictName`: the name of `base` not used in `category`: `base` itself, else
    /// `base.conflict`, `base.conflict1`, `base.conflict2`, ...
    pub fn get_unused_conflict_name(&self, category: &str, base: &str) -> String {
        let base = get_name_without_conflict(base);
        (0..).map(|count| conflict_name(&base, count)).find(|name| !self.contains(category, name)).expect("an unused name")
    }

    /// The types of `category` called `name` or one of its conflict variants, in the order
    /// `name`, `name.conflict`, `name.conflict1`, ... (`getDataTypesByBaseName`).
    fn related_by_name(&self, category: &str, name: &str) -> Vec<String> {
        let base = get_name_without_conflict(name);
        (0..)
            .map(|count| conflict_name(&base, count))
            .take_while(|candidate| self.contains(category, candidate) || candidate == &base)
            .filter(|candidate| self.contains(category, candidate))
            .collect()
    }

    /// `isEquivalent(existing, added, handler)` under the DWARF handler: a structure, union,
    /// function definition or typedef is equivalent when the handler would use the existing type
    /// (or the definitions are equal); any other type when its definition is.
    fn is_equivalent_under_handler(
        &self,
        pending: &PendingTypes,
        roots: (SignatureDataType, SignatureDataType),
        added: &NamedTypeDefinition,
        existing: &NamedTypeDefinition,
    ) -> bool {
        match (added, existing) {
            (NamedTypeDefinition::Typedef { target: a, .. }, NamedTypeDefinition::Typedef { target: e, .. }) => {
                a == e || self.resolve_conflict_between(pending, Some(roots), added, existing) == ConflictResult::UseExisting
            }
            (NamedTypeDefinition::Structure(_), NamedTypeDefinition::Structure(_))
            | (NamedTypeDefinition::Union(_), NamedTypeDefinition::Union(_))
            | (NamedTypeDefinition::FunctionDefinition(_), NamedTypeDefinition::FunctionDefinition(_)) => {
                added == existing || self.resolve_conflict_between(pending, Some(roots), added, existing) == ConflictResult::UseExisting
            }
            _ => added == existing,
        }
    }

    /// `DataTypeManagerDB.resolve(dataType, DWARFDataTypeConflictHandler.INSTANCE)`, the decision
    /// part: what becomes of the added type `definition`, of `category` and `name`, given the types
    /// of the store (`pending` holds the provisional types `definition` may name).
    ///
    /// That is the existing type the added one is equivalent to, or that the handler decides to use
    /// (or to replace), else a new type, under `name` when nothing is there or a `.conflict` name
    /// when the handler renames the added type.
    pub fn decide(&self, pending: &PendingTypes, category: &str, name: &str, definition: &NamedTypeDefinition) -> ResolveDecision {
        self.decide_as(pending, category, name, definition)
    }

    /// [`decide`](Self::decide) of the type the signatures name by `added_category` (a provisional
    /// category path for a type of an import session) and `name`: the comparison needs that to know
    /// when a type's definition names the type itself.
    pub fn decide_as(&self, pending: &PendingTypes, added_category: &str, name: &str, definition: &NamedTypeDefinition) -> ResolveDecision {
        let category = plain_category(added_category);
        let kind = kind_of(definition);
        let roots = |existing_name: &str| {
            (
                SignatureDataType::Named { kind, category: added_category.to_string(), name: name.to_string() },
                SignatureDataType::Named { kind, category: category.to_string(), name: existing_name.to_string() },
            )
        };
        // findEquivalentDataTypeSameLocation: the exact name first, then every related name
        let exact = self.get(category, name).cloned();
        if let Some(existing) = &exact {
            if self.is_equivalent_under_handler(pending, roots(name), definition, existing) {
                return ResolveDecision::UseExisting(name.to_string());
            }
        }
        let related = self.related_by_name(category, name);
        for candidate in &related {
            if candidate == name {
                continue;
            }
            if self.get(category, candidate).is_some_and(|existing| self.is_equivalent_under_handler(pending, roots(candidate), definition, existing)) {
                return ResolveDecision::UseExisting(candidate.clone());
            }
        }

        // findDataTypeSameLocation: the existing type of the same kind, else any
        let same_kind = |store: &Self, candidate: &str| store.get(category, candidate).is_some_and(|d| kind_of(d) == kind);
        let existing_name = if exact.as_ref().is_some_and(|d| kind_of(d) == kind) {
            Some(name.to_string())
        } else {
            related
                .iter()
                .find(|candidate| same_kind(self, candidate))
                .cloned()
                .or_else(|| exact.is_some().then(|| name.to_string()))
                .or_else(|| related.first().cloned())
        };
        let Some(existing_name) = existing_name else {
            // nothing of the name: the type keeps its name
            return ResolveDecision::Create(name.to_string());
        };
        let existing = self.get(category, &existing_name).cloned().expect("the existing type is in the store");
        match self.resolve_conflict_between(pending, Some(roots(&existing_name)), definition, &existing) {
            ConflictResult::UseExisting => ResolveDecision::UseExisting(existing_name),
            ConflictResult::ReplaceExisting => ResolveDecision::ReplaceExisting(existing_name),
            ConflictResult::RenameAndAdd => ResolveDecision::Create(self.get_unused_conflict_name(category, name)),
        }
    }

    /// [`decide`](Self::decide) for a type that names no provisional type, carried out: files
    /// `definition` and answers the name it is filed under.
    ///
    /// That is `name` when nothing else is there, the name of an equivalent type already there,
    /// the name of the existing type the handler decides to use (the definition of which is kept),
    /// or a `.conflict` name when the handler renames the added type. When the handler replaces
    /// the existing type, `definition` is filed under the existing name.
    pub fn resolve(&mut self, category: &str, name: &str, definition: NamedTypeDefinition) -> String {
        match self.decide(&PendingTypes::new(), category, name, &definition) {
            ResolveDecision::UseExisting(name) => name,
            ResolveDecision::ReplaceExisting(name) | ResolveDecision::Create(name) => {
                self.insert(category, &name, definition);
                name
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::data::function_definition_value::ParameterValue;

    fn builtin(name: &str) -> SignatureDataType {
        SignatureDataType::BuiltIn(name.to_string())
    }

    fn typedef(target: SignatureDataType, length: i32) -> NamedTypeDefinition {
        NamedTypeDefinition::Typedef { target, length }
    }

    fn named(kind: NamedTypeKind, category: &str, name: &str) -> SignatureDataType {
        SignatureDataType::Named { kind, category: category.to_string(), name: name.to_string() }
    }

    fn component(ordinal: i32, offset: i32, name: &str, data_type: SignatureDataType, length: i32) -> ComponentValue {
        ComponentValue { ordinal, offset, field_name: Some(name.to_string()), data_type, length, bit_field: None }
    }

    fn structure(length: i32, components: Vec<ComponentValue>) -> NamedTypeDefinition {
        NamedTypeDefinition::Structure(CompositeValue { length, alignment: 1, components })
    }

    #[test]
    fn names_lose_their_conflict_suffix() {
        assert_eq!(get_name_without_conflict("value_type"), "value_type");
        assert_eq!(get_name_without_conflict("value_type.conflict"), "value_type");
        assert_eq!(get_name_without_conflict("value_type.conflict1"), "value_type");
        assert_eq!(get_name_without_conflict("value_type.conflict_12"), "value_type");
        // only a trailing suffix goes
        assert_eq!(get_name_without_conflict("a.conflict.b"), "a.conflict.b");
        assert_eq!(get_name_without_conflict("conflicts"), "conflicts");
    }

    #[test]
    fn a_type_alone_in_its_category_keeps_its_name() {
        let mut store = NamedTypeStore::new();
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("char"), 1)), "value_type");
        assert_eq!(store.get("/DWARF", "value_type"), Some(&typedef(builtin("char"), 1)));
        // the same name in another category does not conflict
        assert_eq!(store.resolve("/DWARF/x", "value_type", typedef(builtin("int"), 4)), "value_type");
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn the_first_conflict_is_dot_conflict_and_the_second_dot_conflict1() {
        let mut store = NamedTypeStore::new();
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("char"), 1)), "value_type");
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("wchar16"), 2)), "value_type.conflict");
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("wchar32"), 4)), "value_type.conflict1");
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("long"), 8)), "value_type.conflict2");
        assert_eq!(store.get("/DWARF", "value_type.conflict1"), Some(&typedef(builtin("wchar32"), 4)));
        assert_eq!(store.get("/DWARF", "value_type"), Some(&typedef(builtin("char"), 1)));
        assert_eq!(store.len(), 4);
    }

    #[test]
    fn an_equivalent_type_is_reused_without_a_conflict() {
        let mut store = NamedTypeStore::new();
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("char"), 1)), "value_type");
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("wchar16"), 2)), "value_type.conflict");
        // the same as the type of the exact name
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("char"), 1)), "value_type");
        // and the same as a conflict type, which is found by the related names
        assert_eq!(store.resolve("/DWARF", "value_type", typedef(builtin("wchar16"), 2)), "value_type.conflict");
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn a_typedef_whose_target_is_a_typedef_of_the_same_type_is_equivalent() {
        let mut store = NamedTypeStore::new();
        store.insert("/DWARF", "uint", typedef(builtin("uint"), 4));
        // relaxed compare unwraps typedefs: `typedef uint size_type` after `typedef int size_type`
        // is a conflict only when the types underneath differ
        assert_eq!(store.resolve("/DWARF", "size_type", typedef(builtin("uint"), 4)), "size_type");
        let through = typedef(named(NamedTypeKind::Typedef, "/DWARF", "uint"), 4);
        assert_eq!(store.resolve("/DWARF", "size_type", through), "size_type");
        let other = typedef(builtin("ulong"), 8);
        assert_eq!(store.resolve("/DWARF", "size_type", other), "size_type.conflict");
    }

    #[test]
    fn pointers_and_arrays_compare_their_targets() {
        let mut store = NamedTypeStore::new();
        let pointer = |target: &str| SignatureDataType::Pointer { target: Some(Box::new(builtin(target))), length: 8 };
        assert_eq!(store.resolve("/", "p", typedef(pointer("char"), 8)), "p");
        assert_eq!(store.resolve("/", "p", typedef(pointer("char"), 8)), "p");
        assert_eq!(store.resolve("/", "p", typedef(pointer("int"), 8)), "p.conflict");
        let array = |count: i32| SignatureDataType::Array { element: Box::new(builtin("char")), count };
        assert_eq!(store.resolve("/", "a", typedef(array(4), 4)), "a");
        assert_eq!(store.resolve("/", "a", typedef(array(5), 5)), "a.conflict");
    }

    /// `resolveConflict` is `doStrictCompare` of the two types, which records the pair as visited before it
    /// compares anything. libunwind's and libc++abi's `_Unwind_Exception` name themselves through the cleanup
    /// function; a comparison of the pair made again from inside would answer `USE_EXISTING` for the member
    /// types already compared, and the structure with the extra member would replace the other. The two are
    /// kept apart, as stock Ghidra keeps them (the second is `_Unwind_Exception.conflict`).
    #[test]
    fn a_structure_that_names_itself_is_not_compared_again_from_inside() {
        let pointer = |target: SignatureDataType| SignatureDataType::Pointer { target: Some(Box::new(target)), length: 4 };
        let word = named(NamedTypeKind::Typedef, "/DWARF", "Word");
        let function = |category: &str, exception: SignatureDataType| {
            NamedTypeDefinition::FunctionDefinition(FunctionDefinitionValue {
                name: "cleanup_fn".into(),
                category: category.into(),
                comment: None,
                return_type: builtin("void"),
                parameters: vec![ParameterValue { name: String::new(), data_type: pointer(exception), comment: None }],
                has_var_args: false,
                has_no_return: false,
                calling_convention: "default".into(),
            })
        };
        let exception = named(NamedTypeKind::Structure, "/DWARF", "Exc");
        let mut store = NamedTypeStore::new();
        store.insert("/DWARF", "Word", typedef(builtin("uint"), 4));
        store.insert("/DWARF", "Cleanup", typedef(pointer(named(NamedTypeKind::FunctionDefinition, "/DWARF", "cleanup_fn")), 4));
        store.insert("/DWARF", "cleanup_fn", function("/DWARF", exception));
        store.insert(
            "/DWARF",
            "Exc",
            structure(
                32,
                vec![
                    component(0, 0, "class", builtin("ulonglong"), 8),
                    component(1, 8, "cleanup", named(NamedTypeKind::Typedef, "/DWARF", "Cleanup"), 4),
                    component(2, 12, "private_1", word.clone(), 4),
                    component(3, 16, "private_2", word, 4),
                ],
            ),
        );

        let category = format!("/DWARF{PROVISIONAL_MARK}1");
        let function_category = format!("/DWARF{PROVISIONAL_MARK}3");
        let added = structure(
            32,
            vec![
                component(0, 0, "class", builtin("ulonglong"), 8),
                component(1, 8, "cleanup", pointer(named(NamedTypeKind::FunctionDefinition, &function_category, "cleanup_fn")), 4),
                // libunwind spells the word type `uintptr_t`, a built-in that is not the `uint` the typedef stands for
                component(2, 12, "private_1", builtin("uintptr_t"), 4),
                component(3, 16, "private_2", builtin("uintptr_t"), 4),
                component(4, 20, "reserved", SignatureDataType::Array { element: Box::new(builtin("uint")), count: 3 }, 12),
            ],
        );
        let mut pending = PendingTypes::new();
        pending.insert((category.clone(), "Exc".to_string()), added.clone());
        pending.insert(
            (function_category.clone(), "cleanup_fn".to_string()),
            function(&function_category, named(NamedTypeKind::Structure, &category, "Exc")),
        );
        assert_eq!(store.decide_as(&pending, &category, "Exc", &added), ResolveDecision::Create("Exc.conflict".to_string()));
    }

    #[test]
    fn a_typedef_conflicts_with_a_structure_of_its_name() {
        let mut store = NamedTypeStore::new();
        store.insert("/DWARF", "node", structure(8, vec![component(0, 0, "next", builtin("long"), 8)]));
        assert_eq!(store.resolve("/DWARF", "node", typedef(builtin("int"), 4)), "node.conflict");
        assert!(matches!(store.get("/DWARF", "node"), Some(NamedTypeDefinition::Structure(_))));
    }

    #[test]
    fn the_existing_type_of_the_same_kind_is_the_conflict() {
        let mut store = NamedTypeStore::new();
        // a structure at the exact name, a typedef as its conflict twin
        store.insert("/DWARF", "node", structure(8, vec![component(0, 0, "next", builtin("long"), 8)]));
        store.insert("/DWARF", "node.conflict", typedef(builtin("int"), 4));
        // the added typedef is equivalent to the conflict twin
        assert_eq!(store.resolve("/DWARF", "node", typedef(builtin("int"), 4)), "node.conflict");
        // a different typedef takes the next free name
        assert_eq!(store.resolve("/DWARF", "node", typedef(builtin("long"), 8)), "node.conflict1");
    }

    #[test]
    fn an_empty_structure_matches_the_one_with_the_same_size() {
        let mut store = NamedTypeStore::new();
        let full = structure(8, vec![component(0, 0, "a", builtin("int"), 4), component(1, 4, "b", builtin("int"), 4)]);
        assert_eq!(store.resolve("/", "S", full.clone()), "S");
        // a stub of the same size is the existing structure
        assert_eq!(store.resolve("/", "S", structure(8, Vec::new())), "S");
        assert_eq!(store.get("/", "S"), Some(&full));
        // a part of it is too
        assert_eq!(store.resolve("/", "S", structure(8, vec![component(0, 0, "a", builtin("int"), 4)])), "S");
        // a structure with another field at the offset is not
        assert_eq!(store.resolve("/", "S", structure(8, vec![component(0, 0, "c", builtin("int"), 4)])), "S.conflict");
        // nor is one of another size
        assert_eq!(store.resolve("/", "S", structure(12, vec![component(0, 0, "a", builtin("int"), 4)])), "S.conflict1");
    }

    #[test]
    fn a_stub_in_the_store_is_replaced_by_the_full_structure() {
        let mut store = NamedTypeStore::new();
        assert_eq!(store.resolve("/", "S", structure(8, Vec::new())), "S");
        let full = structure(8, vec![component(0, 0, "a", builtin("long"), 8)]);
        assert_eq!(store.resolve("/", "S", full.clone()), "S");
        assert_eq!(store.get("/", "S"), Some(&full));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn function_definitions_compare_return_and_parameter_types() {
        let definition = |ret: &str, params: &[&str]| {
            NamedTypeDefinition::FunctionDefinition(FunctionDefinitionValue {
                name: "f".into(),
                category: "/".into(),
                comment: None,
                return_type: builtin(ret),
                parameters: params
                    .iter()
                    .map(|p| ParameterValue { name: String::new(), data_type: builtin(p), comment: None })
                    .collect(),
                has_var_args: false,
                has_no_return: false,
                calling_convention: "default".into(),
            })
        };
        let mut store = NamedTypeStore::new();
        assert_eq!(store.resolve("/", "f", definition("int", &["int"])), "f");
        assert_eq!(store.resolve("/", "f", definition("int", &["int"])), "f");
        assert_eq!(store.resolve("/", "f", definition("int", &["long"])), "f.conflict");
        assert_eq!(store.resolve("/", "f", definition("int", &["int", "int"])), "f.conflict1");
    }

    fn provisional(kind: NamedTypeKind, id: u32, name: &str) -> SignatureDataType {
        named(kind, &format!("/{PROVISIONAL_MARK}{id}"), name)
    }

    /// `FILE` and `_IO_FILE` of musl: a structure whose member is another builtin than the one of the
    /// stored structure is a conflict, and so is the typedef of it, though the typedef names the same
    /// type by name; the pending types are told from the stored ones by their category path.
    #[test]
    fn pending_types_are_compared_with_the_stored_ones_by_their_definitions() {
        let mut store = NamedTypeStore::new();
        store.insert("/", "S", structure(4, vec![component(0, 0, "flags", builtin("uint"), 4)]));
        store.insert("/", "T", typedef(named(NamedTypeKind::Structure, "/", "S"), 4));
        let mut pending = PendingTypes::new();
        let s_same = provisional(NamedTypeKind::Structure, 1, "S");
        pending.insert(("/\u{1}1".into(), "S".into()), structure(4, vec![component(0, 0, "flags", builtin("uint"), 4)]));
        let s_other = provisional(NamedTypeKind::Structure, 2, "S");
        pending.insert(("/\u{1}2".into(), "S".into()), structure(4, vec![component(0, 0, "flags", builtin("uintptr_t"), 4)]));
        let t_other = typedef(s_other.clone(), 4);
        let t_same = typedef(s_same.clone(), 4);
        let definition = |key: &str| pending.get(&(key.to_string(), "S".to_string())).unwrap().clone();

        // the same members: the stored structure is used; another builtin: a conflict
        assert_eq!(store.decide(&pending, "/", "S", &definition("/\u{1}1")), ResolveDecision::UseExisting("S".into()));
        assert_eq!(store.decide(&pending, "/", "S", &definition("/\u{1}2")), ResolveDecision::Create("S.conflict".into()));
        // a typedef of each is told by what it is of
        assert_eq!(store.decide(&pending, "/", "T", &t_same), ResolveDecision::UseExisting("T".into()));
        assert_eq!(store.decide(&pending, "/", "T", &t_other), ResolveDecision::Create("T.conflict".into()));

        // once the conflict structure and typedef are stored, a pending structure like them is them
        store.insert("/", "S.conflict", definition("/\u{1}2"));
        store.insert("/", "T.conflict", t_other.clone());
        let mut again = pending.clone();
        again.insert(("/\u{1}3".into(), "S".into()), structure(4, vec![component(0, 0, "flags", builtin("uintptr_t"), 4)]));
        let t_again = typedef(provisional(NamedTypeKind::Structure, 3, "S"), 4);
        assert_eq!(store.decide(&again, "/", "S", &again[&("/\u{1}3".to_string(), "S".to_string())]), ResolveDecision::UseExisting("S.conflict".into()));
        assert_eq!(store.decide(&again, "/", "T", &t_again), ResolveDecision::UseExisting("T.conflict".into()));
    }

    /// A structure refers to itself through a typedef and a pointer: the pair being compared is not
    /// compared again, so the cycle does not make the structures differ.
    #[test]
    fn a_cycle_through_pending_types_is_equivalent_to_the_stored_cycle() {
        let pointer = |target: SignatureDataType| SignatureDataType::Pointer { target: Some(Box::new(target)), length: 4 };
        let mut store = NamedTypeStore::new();
        store.insert("/", "node", structure(8, vec![
            component(0, 0, "value", builtin("int"), 4),
            component(1, 4, "next", pointer(named(NamedTypeKind::Typedef, "/", "node_t")), 4),
        ]));
        store.insert("/", "node_t", typedef(named(NamedTypeKind::Structure, "/", "node"), 8));
        let mut pending = PendingTypes::new();
        let body = structure(8, vec![
            component(0, 0, "value", builtin("int"), 4),
            component(1, 4, "next", pointer(provisional(NamedTypeKind::Typedef, 2, "node_t")), 4),
        ]);
        pending.insert(("/\u{1}1".into(), "node".into()), body.clone());
        pending.insert(("/\u{1}2".into(), "node_t".into()), typedef(provisional(NamedTypeKind::Structure, 1, "node"), 8));
        assert_eq!(store.decide(&pending, "/", "node", &body), ResolveDecision::UseExisting("node".into()));
        let typedef_definition = pending[&("/\u{1}2".to_string(), "node_t".to_string())].clone();
        assert_eq!(store.decide(&pending, "/", "node_t", &typedef_definition), ResolveDecision::UseExisting("node_t".into()));
        // and the cycle that has another member type is a conflict
        let other = structure(8, vec![
            component(0, 0, "value", builtin("long"), 4),
            component(1, 4, "next", pointer(provisional(NamedTypeKind::Typedef, 2, "node_t")), 4),
        ]);
        assert_eq!(store.decide(&pending, "/", "node", &other), ResolveDecision::Create("node.conflict".into()));
    }

    #[test]
    fn get_unused_conflict_name_skips_the_names_in_use() {
        let mut store = NamedTypeStore::new();
        assert_eq!(store.get_unused_conflict_name("/", "T"), "T");
        store.insert("/", "T", typedef(builtin("int"), 4));
        assert_eq!(store.get_unused_conflict_name("/", "T"), "T.conflict");
        store.insert("/", "T.conflict", typedef(builtin("long"), 8));
        // a base name that already carries a suffix is stripped first
        assert_eq!(store.get_unused_conflict_name("/", "T.conflict"), "T.conflict1");
        assert_eq!(store.get_unused_conflict_name("/other", "T"), "T");
    }
}
