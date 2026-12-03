//! `TypeFactory`: the container that owns, interns and orders every data-type of an architecture.
//!
//! # Ownership
//!
//! C++ keeps `Datatype *` pointers in two `std::set`s ordered by `DatatypeCompare` (structure,
//! then id) and `DatatypeNameCompare` (name, then id). Here the data-types live in an arena
//! (`Vec<Option<Datatype>>`, indexed by [`TypeId`]) and the two sets are sorted `Vec<TypeId>`
//! indices searched with the same comparators. Types are never moved or reused: a slot only
//! becomes empty through [`TypeFactory::destroy_type`] / [`TypeFactory::clear_noncore`].
//!
//! `DatatypeCompare` looks only one level down (component identities), so a data-type's position
//! in the tree is a function of its own value. Mutating a type's key (name, enumeration values,
//! prototype, ...) is therefore done as in C++: remove from the tree, change, reinsert.
//!
//! # Architecture
//!
//! The C++ factory reaches into its `Architecture` (`glb`) for the default data space's
//! endianness, the stack pointer size, far-pointer support and `max_basetype_size`. Those few
//! facts are captured in [`TypeEnvironment`], so the factory does not depend on the architecture
//! port (task D4).

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::AddrSpaceManager;

use super::datatype::{
    compare_dependency, compare_pointer_space, compare_proto_basic, hash_name,
    hash_size, name_order, tree_order, type_flags as fl, Datatype, DatatypeKind, Nearest,
    PointerData, ProtoRef, TypeBitField, TypeField, TypeId,
};
use super::metatype::Metatype;

/// Facts about the owning architecture that the type factory consults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeEnvironment {
    /// Is the default data space big endian (`getDefaultDataSpace()->isBigEndian()`)?
    pub big_endian: bool,
    /// Size of addresses in the default code space (`getDefaultSize()`): the default size of an
    /// enumeration.
    pub default_size: i32,
    /// Size of addresses in the default data space (`getDefaultDataSpace()->getAddrSize()`): the
    /// default pointer size.
    pub default_data_addr_size: i32,
    /// Size of the stack pointer register (`getStackSpace()->getSpacebase(0).size`), if the
    /// architecture has a stack space. It is the likely indicator of the size of `int`.
    pub stack_pointer_size: Option<i32>,
    /// Far pointer support of the default data space's segment op, if any.
    pub far_pointer: Option<FarPointer>,
    /// Maximum size of an "integer" type before an array type is created instead
    /// (`Architecture::max_basetype_size`, 10 by default; must be 8 or bigger).
    pub max_basetype_size: i32,
}

/// Sizes of the two halves of a far pointer (`SegmentOp::getInnerSize` / `getBaseSize`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FarPointer {
    /// Size in bytes of the near value.
    pub inner_size: i32,
    /// Size in bytes of the base/segment value.
    pub base_size: i32,
}

impl TypeEnvironment {
    /// Gather the facts from the address spaces of an architecture. Far pointer support must be
    /// filled in by the caller (it comes from the segment ops, not the spaces).
    ///
    /// # Errors
    /// The manager has no default code or data space.
    pub fn from_spaces(spaces: &AddrSpaceManager) -> CoreResult<TypeEnvironment> {
        let data = spaces
            .default_data_space()
            .ok_or_else(|| CoreError::low("No default data space"))?;
        let data_spc = spaces.space(data);
        let stack_pointer_size = match spaces.stack_space() {
            Some(stack) => Some(spaces.space(stack).spacebase(0)?.size as i32),
            None => None,
        };
        Ok(TypeEnvironment {
            big_endian: data_spc.is_big_endian(),
            default_size: spaces.default_size()? as i32,
            default_data_addr_size: data_spc.addr_size() as i32,
            stack_pointer_size,
            far_pointer: None,
            max_basetype_size: 10,
        })
    }
}

/// Which list of core types [`TypeFactory::setup_core_types`] installs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreTypeSet {
    /// The names used when running standalone (`SleighArchitecture::buildCoreTypes`): `int4`,
    /// `uint8`, `xunknown4`, `wchar2`, ...
    Sleigh,
    /// The names used when driven by the Ghidra client (`GhidraArchitecture::buildCoreTypes`):
    /// `sdword`, `qword`, `undefined4`, `wchar`, ...
    Ghidra,
}

/// The container of all data-types of one architecture.
#[derive(Clone, Debug)]
pub struct TypeFactory {
    env: TypeEnvironment,
    size_of_int: i32,
    size_of_long: i32,
    size_of_char: i32,
    size_of_wchar: i32,
    size_of_pointer: i32,
    size_of_alt_pointer: i32,
    enumsize: i32,
    enumtype: Metatype,
    align_map: Vec<i32>,
    types: Vec<Option<Datatype>>,
    /// Data-types sorted by `DatatypeCompare` (function).
    tree: Vec<TypeId>,
    /// Data-types that have an id, sorted by `DatatypeNameCompare` (name).
    nametree: Vec<TypeId>,
    /// Matrix of the most common atomic data-types: `[size][metatype - Float]`.
    typecache: [[Option<TypeId>; 8]; 9],
    typecache10: Option<TypeId>,
    typecache16: Option<TypeId>,
    type_nochar: Option<TypeId>,
    charcache: [Option<TypeId>; 5],
    warnings: BTreeMap<TypeId, String>,
    incomplete_typedef: Vec<TypeId>,
}

/// Index of a metatype in the second dimension of the type cache (`m - TYPE_FLOAT`).
fn cache_col(meta: Metatype) -> Option<usize> {
    if meta >= Metatype::Float {
        Some(meta.index() - Metatype::Float.index())
    } else {
        None
    }
}

impl TypeFactory {
    /// Initialise an empty container (`TypeFactory(Architecture *g)`).
    ///
    /// Call [`TypeFactory::setup_sizes`] (after any [`TypeFactory::decode_data_organization`])
    /// before creating data-types: interning needs the alignment map.
    pub fn new(env: TypeEnvironment) -> TypeFactory {
        TypeFactory {
            env,
            size_of_int: 0,
            size_of_long: 0,
            size_of_char: 0,
            size_of_wchar: 0,
            size_of_pointer: 0,
            size_of_alt_pointer: 0,
            enumsize: 0,
            enumtype: Metatype::EnumUint,
            align_map: Vec::new(),
            types: Vec::new(),
            tree: Vec::new(),
            nametree: Vec::new(),
            typecache: [[None; 8]; 9],
            typecache10: None,
            typecache16: None,
            type_nochar: None,
            charcache: [None; 5],
            warnings: BTreeMap::new(),
            incomplete_typedef: Vec::new(),
        }
    }

    /// The architecture facts this factory was built with.
    pub fn environment(&self) -> &TypeEnvironment {
        &self.env
    }

    // ---- sizes --------------------------------------------------------------------------

    /// Set up default values for the size of `int`, structure alignment, and enums
    /// (`setupSizes`). Only values still unset are defaulted.
    pub fn setup_sizes(&mut self) {
        if self.size_of_int == 0 {
            self.size_of_int = 1; // Default if we can't find a better value
            if let Some(sp) = self.env.stack_pointer_size {
                // Use stack pointer as likely indicator of "int" size
                self.size_of_int = sp;
                if self.size_of_int > 4 {
                    // "int" is rarely bigger than 4 bytes
                    self.size_of_int = 4;
                }
            }
        }
        if self.size_of_long == 0 {
            self.size_of_long = if self.size_of_int == 4 { 8 } else { self.size_of_int };
        }
        if self.size_of_char == 0 {
            self.size_of_char = 1;
        }
        if self.size_of_wchar == 0 {
            self.size_of_wchar = 2;
        }
        if self.size_of_pointer == 0 {
            self.size_of_pointer = self.env.default_data_addr_size;
        }
        if let Some(far) = self.env.far_pointer {
            self.size_of_pointer = far.inner_size;
            self.size_of_alt_pointer = self.size_of_pointer + far.base_size;
        }
        if self.align_map.is_empty() {
            self.set_default_alignment_map();
        }
        if self.enumsize == 0 {
            self.enumsize = self.env.default_size;
            self.enumtype = Metatype::EnumUint;
        }
    }

    /// Provide default alignments for data-types (`setDefaultAlignmentMap`), used if the compiler
    /// spec does not contain a `<size_alignment_map>`.
    fn set_default_alignment_map(&mut self) {
        self.align_map = vec![1; 9];
        self.align_map[1] = 1;
        self.align_map[2] = 2;
        self.align_map[3] = 2;
        self.align_map[4] = 4;
        self.align_map[5] = 4;
        self.align_map[6] = 4;
        self.align_map[7] = 4;
        self.align_map[8] = 8;
    }

    /// Size of the core `int` data-type (`getSizeOfInt`).
    pub fn size_of_int(&self) -> i32 {
        self.size_of_int
    }
    /// Size of the core `long` data-type (`getSizeOfLong`).
    pub fn size_of_long(&self) -> i32 {
        self.size_of_long
    }
    /// Size of the core `char` data-type (`getSizeOfChar`).
    pub fn size_of_char(&self) -> i32 {
        self.size_of_char
    }
    /// Size of the core `wchar_t` data-type (`getSizeOfWChar`).
    pub fn size_of_wchar(&self) -> i32 {
        self.size_of_wchar
    }
    /// Size of pointers into the default data address space (`getSizeOfPointer`).
    pub fn size_of_pointer(&self) -> i32 {
        self.size_of_pointer
    }
    /// Size of the alternate (far) pointers used by the architecture, or 0
    /// (`getSizeOfAltPointer`).
    pub fn size_of_alt_pointer(&self) -> i32 {
        self.size_of_alt_pointer
    }
    /// Size of an enumerated type.
    pub fn enum_size(&self) -> i32 {
        self.enumsize
    }
    /// Default enumeration metatype (`EnumInt` or `EnumUint`).
    pub fn enum_metatype(&self) -> Metatype {
        self.enumtype
    }
    pub(super) fn set_size_of_int(&mut self, v: i32) {
        self.size_of_int = v;
    }
    pub(super) fn set_size_of_long(&mut self, v: i32) {
        self.size_of_long = v;
    }
    pub(super) fn set_size_of_char(&mut self, v: i32) {
        self.size_of_char = v;
    }
    pub(super) fn set_size_of_wchar(&mut self, v: i32) {
        self.size_of_wchar = v;
    }
    pub(super) fn set_size_of_pointer(&mut self, v: i32) {
        self.size_of_pointer = v;
    }
    pub(super) fn set_enum_config(&mut self, size: i32, meta: Metatype) {
        self.enumsize = size;
        self.enumtype = meta;
    }
    pub(super) fn set_align_map(&mut self, map: Vec<i32>) {
        self.align_map = map;
    }

    /// Data-type alignment based on size (`getAlignment`): the entry of the size-to-alignment
    /// map, the last entry for sizes beyond its end.
    ///
    /// # Errors
    /// The map has not been initialised ([`TypeFactory::setup_sizes`]).
    pub fn get_alignment(&self, size: u32) -> CoreResult<i32> {
        let size = size as usize;
        match self.align_map.last() {
            None => Err(CoreError::low("TypeFactory alignment map not initialized")),
            Some(&last) => Ok(self.align_map.get(size).copied().unwrap_or(last)),
        }
    }

    /// The aligned size of a primitive data-type of `size` raw bytes (`getPrimitiveAlignSize`): the
    /// size consistent with C's `sizeof`.
    ///
    /// # Errors
    /// The alignment map has not been initialised.
    pub fn get_primitive_align_size(&self, size: u32) -> CoreResult<i32> {
        let align = self.get_alignment(size)? as u32;
        let m = size % align;
        let mut size = size;
        if m != 0 {
            size += align - m;
        }
        Ok(size as i32)
    }

    // ---- arena access -------------------------------------------------------------------

    /// The data-type with the given id.
    ///
    /// # Panics
    /// If `id` is not live in this factory (it came from another factory, or was destroyed or
    /// cleared). Use [`TypeFactory::try_get`] to test.
    #[inline]
    pub fn get(&self, id: TypeId) -> &Datatype {
        self.types
            .get(id.index())
            .and_then(Option::as_ref)
            .unwrap_or_else(|| panic!("dangling {id:?}"))
    }

    /// The data-type with the given id, or `None` if it is not live.
    #[inline]
    pub fn try_get(&self, id: TypeId) -> Option<&Datatype> {
        self.types.get(id.index()).and_then(Option::as_ref)
    }

    #[inline]
    pub(super) fn get_mut(&mut self, id: TypeId) -> &mut Datatype {
        self.types
            .get_mut(id.index())
            .and_then(Option::as_mut)
            .unwrap_or_else(|| panic!("dangling {id:?}"))
    }

    /// Number of live data-types.
    pub fn len(&self) -> usize {
        self.tree.len()
    }

    /// Is the factory empty?
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// All live data-types in `DatatypeCompare` order (the order of C++'s `tree`).
    pub fn iter(&self) -> impl Iterator<Item = TypeId> + '_ {
        self.tree.iter().copied()
    }

    // ---- the two indices ----------------------------------------------------------------

    /// Position of `key` in the tree, or where it would be inserted.
    fn tree_search(&self, key: &Datatype) -> Result<usize, usize> {
        self.tree.binary_search_by(|&t| tree_order(self.get(t), key))
    }

    /// Find a data-type without reference to name, using the functional comparator
    /// (`findNoName`). The type must be built out of dependencies already in this factory.
    fn find_no_name(&self, ct: &Datatype) -> Option<TypeId> {
        self.tree_search(ct).ok().map(|pos| self.tree[pos])
    }

    /// Index of the first data-type in the tree that is not ordered before `key`
    /// (`tree.lower_bound(key)`).
    pub(super) fn tree_lower_bound(&self, key: &Datatype) -> usize {
        self.tree.partition_point(|&t| tree_order(self.get(t), key) == std::cmp::Ordering::Less)
    }

    /// The data-type at position `pos` of the tree, if any.
    pub(super) fn tree_at(&self, pos: usize) -> Option<TypeId> {
        self.tree.get(pos).copied()
    }

    /// Insert an arena slot into the tree. On a duplicate the earlier entry is returned.
    pub(super) fn tree_insert(&mut self, id: TypeId) -> Result<(), TypeId> {
        match self.tree_search(self.get(id)) {
            Ok(pos) => Err(self.tree[pos]),
            Err(pos) => {
                self.tree.insert(pos, id);
                Ok(())
            }
        }
    }

    /// Remove a data-type from the tree (`tree.erase`). Must be called while the type's key is
    /// still what it was when it was inserted, though a stale tree is tolerated by falling back to
    /// a linear scan.
    pub(super) fn tree_remove(&mut self, id: TypeId) {
        if let Ok(pos) = self.tree_search(self.get(id)) {
            if self.tree[pos] == id {
                self.tree.remove(pos);
                return;
            }
        }
        if let Some(pos) = self.tree.iter().position(|&t| t == id) {
            self.tree.remove(pos);
        }
    }

    /// Insert a data-type into the name index (`nametree.insert`); a no-op if present.
    pub(super) fn name_insert(&mut self, id: TypeId) {
        let pos = self.nametree.binary_search_by(|&t| name_order(self.get(t), self.get(id)));
        if let Err(pos) = pos {
            self.nametree.insert(pos, id);
        }
    }

    /// Remove a data-type from the name index (`nametree.erase`).
    pub(super) fn name_remove(&mut self, id: TypeId) {
        if let Ok(pos) = self.nametree.binary_search_by(|&t| name_order(self.get(t), self.get(id)))
        {
            if self.nametree[pos] == id {
                self.nametree.remove(pos);
                return;
            }
        }
        if let Some(pos) = self.nametree.iter().position(|&t| t == id) {
            self.nametree.remove(pos);
        }
    }

    /// Internal method for finally inserting a new data-type (`insert`).
    ///
    /// # Errors
    /// An equivalent data-type with the same id is already present ("Shared type id").
    pub(super) fn insert(&mut self, newtype: Datatype) -> CoreResult<TypeId> {
        if let Ok(pos) = self.tree_search(&newtype) {
            let other = self.get(self.tree[pos]);
            return Err(CoreError::low(format!(
                "Shared type id: {:x}\n  {} : {}",
                newtype.id, newtype.name, other.name
            )));
        }
        let has_id = newtype.id != 0;
        let id = TypeId(self.types.len() as u32);
        self.types.push(Some(newtype));
        let pos = self.tree_search(self.get(id)).unwrap_err();
        self.tree.insert(pos, id);
        if has_id {
            self.name_insert(id);
        }
        Ok(id)
    }

    /// Search locally by name and id (`findByIdLocal`). An `id` of 0 matches any id: the name need
    /// not be unique and the first data-type of the name is returned.
    pub fn find_by_id_local(&self, name: &str, id: u64) -> Option<TypeId> {
        if id != 0 {
            // Search for an exact type
            let pos = self.nametree.binary_search_by(|&t| {
                let d = self.get(t);
                d.name.as_str().cmp(name).then(d.id.cmp(&id))
            });
            return pos.ok().map(|p| self.nametree[p]);
        }
        let pos = self.nametree.partition_point(|&t| {
            let d = self.get(t);
            d.name.as_str() < name
        });
        let t = *self.nametree.get(pos)?;
        if self.get(t).name == name {
            Some(t)
        } else {
            None
        }
    }

    /// Search by name and/or id (`findById`). The id is expected to resolve uniquely; a non-zero
    /// `sz` selects the instance of a *variable length* base data-type of that size.
    pub fn find_by_id(&self, name: &str, id: u64, sz: i32) -> Option<TypeId> {
        let id = if sz > 0 { hash_size(id, sz) } else { id };
        self.find_by_id_local(name, id)
    }

    /// Return the first data-type of the given name (`findByName`).
    pub fn find_by_name(&self, name: &str) -> Option<TypeId> {
        self.find_by_id(name, 0, 0)
    }

    /// Use the quickest method (name or id if possible) to locate the matching data-type; if it is
    /// not in this container, add `ct` to it (`findAdd`).
    ///
    /// # Errors
    /// A named type without an id; a type whose name and id match an existing type with a
    /// different definition ("Trying to alter definition of type"); or a failure to compute the
    /// alignment of a new type.
    pub fn find_add(&mut self, ct: Datatype) -> CoreResult<TypeId> {
        if !ct.name.is_empty() {
            // If there is a name there must be an id
            if ct.id == 0 {
                return Err(CoreError::low(format!("Datatype must have a valid id: {}", ct.name)));
            }
            if let Some(res) = self.find_by_id_local(&ct.name, ct.id) {
                // If a type has this name, check if it is the same type
                if compare_dependency(self.get(res), &ct) != 0 {
                    return Err(CoreError::low(format!(
                        "Trying to alter definition of type: {}",
                        ct.name
                    )));
                }
                return Ok(res);
            }
        } else if let Some(res) = self.find_no_name(&ct) {
            return Ok(res); // Found it
        }
        let mut newtype = ct; // Add the new type to trees
        if newtype.alignment < 0 {
            newtype.align_size = self.get_primitive_align_size(newtype.size as u32)?;
            newtype.alignment = self.get_alignment(newtype.align_size as u32)?;
        }
        self.insert(newtype)
    }

    // ---- ordering -----------------------------------------------------------------------

    /// Order two data-types for the type propagation algorithm (`Datatype::compare`): bigger and
    /// more specific types come earlier. Returns a negative, zero or positive value.
    ///
    /// `level` is the maximum level to descend when recursively comparing components; beyond it
    /// the type ids decide.
    pub fn compare(&self, a: TypeId, b: TypeId, level: i32) -> i32 {
        let (da, db) = (self.get(a), self.get(b));
        match (&da.kind, &db.kind) {
            (DatatypeKind::Pointer(p), DatatypeKind::Pointer(q)) => {
                self.compare_pointer(da, db, p, q, level)
            }
            (DatatypeKind::PointerRel(x), DatatypeKind::PointerRel(y)) => {
                let res = self.compare_pointer(da, db, &x.ptr, &y.ptr, level); // As plain pointers first
                if res != 0 {
                    return res;
                }
                // Its possible a formal relative pointer gets compared to its equivalent
                // ephemeral version. In which case, we prefer the formal version.
                match (x.stripped, y.stripped) {
                    (None, Some(_)) => -1,
                    (Some(_), None) => 1,
                    _ => 0,
                }
            }
            (DatatypeKind::Struct(x), DatatypeKind::Struct(y)) => {
                let res = compare_base(da, db);
                if res != 0 {
                    return res;
                }
                if x.fields.len() != y.fields.len() {
                    return (y.fields.len() as i32).wrapping_sub(x.fields.len() as i32);
                }
                // Test only the name and first level metatype first
                for (f1, f2) in x.fields.iter().zip(y.fields.iter()) {
                    let cmp = self.compare_field(f1, f2);
                    if cmp != 0 {
                        return cmp;
                    }
                }
                if x.bitfields.len() != y.bitfields.len() {
                    return (y.bitfields.len() as i32).wrapping_sub(x.bitfields.len() as i32);
                }
                for (b1, b2) in x.bitfields.iter().zip(y.bitfields.iter()) {
                    let cmp = self.compare_bitfield(b1, b2);
                    if cmp != 0 {
                        return cmp;
                    }
                }
                let level = level - 1;
                if level < 0 {
                    return compare_by_id(da, db);
                }
                // If we are still equal, now go down deep into each field type
                for (f1, f2) in x.fields.iter().zip(y.fields.iter()) {
                    if f1.ty != f2.ty {
                        // Short circuit recursive loops
                        let c = self.compare(f1.ty, f2.ty, level);
                        if c != 0 {
                            return c;
                        }
                    }
                }
                for (b1, b2) in x.bitfields.iter().zip(y.bitfields.iter()) {
                    if b1.ty != b2.ty {
                        let c = self.compare(b1.ty, b2.ty, level);
                        if c != 0 {
                            return c;
                        }
                    }
                }
                0
            }
            (DatatypeKind::Union(x), DatatypeKind::Union(y)) => {
                let res = compare_base(da, db);
                if res != 0 {
                    return res;
                }
                if x.fields.len() != y.fields.len() {
                    return (y.fields.len() as i32).wrapping_sub(x.fields.len() as i32);
                }
                // Test only the name and first level metatype first
                for (f1, f2) in x.fields.iter().zip(y.fields.iter()) {
                    if f1.name != f2.name {
                        return if f1.name < f2.name { -1 } else { 1 };
                    }
                    let (m1, m2) = (self.get(f1.ty).metatype, self.get(f2.ty).metatype);
                    if m1 != m2 {
                        return if m1 < m2 { -1 } else { 1 };
                    }
                }
                let level = level - 1;
                if level < 0 {
                    return compare_by_id(da, db);
                }
                // If we are still equal, now go down deep into each field type
                for (f1, f2) in x.fields.iter().zip(y.fields.iter()) {
                    if f1.ty != f2.ty {
                        let c = self.compare(f1.ty, f2.ty, level);
                        if c != 0 {
                            return c;
                        }
                    }
                }
                0
            }
            (DatatypeKind::PartialStruct(x), DatatypeKind::PartialStruct(y)) => {
                self.compare_partial(da, db, x.container, y.container, x.offset, y.offset, level)
            }
            (DatatypeKind::PartialUnion(x), DatatypeKind::PartialUnion(y)) => {
                self.compare_partial(da, db, x.container, y.container, x.offset, y.offset, level)
            }
            (DatatypeKind::PartialEnum(x), DatatypeKind::PartialEnum(y)) => {
                self.compare_partial(da, db, x.parent, y.parent, x.offset, y.offset, level)
            }
            (DatatypeKind::Array(x), DatatypeKind::Array(y)) => {
                let res = compare_base(da, db);
                if res != 0 {
                    return res;
                }
                let level = level - 1;
                if level < 0 {
                    return compare_by_id(da, db);
                }
                self.compare(x.arrayof, y.arrayof, level) // Compare array elements
            }
            (DatatypeKind::Enum(_), DatatypeKind::Enum(_))
            | (DatatypeKind::Spacebase(_), DatatypeKind::Spacebase(_)) => compare_dependency(da, db),
            (DatatypeKind::Code(x), DatatypeKind::Code(y)) => {
                let res = compare_base(da, db);
                if res != 0 {
                    return res;
                }
                let res = compare_proto_basic(x.proto.as_ref(), y.proto.as_ref());
                if res != 2 {
                    return res;
                }
                let level = level - 1;
                if level < 0 {
                    return compare_by_id(da, db);
                }
                let (Some(pa), Some(pb)) = (&x.proto, &y.proto) else {
                    return 0;
                };
                for (p1, p2) in pa.summary.params.iter().zip(pb.summary.params.iter()) {
                    let c = self.compare(*p1, *p2, level);
                    if c != 0 {
                        return c;
                    }
                }
                match (pa.summary.output, pb.summary.output) {
                    (None, None) => 0,
                    (None, Some(_)) => 1,
                    (Some(_), None) => -1,
                    (Some(o1), Some(o2)) => self.compare(o1, o2, level),
                }
            }
            _ => compare_base(da, db),
        }
    }

    /// Order two data-types for storage in the factory's tree (`Datatype::compareDependency`).
    /// See [`compare_dependency`].
    pub fn compare_dependency(&self, a: TypeId, b: TypeId) -> i32 {
        compare_dependency(self.get(a), self.get(b))
    }

    /// Order `a` with `b` for type propagation (`typeOrder`): 0 if they are the same data-type.
    pub fn type_order(&self, a: TypeId, b: TypeId) -> i32 {
        if a == b {
            return 0;
        }
        self.compare(a, b, 10)
    }

    /// Order `a` with `b` for selecting a formal high-level data-type (`typeOrderFormal`):
    /// prefer the most specialised, except deemphasise partial data-types, which can't be formal,
    /// and `bool`, which can be over specialised. -1 means `a` is preferred (ordered earlier),
    /// 1 that `a` is ordered later.
    pub fn type_order_formal(&self, a: TypeId, b: TypeId) -> i32 {
        if a == b {
            return 0;
        }
        let (ma, mb) = (self.get(a).metatype, self.get(b).metatype);
        if ma == Metatype::PartialUnion {
            return 1; // Prefer partials the least
        }
        if mb == Metatype::PartialUnion {
            return -1;
        }
        if ma == Metatype::Bool {
            return 1; // Prefer bool less than integers
        }
        if mb == Metatype::Bool {
            return -1;
        }
        self.compare(a, b, 10)
    }

    // ---- components ---------------------------------------------------------------------

    /// The stripped form of a data-type for use in formal declarations (`getStripped`), if it has
    /// one: the plain pointer of an ephemeral relative pointer, or the `undefined` data-type of a
    /// partial data-type.
    pub fn stripped(&self, id: TypeId) -> Option<TypeId> {
        match &self.get(id).kind {
            DatatypeKind::PointerRel(r) => r.stripped,
            DatatypeKind::PartialStruct(p) => Some(p.stripped),
            DatatypeKind::PartialUnion(p) => Some(p.stripped),
            DatatypeKind::PartialEnum(p) => Some(p.stripped),
            DatatypeKind::Base
            | DatatypeKind::Char
            | DatatypeKind::Unicode
            | DatatypeKind::Void
            | DatatypeKind::Pointer(_)
            | DatatypeKind::Array(_)
            | DatatypeKind::Enum(_)
            | DatatypeKind::Code(_)
            | DatatypeKind::Spacebase(_)
            | DatatypeKind::Struct(_)
            | DatatypeKind::Union(_) => None,
        }
    }

    /// The number of component sub-types making up a data-type (`numDepend`). A partial union
    /// takes its components from the underlying union.
    pub fn num_depend(&self, id: TypeId) -> usize {
        match &self.get(id).kind {
            DatatypeKind::Pointer(_) | DatatypeKind::PointerRel(_) | DatatypeKind::Array(_) => 1,
            DatatypeKind::Struct(s) => s.fields.len(),
            DatatypeKind::Union(u) => u.fields.len(),
            DatatypeKind::PartialUnion(p) => self.num_depend(p.container),
            DatatypeKind::Base
            | DatatypeKind::Char
            | DatatypeKind::Unicode
            | DatatypeKind::Void
            | DatatypeKind::Enum(_)
            | DatatypeKind::Code(_)
            | DatatypeKind::Spacebase(_)
            | DatatypeKind::PartialStruct(_)
            | DatatypeKind::PartialEnum(_) => 0,
        }
    }

    /// A specific component sub-type of a data-type by index (`getDepend`), `None` if out of
    /// range. For a partial union, a component of the underlying union whose size does not match
    /// the partial is replaced by the stripped data-type.
    pub fn depend(&self, id: TypeId, index: usize) -> Option<TypeId> {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Pointer(p) if index == 0 => Some(p.ptrto),
            DatatypeKind::PointerRel(r) if index == 0 => Some(r.ptr.ptrto),
            DatatypeKind::Array(a) if index == 0 => Some(a.arrayof),
            DatatypeKind::Struct(s) => s.fields.get(index).map(|f| f.ty),
            DatatypeKind::Union(u) => u.fields.get(index).map(|f| f.ty),
            DatatypeKind::PartialUnion(p) => {
                // Treat dependents as coming from the underlying union
                let res = self.depend(p.container, index)?;
                if self.get(res).size != dt.size {
                    // But if the size doesn't match, return the stripped data-type
                    Some(p.stripped)
                } else {
                    Some(res)
                }
            }
            _ => None,
        }
    }

    /// `if (pt->hasStripped()) pt = pt->getStripped();`
    pub(super) fn formal(&self, id: TypeId) -> TypeId {
        if self.get(id).has_stripped() {
            self.stripped(id).unwrap_or(id)
        } else {
            id
        }
    }

    /// Recover the component data-type one level down at byte offset `off` (`getSubType`),
    /// with the "renormalised" offset suitable for recursive calls: if the original offset hits
    /// the exact start of the sub-type, 0 is passed back. `None` means there is no valid
    /// component at the offset (and the offset is unchanged).
    ///
    /// # Errors
    /// A spacebase data-type resolves through the symbol table, which this layer does not have.
    pub fn get_sub_type(&mut self, id: TypeId, off: i64) -> CoreResult<Option<(TypeId, i64)>> {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Pointer(_) | DatatypeKind::PointerRel(_) => {
                let p = dt.as_pointer().expect("pointer kinds carry pointer data");
                if let Some(trunc) = p.truncate {
                    let tsize = self.get(trunc).size as i64;
                    let min = if dt.flags & fl::TRUNCATE_BIGENDIAN != 0 {
                        dt.size as i64 - tsize
                    } else {
                        0
                    };
                    if off >= min && off < min + tsize {
                        return Ok(Some((trunc, off - min)));
                    }
                }
                Ok(None)
            }
            DatatypeKind::Array(a) => {
                // Go down exactly one level, to type of element
                if off >= dt.size as i64 {
                    return Ok(None);
                }
                let el = a.arrayof;
                let newoff = off % self.get(el).align_size as i64;
                Ok(Some((el, newoff)))
            }
            DatatypeKind::Code(c) => {
                if c.proto.is_none() {
                    return Ok(None);
                }
                // Return code byte unattached to function prototype
                let base = self.get_base(1, Metatype::Code)?;
                Ok(Some((base, 0)))
            }
            DatatypeKind::Spacebase(_) => Err(CoreError::low(
                "Sub-type of a spacebase data-type requires the symbol table",
            )),
            DatatypeKind::Struct(s) => {
                // Go down one level to field that contains offset
                // `getFieldIter` takes an `int4`, so the offset is truncated as in C++
                Ok(self.struct_field_index(&s.fields, off as i32).map(|i| {
                    let f = &s.fields[i];
                    (f.ty, off - f.offset as i64)
                }))
            }
            DatatypeKind::PartialStruct(p) => {
                let size_left = dt.size as i64 - off;
                let mut off = off + p.offset as i64;
                let mut ct = p.container;
                loop {
                    let Some((sub, newoff)) = self.get_sub_type(ct, off)? else {
                        return Ok(None);
                    };
                    ct = sub;
                    off = newoff;
                    // Component can extend beyond range of this partial, in which case we go
                    // down another level
                    if self.get(ct).size as i64 - off <= size_left {
                        return Ok(Some((ct, off)));
                    }
                }
            }
            DatatypeKind::Base
            | DatatypeKind::Char
            | DatatypeKind::Unicode
            | DatatypeKind::Void
            | DatatypeKind::Enum(_)
            | DatatypeKind::Union(_)
            | DatatypeKind::PartialUnion(_)
            | DatatypeKind::PartialEnum(_) => Ok(None),
        }
    }

    /// If this data-type is (or contains) an array starting at or after offset `off`, the
    /// distance in bytes to the start of the array and the renormalised offset and element size
    /// (`nearestArrayedComponentForward`); `None` if there is none.
    pub fn nearest_arrayed_component_forward(
        &self,
        id: TypeId,
        off: i64,
        max: i64,
    ) -> Option<(i64, i64, i64)> {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Array(a) => {
                if off > 0 {
                    return None; // Skip if we are in the middle of array
                }
                Some((-off, off, self.get(a.arrayof).align_size as i64))
            }
            DatatypeKind::Struct(s) => {
                let mut i = self.struct_lower_bound_field(&s.fields, off as i32);
                let mut remain;
                if i < 0 {
                    // No component starting before off
                    i += 1; // First component starting after
                    remain = 0;
                } else {
                    remain = off - s.fields[i as usize].offset as i64;
                }
                while (i as usize) < s.fields.len() {
                    let subfield = &s.fields[i as usize];
                    // The first struct field examined may have a negative diff
                    let diff = subfield.offset as i64 - off;
                    if diff + remain > max {
                        break;
                    }
                    if let Some((distance, _suboff, el_size)) =
                        self.nearest_arrayed_component_forward(subfield.ty, remain, max)
                    {
                        let distance = diff + remain + distance;
                        if distance > max {
                            break;
                        }
                        return Some((distance, -diff, el_size));
                    }
                    i += 1;
                    remain = 0;
                }
                None
            }
            _ => None,
        }
    }

    /// If this data-type is (or contains) an array starting before offset `off`, the distance in
    /// bytes to the end of the array and the renormalised offset and element size
    /// (`nearestArrayedComponentBackward`); `None` if there is none.
    pub fn nearest_arrayed_component_backward(
        &self,
        id: TypeId,
        off: i64,
        max: i64,
    ) -> Option<(i64, i64, i64)> {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Array(a) => {
                if off < 0 {
                    return None; // Skip if we are before array
                }
                let el = self.get(a.arrayof).align_size as i64;
                let size = dt.size as i64;
                let dist = if off <= size { size - off } else { off - size };
                Some((dist, off, el))
            }
            DatatypeKind::Struct(s) => {
                let first_index = self.struct_lower_bound_field(&s.fields, off as i32);
                let mut i = first_index;
                while i >= 0 {
                    let subfield = &s.fields[i as usize];
                    let diff = off - subfield.offset as i64;
                    let remain = if i == first_index { diff } else { self.get(subfield.ty).size as i64 };
                    if diff - remain > max {
                        break;
                    }
                    if let Some((distance, _suboff, el_size)) =
                        self.nearest_arrayed_component_backward(subfield.ty, remain, max)
                    {
                        let distance = (diff - remain) + distance;
                        if distance > max {
                            break;
                        }
                        return Some((distance, diff, el_size));
                    }
                    i -= 1;
                }
                None
            }
            _ => None,
        }
    }

    /// The nearest component of `id` that is (or holds) an array starting at or after the offset
    /// `off`, which may be negative: `Nearest::offset` is the offset into `id` of the component
    /// chosen, `distance` how far away it is, `el_size` its element size
    /// (`nearestArrayedComponentForward`, 12.2). `None` if there is none.
    ///
    /// A spacebase data-type is answered by the symbol table, not here (it has no array).
    pub fn nearest_component_forward(&self, id: TypeId, off: i64) -> Option<Nearest> {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Array(a) => {
                if off > 0 {
                    return None; // Skip if we are in the middle of array
                }
                Some(Nearest { distance: -off, offset: off, el_size: self.get(a.arrayof).align_size })
            }
            DatatypeKind::Struct(s) => {
                let mut i = self.struct_lower_bound_field(&s.fields, off as i32);
                let mut remain;
                if i < 0 {
                    // No component starting before off
                    i += 1; // First component starting after
                    remain = 0;
                } else {
                    remain = off - s.fields[i as usize].offset as i64;
                }
                while (i as usize) < s.fields.len() {
                    let subfield = &s.fields[i as usize];
                    // The first struct field examined may have a negative diff
                    let diff = subfield.offset as i64 - off;
                    if let Some(mut res) = self.nearest_component_forward(subfield.ty, remain) {
                        res.distance += diff + remain;
                        res.offset = -diff;
                        return Some(res);
                    }
                    i += 1;
                    remain = 0;
                }
                None
            }
            DatatypeKind::Union(u) => u.fields.iter().find_map(|f| self.nearest_component_forward(f.ty, off)),
            _ => None,
        }
    }

    /// The nearest component of `id` that is (or holds) an array ending before the offset `off`
    /// (`nearestArrayedComponentBackward`, 12.2): as
    /// [`nearest_component_forward`](Self::nearest_component_forward), looking backward.
    pub fn nearest_component_backward(&self, id: TypeId, off: i64) -> Option<Nearest> {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Array(a) => {
                if off < 0 {
                    return None; // Skip if we are before array
                }
                let size = dt.size as i64;
                // In the array, the distance is 0
                let distance = if off < size { 0 } else { off - size };
                Some(Nearest { distance, offset: off, el_size: self.get(a.arrayof).align_size })
            }
            DatatypeKind::Struct(s) => {
                let first_index = self.struct_lower_bound_field(&s.fields, off as i32);
                let mut i = first_index;
                while i >= 0 {
                    let subfield = &s.fields[i as usize];
                    let diff = off - subfield.offset as i64;
                    let remain = if i == first_index { diff } else { self.get(subfield.ty).size as i64 };
                    if let Some(mut res) = self.nearest_component_backward(subfield.ty, remain) {
                        res.distance += diff - remain;
                        res.offset = diff;
                        return Some(res);
                    }
                    i -= 1;
                }
                None
            }
            DatatypeKind::Union(u) => u.fields.iter().find_map(|f| self.nearest_component_backward(f.ty, off)),
            _ => None,
        }
    }

    /// The offset into `id` of the array component nearest to the offset `off`, preferring one
    /// whose element size is `array_hint` (`nearestArrayedComponent`, 12.2). `None` if `id` holds
    /// no array on either side of `off`.
    ///
    /// # Errors
    /// A spacebase data-type: it needs the symbol table to find a component.
    pub fn nearest_arrayed_component(&mut self, id: TypeId, off: i64, array_hint: u32) -> CoreResult<Option<i64>> {
        let before = self.nearest_component_backward(id, off);
        let after = self.nearest_component_forward(id, off);
        Self::choose_nearest_component(before, after, array_hint, || {
            Ok(self.get_sub_type(id, off)?.map(|(_, newoff)| newoff))
        })
    }

    /// The choice `nearestArrayedComponent` makes between the array component before an offset and
    /// the one after it: the only one there is, else the one whose element size is `array_hint`
    /// (unless the hint is 1), else the one that holds the offset, else the closer (the one
    /// after when they tie). `containing` is asked for the offset of the component of the data-type
    /// that holds the offset (`getSubType`), and only when both arrays exist.
    ///
    /// # Errors
    /// As `containing`.
    pub fn choose_nearest_component(
        before: Option<Nearest>,
        after: Option<Nearest>,
        array_hint: u32,
        containing: impl FnOnce() -> CoreResult<Option<i64>>,
    ) -> CoreResult<Option<i64>> {
        let (before, after) = match (before, after) {
            (None, None) => return Ok(None),
            (None, Some(a)) => return Ok(Some(a.offset)), // Only array is after
            (Some(b), None) => return Ok(Some(b.offset)), // Only array is before
            (Some(b), Some(a)) => (b, a),
        };
        // Reaching here we know there is an array before and an array after the offset point
        if array_hint != 1 && before.el_size != after.el_size {
            // element sizes are different, try to distinguish by arrayHint
            if before.el_size as i64 == array_hint as i64 {
                return Ok(Some(before.offset));
            }
            if after.el_size as i64 == array_hint as i64 {
                return Ok(Some(after.offset));
            }
        }
        if let Some(newoff) = containing()? {
            if newoff == before.offset || newoff == after.offset {
                return Ok(Some(newoff)); // Offset is contained in one of the arrayed components.
            }
        }
        Ok(Some(if after.distance <= before.distance { after.offset } else { before.offset }))
    }

    /// Find the smallest component of `id` that contains the `sz` bytes at `off`, and the offset of
    /// the range into it (`findSmallestContainer`, 12.2). That is `id` itself when no smaller
    /// component contains the range.
    ///
    /// # Errors
    /// A spacebase data-type: it needs the symbol table to find a component.
    pub fn find_smallest_container(&mut self, id: TypeId, off: i64, sz: i64) -> CoreResult<(TypeId, i64)> {
        let (mut res, mut off) = (id, off);
        let mut cur_off = off;
        let mut next = id;
        loop {
            let Some((sub, sub_off)) = self.get_sub_type(next, cur_off)? else { break }; // No smaller component
            next = sub;
            cur_off = sub_off;
            if cur_off + sz > self.get(next).size as i64 {
                break; // Next component down does not contain
            }
            res = next;
            off = cur_off;
        }
        Ok((res, off))
    }

    /// The number of bytes at `off` that are padding, or 0 (`getHoleSize`).
    pub fn get_hole_size(&self, id: TypeId, off: i32) -> i32 {
        match &self.get(id).kind {
            DatatypeKind::Array(a) => {
                let el = a.arrayof;
                let new_off = off % self.get(el).align_size;
                self.get_hole_size(el, new_off)
            }
            DatatypeKind::Struct(s) => {
                let mut i = self.struct_lower_bound_field(&s.fields, off);
                if i >= 0 {
                    let curfield = &s.fields[i as usize];
                    let new_off = off - curfield.offset;
                    if new_off < self.get(curfield.ty).size {
                        return self.get_hole_size(curfield.ty, new_off);
                    }
                }
                i += 1; // advance to first field following off
                if (i as usize) < s.fields.len() {
                    return s.fields[i as usize].offset - off; // Distance to following field
                }
                self.get(id).size - off // Distance to end of structure
            }
            DatatypeKind::PartialStruct(p) => {
                let size_left = self.get(id).size - off;
                let off = off + p.offset;
                let res = self.get_hole_size(p.container, off);
                res.min(size_left)
            }
            _ => 0,
        }
    }

    /// For an array, figure out which element a byte range overlaps (`TypeArray::getSubEntry`):
    /// the element type, the renormalised offset and the element index, or `None` if the range
    /// overlaps more than one element (or this is not an array).
    pub fn get_array_sub_entry(
        &self,
        id: TypeId,
        off: i32,
        sz: i32,
    ) -> Option<(TypeId, i32, i32)> {
        let a = self.get(id).as_array()?;
        let el_size = self.get(a.arrayof).align_size;
        let noff = off % el_size;
        let nel = off / el_size;
        if noff + sz > el_size {
            // Requesting parts of more then one element
            return None;
        }
        Some((a.arrayof, noff, nel))
    }

    /// Is this data-type made up of a single primitive (`isPrimitiveWhole`)? It is if it has no
    /// separate pieces or if its first component fills it and is itself primitive.
    pub fn is_primitive_whole(&self, id: TypeId) -> bool {
        let dt = self.get(id);
        if !dt.is_piece_structured() {
            return true;
        }
        if dt.metatype == Metatype::Array || dt.metatype == Metatype::Struct {
            if self.num_depend(id) > 0 {
                if let Some(c) = self.depend(id, 0) {
                    let comp = self.get(c);
                    if comp.size == dt.size {
                        return self.is_primitive_whole(c);
                    }
                }
            }
        }
        false
    }

    // ---- printing -----------------------------------------------------------------------

    /// Print a raw description of the type (`printRaw`), intended for debugging; not parsable C.
    pub fn print_raw(
        &self,
        id: TypeId,
        spaces: &AddrSpaceManager,
        w: &mut dyn fmt::Write,
    ) -> fmt::Result {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Pointer(p) => {
                self.print_raw(p.ptrto, spaces, w)?;
                w.write_str(" *")?;
                if let Some(spc) = p.space {
                    write!(w, "({})", spaces.space(spc).name())?;
                }
                Ok(())
            }
            DatatypeKind::PointerRel(r) => {
                self.print_raw(r.ptr.ptrto, spaces, w)?;
                write!(w, " *+{}[", r.offset)?;
                self.print_raw(r.parent, spaces, w)?;
                w.write_char(']')
            }
            DatatypeKind::PartialStruct(p) => {
                self.print_raw(p.container, spaces, w)?;
                write!(w, "[off={},sz={}]", p.offset, dt.size)
            }
            DatatypeKind::PartialUnion(p) => {
                self.print_raw(p.container, spaces, w)?;
                write!(w, "[off={},sz={}]", p.offset, dt.size)
            }
            DatatypeKind::PartialEnum(p) => {
                self.print_raw(p.parent, spaces, w)?;
                write!(w, "[off={},sz={}]", p.offset, dt.size)
            }
            DatatypeKind::Array(a) => {
                self.print_raw(a.arrayof, spaces, w)?;
                write!(w, " [{}]", a.arraysize)
            }
            DatatypeKind::Code(_) => {
                if dt.name.is_empty() {
                    w.write_str("funcptr")?;
                } else {
                    w.write_str(&dt.name)?;
                }
                w.write_str("()")
            }
            DatatypeKind::Base
            | DatatypeKind::Char
            | DatatypeKind::Unicode
            | DatatypeKind::Void
            | DatatypeKind::Enum(_)
            | DatatypeKind::Struct(_)
            | DatatypeKind::Union(_)
            | DatatypeKind::Spacebase(_) => {
                if dt.name.is_empty() {
                    write!(w, "unkbyte{}", dt.size)
                } else {
                    w.write_str(&dt.name)
                }
            }
        }
    }

    /// [`TypeFactory::print_raw`] into a new string.
    pub fn raw_string(&self, id: TypeId, spaces: &AddrSpaceManager) -> String {
        let mut s = String::new();
        let _ = self.print_raw(id, spaces, &mut s);
        s
    }

    /// Print (part of) the name of the data-type as a short prefix for a label
    /// (`printNameBase`), used to build variable names.
    pub fn print_name_base(&self, id: TypeId, w: &mut dyn fmt::Write) -> fmt::Result {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Pointer(_) | DatatypeKind::PointerRel(_) => {
                w.write_char('p')?;
                let p = dt.as_pointer().expect("pointer kinds carry pointer data");
                self.print_name_base(p.ptrto, w)
            }
            DatatypeKind::Array(a) => {
                w.write_char('a')?;
                self.print_name_base(a.arrayof, w)
            }
            _ => match dt.name.chars().next() {
                Some(c) => w.write_char(c),
                None => Ok(()),
            },
        }
    }

    // ---- modification -------------------------------------------------------------------

    /// Rename a data-type and fix up the cross-referencing (`setName`). A type without an id gets
    /// the hash of its new name.
    pub fn set_name(&mut self, id: TypeId, n: &str) -> TypeId {
        if self.get(id).id != 0 {
            self.name_remove(id); // Erase any name reference
        }
        self.tree_remove(id); // Remove type completely from trees
        {
            let ct = self.get_mut(id);
            ct.name = n.to_string(); // Change the name
            ct.display_name = n.to_string();
            if ct.id == 0 {
                ct.id = hash_name(n);
            }
        }
        // Insert type with new name
        let _ = self.tree_insert(id);
        self.name_insert(id); // Re-insert name reference
        id
    }

    /// Set the display format associated with a data-type (`setDisplayFormat`): 0 clears any
    /// format, otherwise 1=hex, 2=dec, 3=oct, 4=bin, 5=char.
    pub fn set_display_format(&mut self, id: TypeId, format: u32) {
        self.get_mut(id).set_display_format(format);
    }

    /// Set the named values of an enumeration (`setEnumValues`).
    ///
    /// # Errors
    /// `id` is not an enumeration.
    pub fn set_enum_values(&mut self, id: TypeId, nmap: BTreeMap<u64, String>) -> CoreResult<()> {
        if self.get(id).as_enum().is_none() {
            return Err(CoreError::low("Not an enumeration data-type"));
        }
        self.tree_remove(id);
        if let DatatypeKind::Enum(e) = &mut self.get_mut(id).kind {
            e.namemap = nmap;
        }
        let _ = self.tree_insert(id);
        Ok(())
    }

    /// Attach a prototype to an *incomplete* code data-type, marking it complete
    /// (`setPrototype`). `flags` supplies the `variable_length` and `type_incomplete` properties
    /// to transfer. `None` clears the prototype.
    ///
    /// # Errors
    /// `id` is not an incomplete code data-type.
    pub fn set_prototype(
        &mut self,
        proto: Option<ProtoRef>,
        id: TypeId,
        flags: u32,
    ) -> CoreResult<()> {
        let dt = self.get(id);
        if dt.as_code().is_none() || !dt.is_incomplete() {
            return Err(CoreError::low("Can only set prototype on incomplete data-type"));
        }
        self.tree_remove(id);
        let new_code = self.get_mut(id);
        if let DatatypeKind::Code(c) = &mut new_code.kind {
            c.proto = proto;
        }
        new_code.flags &= !fl::TYPE_INCOMPLETE;
        new_code.flags |= flags & (fl::VARIABLE_LENGTH | fl::TYPE_INCOMPLETE);
        let _ = self.tree_insert(id);
        Ok(())
    }

    /// Register a warning to be displayed to the user about a named data-type
    /// (`insertWarning`).
    ///
    /// # Errors
    /// The data-type has no id.
    pub fn insert_warning(&mut self, id: TypeId, warn: String) -> CoreResult<()> {
        if self.get(id).id == 0 {
            return Err(CoreError::low("Can only issue warnings for named data-types"));
        }
        self.get_mut(id).flags |= fl::WARNING_ISSUED;
        self.warnings.insert(id, warn);
        Ok(())
    }

    /// Remove the warning associated with a data-type (`removeWarning`).
    pub fn remove_warning(&mut self, id: TypeId) {
        self.warnings.remove(&id);
    }

    /// Find any warning corresponding to a data-type (`findWarning`): the warning of the
    /// data-type reached by following pointers, typedefs and partial bases. Empty if none.
    pub fn find_warning(&self, id: TypeId) -> &str {
        let mut dt = id;
        while let Some(p) = self.get(dt).as_pointer() {
            dt = p.ptrto;
        }
        while let Some(t) = self.get(dt).typedef_imm {
            dt = t;
        }
        if let Some(base) = self.get(dt).partial_base() {
            dt = base;
        }
        self.warnings.get(&dt).map_or("", String::as_str)
    }

    /// Remove a data-type from this container (`destroyType`). Indirect references (through
    /// arrays, structures, ...) are not affected and dangle.
    ///
    /// # Errors
    /// The data-type is a core type.
    pub fn destroy_type(&mut self, id: TypeId) -> CoreResult<()> {
        if self.get(id).is_core_type() {
            return Err(CoreError::low("Cannot destroy core type"));
        }
        if self.get(id).has_warning() {
            self.remove_warning(id);
        }
        self.name_remove(id);
        self.tree_remove(id);
        self.types[id.index()] = None;
        Ok(())
    }

    /// Remove all data-types owned by this factory (`clear`). Every [`TypeId`] is invalidated.
    pub fn clear(&mut self) {
        self.types.clear();
        self.tree.clear();
        self.nametree.clear();
        self.clear_cache();
        self.warnings.clear();
        self.incomplete_typedef.clear();
    }

    /// Delete anything that isn't a core type (`clearNoncore`).
    pub fn clear_noncore(&mut self) {
        let doomed: Vec<TypeId> =
            self.tree.iter().copied().filter(|&t| !self.get(t).is_core_type()).collect();
        for id in doomed {
            self.name_remove(id);
            self.tree_remove(id);
            self.types[id.index()] = None;
        }
        self.warnings.clear();
        self.incomplete_typedef.clear();
    }

    /// Clear the matrix of commonly used atomic types (`clearCache`).
    fn clear_cache(&mut self) {
        self.typecache = [[None; 8]; 9];
        self.typecache10 = None;
        self.typecache16 = None;
        self.type_nochar = None;
        self.charcache = [None; 5];
    }

    // ---- creation -----------------------------------------------------------------------

    /// The one `void` data-type (`getTypeVoid`).
    ///
    /// # Errors
    /// Only if the factory was cleared and the id of `void` is already taken (never in practice).
    pub fn get_type_void(&mut self) -> CoreResult<TypeId> {
        let col = cache_col(Metatype::Void).expect("void is in the cache range");
        if let Some(ct) = self.typecache[0][col] {
            return Ok(ct);
        }
        let mut tv = Datatype::new_void();
        tv.id = hash_name(&tv.name);
        let id = self.insert(tv)?;
        self.typecache[0][col] = Some(id); // Cache this particular type ourselves
        Ok(id)
    }

    /// A 1-byte character data-type, presumed UTF-8, with the given name (`getTypeChar(name)`).
    pub fn get_type_char(&mut self, name: &str) -> CoreResult<TypeId> {
        let mut tc = Datatype::new_char(name);
        tc.id = hash_name(name);
        self.find_add(tc)
    }

    /// A multi-byte character data-type, UTF16 or UTF32 (`getTypeUnicode`); `m` is the presumed
    /// metatype when treating the character as an integer.
    pub fn get_type_unicode(&mut self, name: &str, sz: i32, m: Metatype) -> CoreResult<TypeId> {
        let mut tu = Datatype::new_unicode(name, sz, m)?;
        tu.id = hash_name(name);
        self.find_add(tu)
    }

    /// If a *core* character data-type of the given size exists, return it
    /// (`getTypeChar(int4 s)`).
    ///
    /// # Errors
    /// There is no such data-type.
    pub fn get_type_char_sized(&self, s: i32) -> CoreResult<TypeId> {
        if (0..5).contains(&s) {
            if let Some(res) = self.charcache[s as usize] {
                return Ok(res);
            }
        }
        Err(CoreError::low("Request for unsupported character data-type"))
    }

    /// Get atomic data-type of the given size and metatype, excluding `char`: a 1-byte integer
    /// request will not return a char (`getBaseNoChar`).
    pub fn get_base_no_char(&mut self, s: i32, m: Metatype) -> CoreResult<TypeId> {
        if s == 1 && m == Metatype::Int {
            if let Some(nc) = self.type_nochar {
                // Jump in and return the non character based type (as the main get_base would
                // return char)
                return Ok(nc);
            }
        }
        self.get_base(s, m)
    }

    /// Get one of the "base" data-types of the given size and metatype (`getBase`). This is
    /// called a lot, so it goes through the cache first.
    ///
    /// A size beyond `max_basetype_size` yields an array of unknown bytes.
    ///
    /// # Errors
    /// A negative size, or no core 1-byte unknown type to build a large array from.
    pub fn get_base(&mut self, s: i32, m: Metatype) -> CoreResult<TypeId> {
        if (0..9).contains(&s) {
            if let Some(col) = cache_col(m) {
                if let Some(ct) = self.typecache[s as usize][col] {
                    return Ok(ct);
                }
            }
        } else if m == Metatype::Float {
            // A missing cache entry is built below rather than yielding "no type"
            if s == 10 {
                if let Some(t) = self.typecache10 {
                    return Ok(t);
                }
            }
            if s == 16 {
                if let Some(t) = self.typecache16 {
                    return Ok(t);
                }
            }
        }
        if s > self.env.max_basetype_size {
            // Create array of unknown bytes to match size
            let col = cache_col(Metatype::Unknown).expect("unknown is in the cache range");
            let ct = self.typecache[1][col]
                .ok_or_else(|| CoreError::low("No core 1-byte unknown data-type"))?;
            return self.get_type_array(s, ct);
        }
        let tmp = Datatype::new_base(s, m)?;
        self.find_add(tmp)
    }

    /// Get or create a named atomic data-type (`getBase(s,m,n)`).
    pub fn get_base_named(&mut self, s: i32, m: Metatype, n: &str) -> CoreResult<TypeId> {
        let mut tmp = Datatype::new_base_named(s, m, n)?;
        tmp.id = hash_name(n);
        self.find_add(tmp)
    }

    /// The core anonymous "code" data-type (`getTypeCode()`), with no prototype; appropriate for
    /// anonymous function pointers.
    pub fn get_type_code(&mut self) -> CoreResult<TypeId> {
        let col = cache_col(Metatype::Code).expect("code is in the cache range");
        if let Some(ct) = self.typecache[1][col] {
            return Ok(ct);
        }
        let mut tmp = Datatype::new_code(); // A generic code object
        tmp.mark_complete(); // which is considered complete
        self.find_add(tmp)
    }

    /// Create a "function" or "executable" data-type with a name and no prototype
    /// (`getTypeCode(name)`).
    pub fn get_type_code_named(&mut self, nm: &str) -> CoreResult<TypeId> {
        if nm.is_empty() {
            return self.get_type_code();
        }
        let mut tmp = Datatype::new_code(); // Generic code data-type
        tmp.name = nm.to_string(); // with a name
        tmp.display_name = nm.to_string();
        tmp.id = hash_name(nm);
        tmp.mark_complete(); // considered complete
        self.find_add(tmp)
    }

    /// Create (or find) an anonymous code data-type carrying the given prototype
    /// (`getTypeCode(const PrototypePieces &)`). The caller turns its prototype description into
    /// a [`ProtoRef`]; as in C++ the result is variable length.
    pub fn get_type_code_with_prototype(&mut self, proto: ProtoRef) -> CoreResult<TypeId> {
        let mut tc = Datatype::new_code(); // getFuncdata type with no name
        if let DatatypeKind::Code(c) = &mut tc.kind {
            c.proto = Some(proto);
        }
        tc.flags |= fl::VARIABLE_LENGTH;
        tc.mark_complete();
        self.find_add(tc)
    }

    /// Construct a pointer data-type, stripping an ARRAY level from the pointed-to data-type
    /// (`getTypePointerStripArray`).
    pub fn get_type_pointer_strip_array(
        &mut self,
        s: i32,
        pt: TypeId,
        ws: u32,
    ) -> CoreResult<TypeId> {
        let mut pt = self.formal(pt);
        if let Some(a) = self.get(pt).as_array() {
            pt = a.arrayof; // Strip the first ARRAY type
        }
        let tmp = Datatype::new_pointer(s, pt, self.get(pt), ws)?;
        let res = self.find_add(tmp)?;
        self.calc_truncate(res)?;
        Ok(res)
    }

    /// Construct an absolute pointer data-type; allows a "pointer to array" (`getTypePointer`).
    pub fn get_type_pointer(&mut self, s: i32, pt: TypeId, ws: u32) -> CoreResult<TypeId> {
        let pt = self.formal(pt);
        let tmp = Datatype::new_pointer(s, pt, self.get(pt), ws)?;
        let res = self.find_add(tmp)?;
        self.calc_truncate(res)?;
        Ok(res)
    }

    /// Construct a *named* pointer data-type, distinguishing it from other unnamed (or
    /// differently named) pointers that otherwise have the same attributes
    /// (`getTypePointer(s,pt,ws,n)`).
    pub fn get_type_pointer_named(
        &mut self,
        s: i32,
        pt: TypeId,
        ws: u32,
        n: &str,
    ) -> CoreResult<TypeId> {
        let pt = self.formal(pt);
        let mut tmp = Datatype::new_pointer(s, pt, self.get(pt), ws)?;
        tmp.name = n.to_string();
        tmp.display_name = n.to_string();
        tmp.id = hash_name(n);
        let res = self.find_add(tmp)?;
        self.calc_truncate(res)?;
        Ok(res)
    }

    /// Build a named pointer with an address space attribute (`getTypePointerWithSpace`). It acts
    /// like a typedef of a normal pointer but can affect the resolution of constants by the type
    /// propagation system.
    pub fn get_type_pointer_with_space(
        &mut self,
        spaces: &AddrSpaceManager,
        ptr_to: TypeId,
        spc: SpaceId,
        nm: &str,
    ) -> CoreResult<TypeId> {
        let mut tp = Datatype::new_pointer_with_space(ptr_to, self.get(ptr_to), spaces.space(spc))?;
        tp.name = nm.to_string();
        tp.display_name = nm.to_string();
        tp.id = hash_name(nm);
        let res = self.find_add(tp)?;
        self.calc_truncate(res)?;
        Ok(res)
    }

    /// Construct an array data-type of `as_` elements of type `ao` (`getTypeArray`).
    pub fn get_type_array(&mut self, as_: i32, ao: TypeId) -> CoreResult<TypeId> {
        let ao = self.formal(ao);
        let tmp = Datatype::new_array(as_, ao, self.get(ao))?;
        self.find_add(tmp)
    }

    /// Create an enumeration with no named values and the default size and metatype
    /// (`getTypeEnum`). Named values must be added later ([`TypeFactory::set_enum_values`]).
    pub fn get_type_enum(&mut self, n: &str) -> CoreResult<TypeId> {
        let mut tmp = Datatype::new_enum(self.enumsize, self.enumtype, n)?;
        tmp.id = hash_name(n);
        self.find_add(tmp)
    }

    /// Create the special spacebase data-type with an associated address space and scope
    /// (`getTypeSpacebase`). `addr` specifies the function scope, or is invalid for global scope.
    pub fn get_type_spacebase(
        &mut self,
        space: SpaceId,
        addr: crate::decompiler::core::address::Address,
    ) -> CoreResult<TypeId> {
        let tsb = Datatype::new_spacebase(space, addr);
        self.find_add(tsb)
    }

    /// Find or create a data-type identical to `ct` except for its name and id, i.e. a typedef
    /// (`getTypedef`). A zero `id` is replaced by the hash of the name.
    ///
    /// # Errors
    /// The name and id already describe a data-type that is not a typedef of `ct`.
    pub fn get_typedef(
        &mut self,
        ct: TypeId,
        name: &str,
        id: u64,
        format: u32,
    ) -> CoreResult<TypeId> {
        let id = if id == 0 { hash_name(name) } else { id };
        if let Some(res) = self.find_by_id_local(name, id) {
            if Some(ct) != self.get(res).typedef_imm {
                return Err(CoreError::low(format!(
                    "Trying to create typedef of existing type: {name}"
                )));
            }
            return Ok(res);
        }
        let mut res = self.get(ct).clone(); // Clone everything
        res.name = name.to_string(); // But a new name
        res.display_name = name.to_string();
        res.id = id; // and new id
        res.flags &= !fl::CORETYPE; // Not a core type
        res.typedef_imm = Some(ct);
        res.set_display_format(format);
        let incomplete = res.is_incomplete();
        let rid = self.insert(res)?;
        if incomplete {
            self.incomplete_typedef.push(rid);
        }
        Ok(rid)
    }

    /// Data-types defined as a typedef of a type that was incomplete when the typedef was made.
    pub fn incomplete_typedefs(&self) -> &[TypeId] {
        &self.incomplete_typedef
    }

    pub(super) fn incomplete_typedefs_mut(&mut self) -> &mut Vec<TypeId> {
        &mut self.incomplete_typedef
    }

    /// If a pointer has the architecture's alternate size, give it a truncated (`sizeOfPointer`)
    /// pointer as a sub-component (`TypePointer::calcTruncate`), computed for the pointer `id`
    /// already in the factory.
    pub(super) fn calc_truncate(&mut self, id: TypeId) -> CoreResult<()> {
        let dt = self.get(id);
        let Some(p) = dt.as_pointer() else { return Ok(()) };
        if p.truncate.is_some() || dt.size != self.size_of_alt_pointer {
            return Ok(());
        }
        let trunc = self.resize_pointer_value(&dt.clone(), self.size_of_pointer)?;
        let big = self.env.big_endian;
        let dt = self.get_mut(id);
        if let DatatypeKind::Pointer(p) = &mut dt.kind {
            p.truncate = Some(trunc);
        }
        if big {
            dt.flags |= fl::TRUNCATE_BIGENDIAN;
        }
        Ok(())
    }

    /// `calc_truncate` for a pointer value not (yet) in the factory, as used while decoding.
    pub(super) fn calc_truncate_value(&mut self, dt: &mut Datatype) -> CoreResult<()> {
        let Some(p) = dt.as_pointer() else { return Ok(()) };
        if p.truncate.is_some() || dt.size != self.size_of_alt_pointer {
            return Ok(());
        }
        let trunc = self.resize_pointer_value(&dt.clone(), self.size_of_pointer)?;
        if let DatatypeKind::Pointer(p) = &mut dt.kind {
            p.truncate = Some(trunc);
        }
        if self.env.big_endian {
            dt.flags |= fl::TRUNCATE_BIGENDIAN;
        }
        Ok(())
    }

    fn resize_pointer_value(&mut self, ptr: &Datatype, new_size: i32) -> CoreResult<TypeId> {
        let Some(&PointerData { ptrto, wordsize, .. }) = ptr.as_pointer() else {
            return Err(CoreError::low("Not a pointer data-type"));
        };
        let pt = self.formal(ptrto);
        let tmp = Datatype::new_pointer(new_size, pt, self.get(pt), wordsize)?;
        self.find_add(tmp)
    }

    /// Build a resized pointer based on the given pointer, preserving all its properties but the
    /// size (`resizePointer`).
    ///
    /// # Errors
    /// `ptr` is not a pointer.
    pub fn resize_pointer(&mut self, ptr: TypeId, new_size: i32) -> CoreResult<TypeId> {
        let p = self.get(ptr).clone();
        self.resize_pointer_value(&p, new_size)
    }

    /// Build a resized integer based on the given integer (`resizeInteger`).
    pub fn resize_integer(&mut self, ct: TypeId, new_size: i32) -> CoreResult<TypeId> {
        let d = self.get(ct);
        if new_size == d.size {
            return Ok(ct);
        }
        let mut meta = d.metatype;
        if meta != Metatype::Int && meta != Metatype::Uint {
            meta = Metatype::Uint;
        }
        if d.is_char_print() {
            return self.get_base(new_size, meta);
        }
        self.get_base_no_char(new_size, meta)
    }

    /// Convert a data-type that the propagation system can push around but that is not
    /// representable in the source language into a concrete data-type of the same size
    /// (`concretize`): a 1-byte code object becomes a 1-byte unknown.
    ///
    /// # Errors
    /// A code data-type whose size is not 1.
    pub fn concretize(&mut self, ct: TypeId) -> CoreResult<TypeId> {
        if self.get(ct).metatype == Metatype::Code {
            if self.get(ct).size != 1 {
                return Err(CoreError::low("Primitive code data-type that is not size 1"));
            }
            return self.get_base(1, Metatype::Unknown);
        }
        Ok(ct)
    }

    // ---- core types ---------------------------------------------------------------------

    /// Manually create a "base" core type (`setCoreType`). This must currently be called before
    /// any pointers or arrays are defined off of the type.
    pub fn set_core_type(
        &mut self,
        name: &str,
        size: i32,
        meta: Metatype,
        chartp: bool,
    ) -> CoreResult<TypeId> {
        let ct = if chartp {
            if size == 1 {
                self.get_type_char(name)?
            } else {
                self.get_type_unicode(name, size, meta)?
            }
        } else if meta == Metatype::Code {
            self.get_type_code_named(name)?
        } else if meta == Metatype::Void {
            self.get_type_void()?
        } else {
            self.get_base_named(size, meta, name)?
        };
        self.get_mut(ct).flags |= fl::CORETYPE;
        Ok(ct)
    }

    /// Install the default list of core data-types and cache them (what `buildCoreTypes` does when
    /// the architecture has no `<coretypes>` element).
    ///
    /// # Errors
    /// The alignment map is not initialised ([`TypeFactory::setup_sizes`]).
    pub fn setup_core_types(&mut self, set: CoreTypeSet) -> CoreResult<()> {
        use Metatype::*;
        let list: &[(&str, i32, Metatype, bool)] = match set {
            CoreTypeSet::Sleigh => &[
                ("void", 1, Void, false),
                ("bool", 1, Bool, false),
                ("uint1", 1, Uint, false),
                ("uint2", 2, Uint, false),
                ("uint4", 4, Uint, false),
                ("uint8", 8, Uint, false),
                ("int1", 1, Int, false),
                ("int2", 2, Int, false),
                ("int4", 4, Int, false),
                ("int8", 8, Int, false),
                ("float4", 4, Float, false),
                ("float8", 8, Float, false),
                ("float10", 10, Float, false),
                ("float16", 16, Float, false),
                ("xunknown1", 1, Unknown, false),
                ("xunknown2", 2, Unknown, false),
                ("xunknown4", 4, Unknown, false),
                ("xunknown8", 8, Unknown, false),
                ("code", 1, Code, false),
                ("char", 1, Int, true),
                ("wchar2", 2, Int, true),
                ("wchar4", 4, Int, true),
            ],
            CoreTypeSet::Ghidra => &[
                ("void", 1, Void, false),
                ("bool", 1, Bool, false),
                ("byte", 1, Uint, false),
                ("word", 2, Uint, false),
                ("dword", 4, Uint, false),
                ("qword", 8, Uint, false),
                ("char", 1, Int, true),
                ("sbyte", 1, Int, false),
                ("sword", 2, Int, false),
                ("sdword", 4, Int, false),
                ("sqword", 8, Int, false),
                ("float", 4, Float, false),
                ("float8", 8, Float, false),
                ("float10", 10, Float, false),
                ("float16", 16, Float, false),
                ("undefined", 1, Unknown, false),
                ("undefined2", 2, Unknown, false),
                ("undefined4", 4, Unknown, false),
                ("undefined8", 8, Unknown, false),
                ("code", 1, Code, false),
                ("wchar", 2, Int, true),
            ],
        };
        for &(name, size, meta, chartp) in list {
            self.set_core_type(name, size, meta, chartp)?;
        }
        self.cache_core_types();
        Ok(())
    }

    /// Run through the "core" data-types and cache the most commonly accessed ones for quick
    /// access, avoiding the tree lookup (`cacheCoreTypes`). The core data-types must have been
    /// initialised.
    pub fn cache_core_types(&mut self) {
        let ids = self.tree.clone();
        for id in ids {
            let ct = self.get(id);
            if !ct.is_core_type() {
                continue;
            }
            let (csize, meta) = (ct.size, ct.metatype);
            let (is_ascii, is_enum, is_char_print) =
                (ct.is_ascii(), ct.is_enum_type(), ct.is_char_print());
            if csize > 8 {
                if meta == Metatype::Float {
                    if csize == 10 {
                        self.typecache10 = Some(id);
                    } else if csize == 16 {
                        self.typecache16 = Some(id);
                    }
                }
                continue;
            }
            let size = csize as usize;
            let mut general = false;
            match meta {
                Metatype::Int | Metatype::Uint => {
                    if meta == Metatype::Int && size == 1 && !is_ascii {
                        self.type_nochar = Some(id);
                    }
                    if is_enum {
                        continue; // Conceivably an enumeration
                    }
                    if is_char_print {
                        if size < 5 {
                            self.charcache[size] = Some(id);
                        }
                        if is_ascii {
                            // Char is preferred over other int types
                            let col = cache_col(meta).expect("int types are in the cache range");
                            self.typecache[size][col] = Some(id);
                        }
                        // Other character types (UTF16,UTF32) are not preferred
                        continue;
                    }
                    general = true;
                }
                Metatype::Void
                | Metatype::Unknown
                | Metatype::Bool
                | Metatype::Code
                | Metatype::Float => general = true,
                _ => {}
            }
            if general {
                let col = cache_col(meta).expect("these types are in the cache range");
                if self.typecache[size][col].is_none() {
                    self.typecache[size][col] = Some(id);
                }
            }
        }
    }

    // ---- ordering for output ------------------------------------------------------------

    /// Recursively write out all the components of a data-type in dependency order
    /// (`orderRecurse`).
    fn order_recurse(&self, deporder: &mut Vec<TypeId>, mark: &mut HashSet<TypeId>, ct: TypeId) {
        if !mark.insert(ct) {
            return; // Already inserted before
        }
        let dt = self.get(ct);
        if let Some(t) = dt.typedef_imm {
            self.order_recurse(deporder, mark, t);
        }
        for i in 0..self.num_depend(ct) {
            if let Some(d) = self.depend(ct, i) {
                self.order_recurse(deporder, mark, d);
            }
        }
        deporder.push(ct);
    }

    /// All data-types, placed so that if the definition of `a` depends on the definition of `b`,
    /// `b` occurs earlier (`dependentOrder`).
    pub fn dependent_order(&self) -> Vec<TypeId> {
        let mut deporder = Vec::new();
        let mut mark = HashSet::new();
        for &t in &self.tree {
            self.order_recurse(&mut deporder, &mut mark, t);
        }
        deporder
    }
}

impl TypeFactory {
    /// `TypePointer::compare` of two pointers `da`, `db` with pointer data `p`, `q`.
    fn compare_pointer(
        &self,
        da: &Datatype,
        db: &Datatype,
        p: &PointerData,
        q: &PointerData,
        level: i32,
    ) -> i32 {
        let res = compare_base(da, db);
        if res != 0 {
            return res;
        }
        if p.wordsize != q.wordsize {
            return if p.wordsize < q.wordsize { -1 } else { 1 };
        }
        if p.space != q.space {
            return compare_pointer_space(p.space, q.space);
        }
        let level = level - 1;
        if level < 0 {
            return compare_by_id(da, db);
        }
        self.compare(p.ptrto, q.ptrto, level) // Compare whats pointed to
    }

    /// `compare` of the three partial data-types: the common order, then the offset, then the
    /// containing data-types.
    #[allow(clippy::too_many_arguments)]
    fn compare_partial(
        &self,
        da: &Datatype,
        db: &Datatype,
        cont_a: TypeId,
        cont_b: TypeId,
        off_a: i32,
        off_b: i32,
        level: i32,
    ) -> i32 {
        let res = compare_base(da, db);
        if res != 0 {
            return res;
        }
        // Both must be partial
        if off_a != off_b {
            return if off_a < off_b { -1 } else { 1 };
        }
        let level = level - 1;
        if level < 0 {
            return compare_by_id(da, db);
        }
        self.compare(cont_a, cont_b, level) // Compare the underlying container
    }

    /// Compare meta-data of two fields for use with the structure `compare`
    /// (`TypeField::compare`): offset, name, then the metatype of the field data-type.
    pub fn compare_field(&self, a: &TypeField, b: &TypeField) -> i32 {
        if a.offset != b.offset {
            return if a.offset < b.offset { -1 } else { 1 };
        }
        if a.name != b.name {
            return if a.name < b.name { -1 } else { 1 };
        }
        let (m1, m2) = (self.get(a.ty).metatype, self.get(b.ty).metatype);
        if m1 != m2 {
            return if m1 < m2 { -1 } else { 1 };
        }
        0
    }

    /// Compare meta-data of two bit-fields for use with the structure `compare`
    /// (`TypeBitField::compare`).
    pub fn compare_bitfield(&self, a: &TypeBitField, b: &TypeBitField) -> i32 {
        let res = a.bits.compare(&b.bits);
        if res != 0 {
            return res;
        }
        if a.name != b.name {
            return if a.name < b.name { -1 } else { 1 };
        }
        let (m1, m2) = (self.get(a.ty).metatype, self.get(b.ty).metatype);
        if m1 != m2 {
            return if m1 < m2 { -1 } else { 1 };
        }
        0
    }
}

/// `Datatype::compare`: sub-metatype, then bigger sizes first.
fn compare_base(a: &Datatype, b: &Datatype) -> i32 {
    if a.submeta != b.submeta {
        return if a.submeta < b.submeta { -1 } else { 1 };
    }
    if a.size != b.size {
        return b.size.wrapping_sub(a.size);
    }
    0
}

/// The fallback of a level-limited comparison: order by id.
fn compare_by_id(a: &Datatype, b: &Datatype) -> i32 {
    if a.id == b.id {
        0
    } else if a.id < b.id {
        -1
    } else {
        1
    }
}
