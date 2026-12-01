//! Symbols (`Symbol` and its subclasses in `database.hh`).
//!
//! C++ has a base `Symbol` and five subclasses: `FunctionSymbol`, `EquateSymbol`,
//! `UnionFacetSymbol`, `LabSymbol` and `ExternRefSymbol`. The set is closed and the subclasses
//! only add a field or two, so a [`Symbol`] holds the common state plus a [`SymbolKind`] enum.
//! (`HighSymbol`, the decompiler-facing wrapper of `variable.hh`, is a different class that
//! belongs to D11b.)

use crate::decompiler::core::address::{calc_mask, sign_extend_sized, Address};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};

use super::ids::{EntryId, FuncId, ScopeId};

/// Display (`dispflags`) properties of a symbol (`Symbol` enum).
pub mod dispflags {
    /// Force hexadecimal printing of a constant symbol.
    pub const FORCE_HEX: u32 = 1;
    /// Force decimal printing of a constant symbol.
    pub const FORCE_DEC: u32 = 2;
    /// Force octal printing of a constant symbol.
    pub const FORCE_OCT: u32 = 3;
    /// Force binary printing of a constant symbol.
    pub const FORCE_BIN: u32 = 4;
    /// Force an integer to be printed as a character constant.
    pub const FORCE_CHAR: u32 = 5;
    /// Only the size of the symbol is type-locked.
    pub const SIZE_TYPELOCK: u32 = 8;
    /// The symbol should not speculatively merge automatically.
    pub const ISOLATE: u32 = 16;
    /// Some `SymbolEntry`s did not get merged.
    pub const MERGE_PROBLEMS: u32 = 32;
    /// This is the `this` symbol of a class method.
    pub const IS_THIS_PTR: u32 = 64;
}

/// The specialised symbol categories (`Symbol` enum).
pub mod category {
    /// Not in a special category.
    pub const NO_CATEGORY: i16 = -1;
    /// A parameter of a function.
    pub const FUNCTION_PARAMETER: i16 = 0;
    /// Holds *equate* information about a constant.
    pub const EQUATE: i16 = 1;
    /// Read or write facing union field information.
    pub const UNION_FACET: i16 = 2;
    /// Temporary placeholder for an input symbol before parameters are formalised.
    pub const FAKE_INPUT: i16 = 3;
}

/// The base of the internal symbol ids (`Symbol::ID_BASE`).
pub const SYMBOL_ID_BASE: u64 = 0x4000_0000_0000_0000;

/// What a [`Symbol`] is, beyond a name and a data-type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    /// A plain `Symbol`.
    Plain,
    /// A `FunctionSymbol`: an executable function. The `Funcdata` itself is created by D13.
    Function {
        /// Minimum number of bytes to consume with the start address (`consumeSize`).
        consume_size: i32,
        /// The function (`fd`), once D13 has created it.
        function: Option<FuncId>,
    },
    /// An `EquateSymbol`: the name of, or a forced display conversion of, a constant.
    Equate {
        /// The value of the constant being equated.
        value: u64,
    },
    /// A `UnionFacetSymbol`: forces a particular field of a union at a particular point.
    UnionFacet {
        /// The field to associate with the access (-1 for the whole union).
        field_num: i32,
        /// Does the facet match any op at the address?
        addr_based: bool,
    },
    /// A `LabSymbol`: labels code internal to a function.
    Label,
    /// An `ExternRefSymbol`: a function that is not mapped into the image.
    ExternRef {
        /// The placeholder address the system hangs meta-data on (`refaddr`).
        ref_addr: Address,
    },
}

/// A named, typed thing that lives in a scope (`Symbol`).
#[derive(Clone, Debug)]
pub struct Symbol {
    pub(crate) scope: ScopeId,
    pub(crate) name: String,
    pub(crate) display_name: String,
    pub(crate) type_id: TypeId,
    pub(crate) name_dedup: u32,
    pub(crate) flags: u32,
    pub(crate) dispflags: u32,
    pub(crate) category: i16,
    pub(crate) catindex: u16,
    pub(crate) symbol_id: u64,
    pub(crate) mapentry: Vec<EntryId>,
    pub(crate) whole_count: u32,
    pub(crate) kind: SymbolKind,
}

impl Symbol {
    /// A plain symbol with a name and data-type (`Symbol(sc, nm, ct)`).
    pub fn new(scope: ScopeId, name: &str, type_id: TypeId) -> Self {
        Symbol {
            scope,
            name: name.to_string(),
            display_name: name.to_string(),
            type_id,
            name_dedup: 0,
            flags: 0,
            dispflags: 0,
            category: category::NO_CATEGORY,
            catindex: 0,
            symbol_id: 0,
            mapentry: Vec::new(),
            whole_count: 0,
            kind: SymbolKind::Plain,
        }
    }

    /// A function symbol (`FunctionSymbol(sc, nm, size)`). The data-type is `code` and the
    /// symbol is name- and type-locked.
    pub fn function(
        scope: ScopeId,
        name: &str,
        consume_size: i32,
        types: &mut TypeFactory,
    ) -> crate::decompiler::core::error::CoreResult<Self> {
        let code = types.get_type_code()?;
        let mut s = Symbol::new(scope, name, code);
        s.flags |= vf::NAMELOCK | vf::TYPELOCK;
        s.kind = SymbolKind::Function { consume_size, function: None };
        Ok(s)
    }

    /// An equate (`EquateSymbol(sc, nm, format, val)`): `name` may be empty for a plain display
    /// conversion; `format` is 0 for none.
    pub fn equate(
        scope: ScopeId,
        name: &str,
        format: u32,
        value: u64,
        types: &mut TypeFactory,
    ) -> crate::decompiler::core::error::CoreResult<Self> {
        let unknown1 = types.get_base(1, Metatype::Unknown)?;
        let mut s = Symbol::new(scope, name, unknown1);
        s.category = category::EQUATE;
        s.dispflags |= format;
        s.kind = SymbolKind::Equate { value };
        Ok(s)
    }

    /// A union facet (`UnionFacetSymbol(sc, nm, unionDt, fldNum, isAddr)`).
    pub fn union_facet(
        scope: ScopeId,
        name: &str,
        union_type: TypeId,
        field_num: i32,
        addr_based: bool,
    ) -> Self {
        let mut s = Symbol::new(scope, name, union_type);
        s.category = category::UNION_FACET;
        s.kind = SymbolKind::UnionFacet { field_num, addr_based };
        s
    }

    /// A code label (`LabSymbol(sc, nm)`), with a size 1 placeholder data-type.
    pub fn label(
        scope: ScopeId,
        name: &str,
        types: &mut TypeFactory,
    ) -> crate::decompiler::core::error::CoreResult<Self> {
        let unknown1 = types.get_base(1, Metatype::Unknown)?;
        let mut s = Symbol::new(scope, name, unknown1);
        s.kind = SymbolKind::Label;
        Ok(s)
    }

    /// An external reference (`ExternRefSymbol(sc, ref, nm)`): the data-type is a pointer to
    /// `code`; an empty `name` becomes `<space shortcut><address>_exref`.
    pub fn extern_ref(
        scope: ScopeId,
        ref_addr: Address,
        name: &str,
        types: &mut TypeFactory,
        spaces: &crate::decompiler::core::space_manager::AddrSpaceManager,
    ) -> crate::decompiler::core::error::CoreResult<Self> {
        let code = types.get_type_code()?;
        let spc = spaces.space(ref_addr.space);
        let ptr = types.get_type_pointer(spc.addr_size() as i32, code, spc.word_size())?;
        let mut name = name.to_string();
        if name.is_empty() {
            let mut s = String::new();
            s.push(ref_addr.shortcut(spaces));
            ref_addr.print_raw(spaces, &mut s).expect("writing to a String");
            s.push_str("_exref"); // Indicate this is an external reference variable
            name = s;
        }
        let mut s = Symbol::new(scope, &name, ptr);
        s.flags |= vf::EXTERNREF | vf::TYPELOCK;
        s.kind = SymbolKind::ExternRef { ref_addr };
        Ok(s)
    }

    /// The scope that owns this symbol (`getScope`).
    pub fn scope(&self) -> ScopeId {
        self.scope
    }

    /// The local name (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The name to display in output (`getDisplayName`).
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The data-type (`getType`).
    pub fn type_id(&self) -> TypeId {
        self.type_id
    }

    /// The unique id, 0 if unassigned (`getId`).
    pub fn id(&self) -> u64 {
        self.symbol_id
    }

    /// The Varnode-like boolean properties (`getFlags`).
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// The format to display the symbol in (`getDisplayFormat`).
    pub fn display_format(&self) -> u32 {
        self.dispflags & 7
    }

    /// The raw display flags.
    pub fn disp_flags(&self) -> u32 {
        self.dispflags
    }

    /// The category (`getCategory`).
    pub fn category(&self) -> i16 {
        self.category
    }

    /// The position within its category (`getCategoryIndex`).
    pub fn category_index(&self) -> u16 {
        self.catindex
    }

    /// What kind of symbol this is.
    pub fn kind(&self) -> &SymbolKind {
        &self.kind
    }

    /// Is the data-type locked (`isTypeLocked`)?
    pub fn is_type_locked(&self) -> bool {
        self.flags & vf::TYPELOCK != 0
    }

    /// Is the name locked (`isNameLocked`)?
    pub fn is_name_locked(&self) -> bool {
        self.flags & vf::NAMELOCK != 0
    }

    /// Is only the size of the symbol type-locked (`isSizeTypeLocked`)?
    pub fn is_size_type_locked(&self) -> bool {
        self.dispflags & dispflags::SIZE_TYPELOCK != 0
    }

    /// Is the symbol volatile (`isVolatile`)?
    pub fn is_volatile(&self) -> bool {
        self.flags & vf::VOLATIL != 0
    }

    /// Is this the `this` pointer of a class method (`isThisPointer`)?
    pub fn is_this_pointer(&self) -> bool {
        self.dispflags & dispflags::IS_THIS_PTR != 0
    }

    /// Is the storage really a pointer to the true symbol (`isIndirectStorage`)?
    pub fn is_indirect_storage(&self) -> bool {
        self.flags & vf::INDIRECTSTORAGE != 0
    }

    /// Is this a reference to the function return value (`isHiddenReturn`)?
    pub fn is_hidden_return(&self) -> bool {
        self.flags & vf::HIDDENRETPARM != 0
    }

    /// Does the symbol have an undefined name (`isNameUndefined`)?
    pub fn is_name_undefined(&self) -> bool {
        self.name.len() == 15 && self.name.starts_with("$$undef")
    }

    /// Does the symbol have more than one *entire* mapping (`isMultiEntry`)?
    pub fn is_multi_entry(&self) -> bool {
        self.whole_count > 1
    }

    /// Were some `SymbolEntry`s not merged (`hasMergeProblems`)?
    pub fn has_merge_problems(&self) -> bool {
        self.dispflags & dispflags::MERGE_PROBLEMS != 0
    }

    /// Mark that some `SymbolEntry`s could not be merged (`setMergeProblems`).
    pub fn set_merge_problems(&mut self) {
        self.dispflags |= dispflags::MERGE_PROBLEMS;
    }

    /// Is the symbol isolated from speculative merging (`isIsolated`)?
    pub fn is_isolated(&self) -> bool {
        self.dispflags & dispflags::ISOLATE != 0
    }

    /// Set whether the symbol is isolated from speculative merging (`setIsolated`). An isolated
    /// symbol is type-locked.
    pub fn set_isolated(&mut self, val: bool, types: &TypeFactory) {
        if val {
            self.dispflags |= dispflags::ISOLATE;
            self.flags |= vf::TYPELOCK;
            self.check_size_type_lock(types);
        } else {
            self.dispflags &= !dispflags::ISOLATE;
        }
    }

    /// The number of storage entries (`numEntries`).
    pub fn num_entries(&self) -> usize {
        self.mapentry.len()
    }

    /// The storage entries (`getMapEntry(i)`).
    pub fn entries(&self) -> &[EntryId] {
        &self.mapentry
    }

    /// The number of bytes a storage entry of this symbol consumes in the address map
    /// (`getBytesConsumed`): the size of the data-type, except for functions.
    pub fn bytes_consumed(&self, types: &TypeFactory) -> i32 {
        match self.kind {
            SymbolKind::Function { consume_size, .. } => consume_size,
            _ => types.get(self.type_id).size(),
        }
    }

    /// Decide whether the symbol has the special property `size_typelock`: the size is locked
    /// but the data-type is not and can float (`checkSizeTypeLock`).
    pub(crate) fn check_size_type_lock(&mut self, types: &TypeFactory) {
        self.dispflags &= !dispflags::SIZE_TYPELOCK;
        if self.is_type_locked() && types.get(self.type_id).metatype() == Metatype::Unknown {
            self.dispflags |= dispflags::SIZE_TYPELOCK;
        }
    }

    /// Toggle whether this is the `this` pointer of a class method (`setThisPointer`).
    pub(crate) fn set_this_pointer(&mut self, val: bool) {
        if val {
            self.dispflags |= dispflags::IS_THIS_PTR;
        } else {
            self.dispflags &= !dispflags::IS_THIS_PTR;
        }
    }

    /// Force a display format for a constant symbol (`setDisplayFormat`).
    pub(crate) fn set_display_format(&mut self, val: u32) {
        self.dispflags &= 0xffff_fff8;
        self.dispflags |= val;
    }

    /// For an equate: is `op2_value` similar to the equated value, i.e. a transform of it that
    /// should survive negation, two's complementing, or adding or subtracting 1
    /// (`EquateSymbol::isValueClose`)? Always false for other kinds.
    pub fn is_value_close(&self, op2_value: u64, size: i32) -> bool {
        let SymbolKind::Equate { value } = self.kind else { return false };
        if value == op2_value {
            return true;
        }
        let mask = calc_mask(size);
        let mask_value = value & mask;
        if mask_value != value {
            // '1' bits are getting masked off: make sure only sign-extension is
            if value != sign_extend_sized(mask_value, size, 8) {
                return false;
            }
        }
        if mask_value == (op2_value & mask) {
            return true;
        }
        if mask_value == (!op2_value & mask) {
            return true;
        }
        if mask_value == (op2_value.wrapping_neg() & mask) {
            return true;
        }
        if mask_value == (op2_value.wrapping_add(1) & mask) {
            return true;
        }
        mask_value == (op2_value.wrapping_sub(1) & mask)
    }
}
