//! Generating symbol names (`buildVariableName`, `buildUndefinedName`, `makeNameUnique`,
//! `buildDefaultName`, `assignDefaultNames`).

use std::fmt::Write;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::{TypeFactory, TypeId};

use super::db::Database;
use super::ids::{ScopeId, SymbolId};
use super::scope_ops::{build_undefined_name, find_first_by_name};
use super::symbol::category;

/// What name generation needs to know about the machine: space names and sizes, register names,
/// and data-type names. (`Architecture::translate` and `Architecture::types` in C++.)
#[derive(Clone, Copy)]
pub struct NameEnv<'a> {
    /// The address spaces.
    pub spaces: &'a AddrSpaceManager,
    /// Register names.
    pub regs: &'a dyn RegisterLookup,
    /// The data-types.
    pub types: &'a TypeFactory,
}

/// The facts about a representative `Varnode` that `buildDefaultName` uses.
#[derive(Clone, Copy, Debug)]
pub struct VarnodeNameInfo {
    /// The storage address (`getAddr`).
    pub addr: Address,
    /// The Varnode flags (`getFlags`).
    pub flags: u32,
    /// The code address where the Varnode is used (`getUsePoint`), needed only if the Varnode
    /// is not address-tied and the scope is a function's local scope; otherwise invalid.
    pub use_point: Address,
    /// Is the Varnode's high variable an input (`HighVariable::isInput`)?
    pub is_input: bool,
}

/// `s << hex << setfill('0') << setw(width) << val`.
fn hex_padded(s: &mut String, val: u64, width: usize) {
    write!(s, "{val:0width$x}").expect("writing to a String");
}

/// Capitalise the first character of a space name.
fn capitalized(name: &str) -> String {
    let mut c = name.chars();
    match c.next() {
        Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
        None => String::new(),
    }
}

impl Database {
    /// A special internal name for a symbol that has no name, that does not collide with other
    /// names in the scope (`buildUndefinedName`).
    ///
    /// # Errors
    /// The numbering is exhausted.
    pub fn build_undefined_name(&self, scope: ScopeId) -> CoreResult<String> {
        build_undefined_name(&self.scopes[scope].nametree)
    }

    /// Produce a version of a symbol name that does not collide with the names in the scope: the
    /// name itself if it is unused, else the name with `_NN` appended, or `_xNNNNN` once past 99
    /// (`makeNameUnique`).
    ///
    /// # Errors
    /// A unique name cannot be found.
    pub fn make_name_unique(&self, scope: ScopeId, nm: &str) -> CoreResult<String> {
        let tree = &self.scopes[scope].nametree;
        let Some(first) = find_first_by_name(tree, nm) else {
            return Ok(nm.to_string()); // nm is already unique
        };
        // The symbols from the first with the name up to (not including) the bound, which is
        // past every `nm_xNNNNN`
        let bound = (format!("{nm}_x99999"), u32::MAX);
        let candidates: Vec<&str> = tree
            .range(first.clone()..bound)
            .map(|(k, _)| k.0.as_str())
            .collect();
        let nmlen = nm.len();
        let mut uniqid = u32::MAX;
        // `--iter2` walks back from the bound to `first`, which is the end of the search
        for (idx, bname) in candidates.iter().enumerate().rev() {
            if idx == 0 {
                break; // iter == iter2
            }
            uniqid = u32::MAX;
            let b = bname.as_bytes();
            let mut is_x_form = false;
            let mut dig_count = 0;
            if b.len() >= nmlen + 3 && b[nmlen] == b'_' {
                // Collect the last id
                let mut i = nmlen + 1;
                if b[i] == b'x' {
                    i += 1; // 5 digit form
                    is_x_form = true;
                }
                uniqid = 0;
                for &dig in &b[i..] {
                    if !dig.is_ascii_digit() {
                        // Everything after '_' must be a digit, or not in our format
                        uniqid = u32::MAX;
                        break;
                    }
                    uniqid = uniqid.wrapping_mul(10).wrapping_add((dig - b'0') as u32);
                    dig_count += 1;
                }
            }
            if is_x_form && dig_count != 5 {
                uniqid = u32::MAX; // x form, but not right number of digits
            } else if !is_x_form && dig_count != 2 {
                uniqid = u32::MAX;
            }
            if uniqid != u32::MAX {
                break;
            }
        }
        let res = if uniqid == u32::MAX {
            format!("{nm}_00") // no other names matching our convention: start a new sequence
        } else {
            let uniqid = uniqid + 1;
            if uniqid < 100 {
                format!("{nm}_{uniqid:02}")
            } else {
                format!("{nm}_x{uniqid:05}")
            }
        };
        if find_first_by_name(tree, &res).is_some() {
            return Err(CoreError::low(format!("Unable to uniquify name: {res}")));
        }
        Ok(res)
    }

    /// Build a generic variable name from an address and data-type (`buildVariableName`).
    ///
    /// `pc` is the address at which the name is used, `ct` a data-type that informs the name,
    /// `index` an index used to make the name unique, which is updated, and `flags` the
    /// properties of the variable.
    ///
    /// # Errors
    /// A unique name cannot be found.
    pub fn build_variable_name(
        &self,
        scope: ScopeId,
        addr: &Address,
        _pc: &Address,
        ct: Option<TypeId>,
        index: &mut i32,
        flags: u32,
        env: &NameEnv<'_>,
    ) -> CoreResult<String> {
        if let Some(name) = self.local_variable_name(scope, addr, ct, flags, env)? {
            return Ok(name); // `ScopeLocal::buildVariableName`
        }
        let spc = env.spaces.get_space(addr.space);
        let need_space = || {
            spc.ok_or_else(|| CoreError::low("A generic name needs a valid address"))
        };
        let sz = ct.map_or(1, |t| env.types.get(t).size());
        let mut s = String::new();
        let reg_name = |size: i32| env.regs.get_register_name(addr.space, addr.offset, size);
        let name_base = |s: &mut String| {
            if let Some(t) = ct {
                let _ = env.types.print_name_base(t, s);
            }
        };

        if flags & vf::UNAFFECTED != 0 {
            if flags & vf::RETURN_ADDRESS != 0 {
                s.push_str("unaff_retaddr");
            } else {
                match reg_name(sz) {
                    Some(n) if !n.is_empty() => {
                        s.push_str("unaff_");
                        s.push_str(&n);
                    }
                    _ => {
                        s.push_str("unaff_");
                        hex_padded(&mut s, addr.offset, 8);
                    }
                }
            }
        } else if flags & vf::PERSIST != 0 {
            match reg_name(sz) {
                Some(n) if !n.is_empty() => s.push_str(&n),
                _ => {
                    let spc = need_space()?;
                    name_base(&mut s);
                    s.push_str(&capitalized(spc.name())); // Capitalize space
                    hex_padded(
                        &mut s,
                        AddrSpace::byte_to_address(addr.offset, spc.word_size()),
                        2 * spc.addr_size() as usize,
                    );
                }
            }
        } else if flags & vf::INPUT != 0 && *index < 0 {
            // Irregular input
            match reg_name(sz) {
                Some(n) if !n.is_empty() => {
                    s.push_str("in_");
                    s.push_str(&n);
                }
                _ => {
                    let spc = need_space()?;
                    s.push_str("in_");
                    s.push_str(spc.name());
                    s.push('_');
                    hex_padded(&mut s, addr.offset, 8);
                }
            }
        } else if flags & vf::INPUT != 0 {
            // Regular parameter
            write!(s, "param_{}", *index).expect("writing to a String");
        } else if flags & vf::ADDRTIED != 0 {
            let spc = need_space()?;
            name_base(&mut s);
            s.push_str(&capitalized(spc.name()));
            hex_padded(
                &mut s,
                AddrSpace::byte_to_address(addr.offset, spc.word_size()),
                2 * spc.addr_size() as usize,
            );
        } else if flags & vf::INDIRECT_CREATION != 0 {
            s.push_str("extraout_");
            match reg_name(sz) {
                Some(n) if !n.is_empty() => s.push_str(&n),
                _ => s.push_str("var"),
            }
        } else {
            // Some sort of local variable
            name_base(&mut s);
            write!(s, "Var{}", *index).expect("writing to a String");
            *index += 1;
            let tree = &self.scopes[scope].nametree;
            if find_first_by_name(tree, &s).is_some() {
                // The name already exists: try bumping the index a few times before
                // falling back on makeNameUnique
                for _ in 0..10 {
                    let mut s2 = String::new();
                    name_base(&mut s2);
                    write!(s2, "Var{}", *index).expect("writing to a String");
                    *index += 1;
                    if find_first_by_name(tree, &s2).is_none() {
                        return Ok(s2);
                    }
                }
            }
        }
        self.make_name_unique(scope, &s)
    }

    /// Build a default name for a symbol from the properties of the symbol and of a
    /// representative Varnode, if there is one (`buildDefaultName`). `vn` is `None` when there
    /// is no Varnode or it is a constant. `base` is the index used to uniquify the name, and is
    /// updated.
    ///
    /// # Errors
    /// A unique name cannot be found.
    pub fn build_default_name(
        &self,
        scope: ScopeId,
        sym: SymbolId,
        base: &mut i32,
        vn: Option<&VarnodeNameInfo>,
        env: &NameEnv<'_>,
    ) -> CoreResult<String> {
        let s = &self.symbols[sym];
        if let Some(vn) = vn {
            if s.category == category::FUNCTION_PARAMETER || vn.is_input {
                let mut index = -1;
                if s.category == category::FUNCTION_PARAMETER {
                    index = s.catindex as i32 + 1;
                }
                return self.build_variable_name(
                    scope,
                    &vn.addr,
                    &vn.use_point,
                    Some(s.type_id),
                    &mut index,
                    vn.flags | vf::INPUT,
                    env,
                );
            }
            return self.build_variable_name(
                scope,
                &vn.addr,
                &vn.use_point,
                Some(s.type_id),
                base,
                vn.flags,
                env,
            );
        }
        if let Some(&eid) = s.mapentry.first() {
            let entry = &self.entries[eid];
            let addr = entry.addr;
            let usepoint = entry.first_use_address();
            let mut flags = if usepoint.is_invalid() { vf::ADDRTIED } else { 0 };
            if s.category == category::FUNCTION_PARAMETER {
                flags |= vf::INPUT;
                let mut index = s.catindex as i32 + 1;
                return self.build_variable_name(
                    scope,
                    &addr,
                    &usepoint,
                    Some(s.type_id),
                    &mut index,
                    flags,
                    env,
                );
            }
            return self.build_variable_name(scope, &addr, &usepoint, Some(s.type_id), base, flags, env);
        }
        // Should never reach here
        self.build_variable_name(
            scope,
            &Address::invalid(),
            &Address::invalid(),
            Some(s.type_id),
            base,
            0,
            env,
        )
    }

    /// Give a default name, built with `build_default_name`, to every symbol of the scope whose
    /// name is undefined (`assignDefaultNames`). `base` is the index to start at.
    ///
    /// # Errors
    /// A unique name cannot be found.
    pub fn assign_default_names(
        &mut self,
        scope: ScopeId,
        base: &mut i32,
        env: &NameEnv<'_>,
    ) -> CoreResult<()> {
        // Symbols ordered after "$$undef" whose name is undefined
        let probe = ("$$undef".to_string(), 0u32);
        let todo: Vec<SymbolId> = self.scopes[scope]
            .nametree
            .range((std::ops::Bound::Excluded(probe), std::ops::Bound::Unbounded))
            .map(|(_, s)| *s)
            .take_while(|s| self.symbols[*s].is_name_undefined())
            .collect();
        for sym in todo {
            let nm = self.build_default_name(scope, sym, base, None, env)?;
            self.rename_symbol(scope, sym, &nm)?;
        }
        Ok(())
    }
}
