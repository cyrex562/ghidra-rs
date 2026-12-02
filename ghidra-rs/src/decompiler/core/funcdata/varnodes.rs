//! Varnode creation, search, destruction and replacement (`funcdata_varnode.cc`).

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{fspec_offset, CallSpecId};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{DefClass, HighId, IrGraph, NoBlocks, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

impl Funcdata {
    // ---- creation ----------------------------------------------------------------------------

    /// Create a new constant varnode (`newConstant`).
    ///
    /// # Errors
    /// The data-type factory cannot build the base type.
    pub fn new_constant(&mut self, env: &mut FuncEnvMut<'_, '_>, s: i32, constant_val: u64) -> CoreResult<VarnodeId> {
        let ct = env.types.get_base(s, Metatype::Unknown)?;
        let spaces = env.arch.spaces();
        let vn = self.graph.ir.vbank.create(s, spaces.get_constant(constant_val), ct, spaces);
        self.assign_high(&env.view(), vn)?;
        Ok(vn)
    }

    /// Create a new temporary varnode in the unique space (`newUnique`). `ct` defaults to the
    /// unknown base type of the size.
    ///
    /// # Errors
    /// The data-type factory cannot build the type.
    pub fn new_unique(&mut self, env: &mut FuncEnvMut<'_, '_>, s: i32, ct: Option<TypeId>) -> CoreResult<VarnodeId> {
        let ct = match ct {
            Some(t) => t,
            None => env.types.get_base(s, Metatype::Unknown)?,
        };
        let vn = self.graph.ir.vbank.create_unique(s, ct, env.arch.spaces());
        self.assign_high(&env.view(), vn)?;
        if s >= self.min_laned_size {
            let addr = self.graph.ir.vbank[vn].addr();
            self.check_for_laned_register(s, &addr);
        }
        Ok(vn)
    }

    /// An address valid for `s` bytes: `m` itself, or the wrapped form of it (the
    /// `isValidRange`/`constructWrappingAddress` pair of the varnode constructors).
    fn valid_range_address(env: &mut FuncEnvMut<'_, '_>, m: &Address, s: i32) -> CoreResult<Address> {
        if m.is_valid_range(env.arch.spaces(), s as u64) {
            Ok(*m)
        } else {
            env.arch.spaces_mut().construct_wrapping_address(m, s)
        }
    }

    /// Create a new varnode that is the output of `op`, at storage `m` (`newVarnodeOut`), with
    /// the symbol properties of that storage.
    ///
    /// # Errors
    /// The varnode cannot be created or its symbol attached.
    pub fn new_varnode_out(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        s: i32,
        m: &Address,
        op: OpId,
    ) -> CoreResult<VarnodeId> {
        let ct = env.types.get_base(s, Metatype::Unknown)?;
        let addr = Self::valid_range_address(env, m, s)?;
        let IrGraph { vbank, obank } = &mut self.graph.ir;
        let vn = vbank.create_def(s, addr, ct, op, &mut obank.view_mut(NoBlocks), env.arch.spaces())?;
        obank[op].set_output(Some(vn));
        self.assign_high(&env.view(), vn)?;
        if s >= self.min_laned_size {
            self.check_for_laned_register(s, m);
        }
        let usepoint = self.graph.ir.obank[op].addr();
        self.apply_storage_properties(env, vn, m, s, &usepoint)?;
        Ok(vn)
    }

    /// Look up what the local scope says of storage `addr`/`s` used at `usepoint` and put it on `vn`
    /// (the tail shared by `newVarnodeOut` and `newVarnode`).
    fn apply_storage_properties(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        addr: &Address,
        s: i32,
        usepoint: &Address,
    ) -> CoreResult<()> {
        let Some(scope) = self.localmap else { return Ok(()) };
        let (entry, vflags) = env.db.query_properties(scope, addr, s, usepoint);
        match entry {
            Some(e) => {
                self.set_symbol_properties(env, vn, e)?;
            }
            None => {
                // Typelock set by updateType
                self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, vflags & !vf::TYPELOCK);
            }
        }
        Ok(())
    }

    /// Create a new temporary varnode that is the output of `op` (`newUniqueOut`).
    ///
    /// # Errors
    /// The varnode cannot be created.
    pub fn new_unique_out(&mut self, env: &mut FuncEnvMut<'_, '_>, s: i32, op: OpId) -> CoreResult<VarnodeId> {
        let ct = env.types.get_base(s, Metatype::Unknown)?;
        let IrGraph { vbank, obank } = &mut self.graph.ir;
        let vn = vbank.create_def_unique(s, ct, op, &mut obank.view_mut(NoBlocks), env.arch.spaces())?;
        obank[op].set_output(Some(vn));
        self.assign_high(&env.view(), vn)?;
        if s >= self.min_laned_size {
            let addr = self.graph.ir.vbank[vn].addr();
            self.check_for_laned_register(s, &addr);
        }
        Ok(vn)
    }

    /// Create a new free varnode at storage `m` (`newVarnode(s, m, ct)`), with the symbol
    /// properties of that storage. `ct` defaults to the unknown base type of the size.
    ///
    /// # Errors
    /// The varnode cannot be created or its symbol attached.
    pub fn new_varnode(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        s: i32,
        m: &Address,
        ct: Option<TypeId>,
    ) -> CoreResult<VarnodeId> {
        let ct = match ct {
            Some(t) => t,
            None => env.types.get_base(s, Metatype::Unknown)?,
        };
        let addr = Self::valid_range_address(env, m, s)?;
        let vn = self.graph.ir.vbank.create(s, addr, ct, env.arch.spaces());
        self.assign_high(&env.view(), vn)?;
        if s >= self.min_laned_size {
            self.check_for_laned_register(s, m);
        }
        let (a, sz) = (self.graph.ir.vbank[vn].addr(), self.graph.ir.vbank[vn].size());
        self.apply_storage_properties(env, vn, &a, sz, &Address::invalid())?;
        Ok(vn)
    }

    /// Create a new varnode given an address space and offset (`newVarnode(s, base, off)`).
    ///
    /// # Errors
    /// As [`new_varnode`](Self::new_varnode).
    pub fn new_varnode_at(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        s: i32,
        base: SpaceId,
        off: u64,
    ) -> CoreResult<VarnodeId> {
        self.new_varnode(env, s, &Address::new(base, off), None)
    }

    /// Create the `iop` annotation varnode that refers to `op` (`newVarnodeIop`).
    ///
    /// # Errors
    /// The architecture has no `iop` space.
    pub fn new_varnode_iop(&mut self, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<VarnodeId> {
        let vn = self.graph.ir.new_varnode_iop(op, env.types, env.arch.spaces())?;
        self.assign_high(&env.view(), vn)?;
        Ok(vn)
    }

    /// Create a constant varnode that refers to an address space (`newVarnodeSpace`): the offset
    /// is the space's index and the size is that of a pointer in the C++ build (8).
    ///
    /// # Errors
    /// The data-type factory cannot build the base type.
    pub fn new_varnode_space(&mut self, env: &mut FuncEnvMut<'_, '_>, spc: SpaceId) -> CoreResult<VarnodeId> {
        let ct = env.types.get_base(crate::decompiler::core::ir::IOP_SIZE, Metatype::Unknown)?;
        let spaces = env.arch.spaces();
        let addr = spaces.create_const_from_space(spc);
        let vn = self.graph.ir.vbank.create(crate::decompiler::core::ir::IOP_SIZE, addr, ct, spaces);
        self.assign_high(&env.view(), vn)?;
        Ok(vn)
    }

    /// Create the `fspec` annotation varnode that refers to a call specification
    /// (`newVarnodeCallSpecs`).
    ///
    /// # Errors
    /// The architecture has no `fspec` space.
    pub fn new_varnode_call_specs(&mut self, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId) -> CoreResult<VarnodeId> {
        let cspc = env
            .arch
            .spaces()
            .fspec_space()
            .ok_or_else(|| CoreError::low("No fspec space is defined"))?;
        let ct = env.types.get_base(crate::decompiler::core::ir::IOP_SIZE, Metatype::Unknown)?;
        let vn = self.graph.ir.vbank.create(
            crate::decompiler::core::ir::IOP_SIZE,
            Address::new(cspc, fspec_offset(fc)),
            ct,
            env.arch.spaces(),
        );
        self.assign_high(&env.view(), vn)?;
        Ok(vn)
    }

    /// Create a code address annotation varnode (`newCodeRef`).
    ///
    /// # Errors
    /// The data-type factory cannot build the code type.
    pub fn new_code_ref(&mut self, env: &mut FuncEnvMut<'_, '_>, m: &Address) -> CoreResult<VarnodeId> {
        let ct = env.types.get_type_code()?;
        let vn = self.graph.ir.vbank.create(1, *m, ct, env.arch.spaces());
        self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, vf::ANNOTATION);
        self.assign_high(&env.view(), vn)?;
        Ok(vn)
    }

    /// Clone a varnode with the properties that carry between copies of the function
    /// (`cloneVarnode`).
    pub fn clone_varnode(&mut self, env: &FuncEnv<'_, '_>, vn: VarnodeId) -> VarnodeId {
        let v = &self.graph.ir.vbank[vn];
        let (size, addr, ty, flags) = (v.size(), v.addr(), v.ty(), v.flags());
        let newvn = self.graph.ir.vbank.create(size, addr, ty, env.arch.spaces());
        let keep = vf::ANNOTATION
            | vf::EXTERNREF
            | vf::READONLY
            | vf::PERSIST
            | vf::ADDRTIED
            | vf::ADDRFORCE
            | vf::INDIRECT_CREATION
            | vf::INCIDENTAL_COPY
            | vf::VOLATIL
            | vf::MAPPED;
        self.graph.ir.vbank[newvn].set_flags(flags & keep);
        newvn
    }

    /// Create extended precision constant of `s` bytes from the words `val` (`newExtendedConstant`):
    /// a plain constant for 8 bytes or fewer, otherwise the result of a `ZEXT` or `PIECE` inserted
    /// before `op`.
    ///
    /// # Errors
    /// A varnode or op cannot be created.
    pub fn new_extended_constant(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        s: i32,
        val: [u64; 2],
        op: OpId,
    ) -> CoreResult<VarnodeId> {
        if s <= 8 {
            return self.new_constant(env, s, val[0]);
        }
        let pc = self.graph.ir.obank[op].addr();
        if val[1] == 0 {
            let ext = self.new_op(1, pc);
            self.op_set_opcode(ext, OpCode::CpuiIntZext);
            let out = self.new_unique_out(env, s, ext)?;
            let c = self.new_constant(env, 8, val[0])?;
            self.op_set_input(env, ext, c, 0)?;
            self.op_insert_before(ext, op)?;
            Ok(out)
        } else {
            let piece = self.new_op(2, pc);
            self.op_set_opcode(piece, OpCode::CpuiPiece);
            let out = self.new_unique_out(env, s, piece)?;
            let hi = self.new_constant(env, 8, val[1])?; // Most significant piece
            self.op_set_input(env, piece, hi, 0)?;
            let lo = self.new_constant(env, 8, val[0])?; // Least significant piece
            self.op_set_input(env, piece, lo, 1)?;
            self.op_insert_before(piece, op)?;
            Ok(out)
        }
    }

    // ---- searching -----------------------------------------------------------------------------

    /// Find the first input varnode covered by the range (`findCoveredInput`).
    pub fn find_covered_input(&self, env: &FuncEnv<'_, '_>, s: i32, loc: &Address) -> Option<VarnodeId> {
        self.graph.ir.vbank.find_covered_input(s, loc, env.arch.spaces())
    }

    /// Find the input varnode that contains the range (`findCoveringInput`).
    pub fn find_covering_input(&self, s: i32, loc: &Address) -> Option<VarnodeId> {
        self.graph.ir.vbank.find_covering_input(s, loc)
    }

    /// Is there an input varnode that overlaps the range (`hasInputIntersection`)?
    pub fn has_input_intersection(&self, env: &FuncEnv<'_, '_>, s: i32, loc: &Address) -> bool {
        self.graph.ir.vbank.has_input_intersection(s, loc, env.arch.spaces())
    }

    /// Find the input varnode with the given size and address (`findVarnodeInput`).
    pub fn find_varnode_input(&self, s: i32, loc: &Address) -> Option<VarnodeId> {
        self.graph.ir.vbank.find_input(s, loc)
    }

    /// Find the written varnode with the given size, address and defining op address
    /// (`findVarnodeWritten`); `uniq` of `None` accepts any time.
    pub fn find_varnode_written(&self, s: i32, loc: &Address, pc: &Address, uniq: Option<u32>) -> Option<VarnodeId> {
        self.graph.ir.vbank.find(s, loc, pc, uniq)
    }

    /// Find the range covering `vn` and every varnode that intersects it, transitively
    /// (`findDisjointCover`): the start address and the size in bytes.
    pub fn find_disjoint_cover(&self, env: &FuncEnv<'_, '_>, vn: VarnodeId) -> (Address, i32) {
        let spaces = env.arch.spaces();
        let vbank = &self.graph.ir.vbank;
        let mut addr = vbank[vn].addr();
        let mut endaddr = addr.add(spaces, i64::from(vbank[vn].size()));
        let here = vbank.loc_pos(vn);
        let mut iter = here;
        while let Some(prev) = vbank.loc_prev(iter) {
            let Some(cur) = prev.id() else { break };
            let c = &vbank[cur];
            let cur_end = c.addr().add(spaces, i64::from(c.size()));
            if cur_end <= addr {
                break;
            }
            addr = c.addr();
            iter = prev;
        }
        let mut iter = here;
        while let Some(cur) = iter.id() {
            let c = &vbank[cur];
            iter = vbank.loc_next(iter);
            if endaddr <= c.addr() {
                break;
            }
            endaddr = c.addr().add(spaces, i64::from(c.size()));
        }
        (addr, endaddr.offset.wrapping_sub(addr.offset) as i32)
    }

    // ---- destruction -----------------------------------------------------------------------------

    /// Detach `vn` from its high-level variable, freeing the variable if that was its last member
    /// (what the `Varnode` destructor does).
    fn detach_high(&mut self, vn: VarnodeId) {
        if let Some(h) = self.graph.ir.vbank[vn].high() {
            self.highs.remove(h, &self.graph.ir.vbank, vn);
            self.graph.ir.vbank[vn].high = None;
            if self.highs[h].is_unattached() {
                self.highs.destroy(h);
            }
        }
    }

    /// Delete a varnode from the function, severing it from every op that reads or defines it
    /// (`destroyVarnode`).
    ///
    /// # Errors
    /// The bank cannot remove the varnode.
    pub fn destroy_varnode(&mut self, vn: VarnodeId) -> CoreResult<()> {
        self.detach_high(vn);
        self.graph.ir.destroy_varnode(vn)
    }

    /// Delete a varnode that is neither defined nor read (`deleteVarnode`).
    ///
    /// # Errors
    /// The varnode is still linked into the graph.
    pub fn delete_varnode(&mut self, vn: VarnodeId) -> CoreResult<()> {
        let v = &self.graph.ir.vbank[vn];
        if v.def().is_some() || !v.has_no_descend() {
            return Err(CoreError::low("Deleting integrated varnode"));
        }
        self.detach_high(vn);
        self.graph.ir.vbank.destroy(vn)?;
        Ok(())
    }

    /// Destroy a varnode if it is unused, and the op that produced it, recursively
    /// (`destroyVarnodeRecursive`).
    ///
    /// # Errors
    /// A varnode cannot be destroyed.
    pub fn destroy_varnode_recursive(&mut self, env: &FuncEnv<'_, '_>, vn: VarnodeId) -> CoreResult<()> {
        let v = &self.graph.ir.vbank[vn];
        if v.is_auto_live() || !v.has_no_descend() {
            return Ok(());
        }
        match v.def() {
            None => self.delete_varnode(vn),
            Some(def) => self.op_destroy_recursive(env, def),
        }
    }

    /// Delete any dead varnodes: those that nothing reads, which includes unlocked inputs
    /// (`clearDeadVarnodes`).
    ///
    /// # Errors
    /// A varnode cannot be destroyed.
    pub fn clear_dead_varnodes(&mut self) -> CoreResult<()> {
        let all = self.vn_ids_in_loc_order();
        for vn in all {
            if self.graph.ir.vbank.get(vn).is_none() {
                continue;
            }
            if self.graph.ir.vbank[vn].has_no_descend() {
                let v = &self.graph.ir.vbank[vn];
                if v.is_input() && !v.is_locked_input() {
                    self.graph.ir.vbank.make_free(vn);
                    self.graph.ir.vbank[vn].clear_cover();
                }
                if self.graph.ir.vbank[vn].is_free() {
                    self.delete_varnode(vn)?;
                }
            }
        }
        Ok(())
    }

    // ---- input varnodes ----------------------------------------------------------------------------

    /// Mark a varnode as an input to the function (`setInputVarnode`). Returns the input varnode
    /// that now stands for it: `vn`, or an existing input of the same size and address.
    ///
    /// # Errors
    /// `vn` overlaps a different input varnode, or is not free.
    pub fn set_input_varnode(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<VarnodeId> {
        if self.graph.ir.vbank[vn].is_input() {
            return Ok(vn); // Already an input
        }
        let spaces = env.arch.spaces();
        let (addr, size) = (self.graph.ir.vbank[vn].addr(), self.graph.ir.vbank[vn].size());
        let vbank = &self.graph.ir.vbank;
        let pos = vbank.begin_def_class_addr(DefClass::Input, &addr.add(spaces, i64::from(size)))?;
        if let Some(prev) = vbank.def_prev(pos) {
            // The previous varnode comes before vn or intersects it
            if let Some(invn) = prev.id() {
                let inv = &vbank[invn];
                if inv.is_input() {
                    let v = &vbank[vn];
                    if v.overlap(inv, spaces).is_some() || inv.overlap(v, spaces).is_some() {
                        if v.size() == inv.size() && v.addr() == inv.addr() {
                            return Ok(invn);
                        }
                        return Err(CoreError::low("Overlapping input varnodes"));
                    }
                }
            }
        }
        let IrGraph { vbank, obank } = &mut self.graph.ir;
        let vn = vbank.set_input(vn, &mut obank.view_mut(NoBlocks))?;
        self.set_varnode_properties(env, vn)?;
        let (a, s) = (self.graph.ir.vbank[vn].addr(), self.graph.ir.vbank[vn].size());
        let effect = self.funcp.has_effect(&a, s, &env.view());
        use crate::decompiler::core::fspec::EffectKind;
        let vbank = &mut self.graph.ir.vbank;
        if effect == EffectKind::Unaffected {
            self.highs.set_varnode_flags(vbank, vn, vf::UNAFFECTED);
        }
        if effect == EffectKind::ReturnAddress {
            // Should be unaffected over the course of the function
            self.highs.set_varnode_flags(vbank, vn, vf::UNAFFECTED | vf::RETURN_ADDRESS);
        }
        Ok(vn)
    }

    /// Combine two contiguous input varnodes into one (`combineInputVarnodes`). Ops that read
    /// only the pair as `PIECE(hi, lo)` become `COPY`s of the new input; any other reader is
    /// given a `SUBPIECE` of it.
    ///
    /// # Errors
    /// The varnodes are not inputs or not contiguous, or an edit fails.
    pub fn combine_input_varnodes(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        vn_hi: VarnodeId,
        vn_lo: VarnodeId,
    ) -> CoreResult<()> {
        let vbank = &self.graph.ir.vbank;
        if !vbank[vn_hi].is_input() || !vbank[vn_lo].is_input() {
            return Err(CoreError::low("Varnodes being combined are not inputs"));
        }
        let spaces = env.arch.spaces();
        let lo_addr = vbank[vn_lo].addr();
        let big = spaces.space(lo_addr.space).is_big_endian();
        let (addr, is_contiguous) = if big {
            let a = vbank[vn_hi].addr();
            (a, a.add(spaces, i64::from(vbank[vn_hi].size())) == lo_addr)
        } else {
            (lo_addr, lo_addr.add(spaces, i64::from(vbank[vn_lo].size())) == vbank[vn_hi].addr())
        };
        if !is_contiguous {
            return Err(CoreError::low("Input varnodes being combined are not contiguous"));
        }
        let obank = &self.graph.ir.obank;
        let mut piece_list: Vec<OpId> = Vec::new();
        let (mut other_ops_hi, mut other_ops_lo) = (false, false);
        for &op in vbank[vn_hi].descend() {
            let o = &obank[op];
            if o.code() == OpCode::CpuiPiece && o.input(0) == Some(vn_hi) && o.input(1) == Some(vn_lo) {
                piece_list.push(op);
            } else {
                other_ops_hi = true;
            }
        }
        for &op in vbank[vn_lo].descend() {
            let o = &obank[op];
            if o.code() != OpCode::CpuiPiece || o.input(0) != Some(vn_hi) || o.input(1) != Some(vn_lo) {
                other_ops_lo = true;
            }
        }
        for &p in &piece_list {
            self.op_remove_input(&env.view(), p, 1);
            self.op_unset_input(&env.view(), p, 0);
        }
        let (hi_size, hi_addr) = (vbank_size(self, vn_hi), self.graph.ir.vbank[vn_hi].addr());
        let (lo_size, lo_addr) = (vbank_size(self, vn_lo), self.graph.ir.vbank[vn_lo].addr());
        let bb = self.graph.basic_block(0);
        let mut sub_hi = None;
        let mut sub_lo = None;
        if other_ops_hi {
            let start = self.graph.blocks.get_start(bb);
            let op = self.new_op(2, start);
            self.op_set_opcode(op, OpCode::CpuiSubpiece);
            let c = self.new_constant(env, 4, lo_size as u64)?;
            self.op_set_input(env, op, c, 1)?;
            let new_hi = self.new_varnode_out(env, hi_size, &hi_addr, op)?;
            self.op_insert_begin(op, bb)?;
            self.total_replace(env, vn_hi, new_hi)?;
            sub_hi = Some(op);
        }
        if other_ops_lo {
            let start = self.graph.blocks.get_start(bb);
            let op = self.new_op(2, start);
            self.op_set_opcode(op, OpCode::CpuiSubpiece);
            let c = self.new_constant(env, 4, 0)?;
            self.op_set_input(env, op, c, 1)?;
            let new_lo = self.new_varnode_out(env, lo_size, &lo_addr, op)?;
            self.op_insert_begin(op, bb)?;
            self.total_replace(env, vn_lo, new_lo)?;
            sub_lo = Some(op);
        }
        let out_size = hi_size + lo_size;
        self.delete_varnode(vn_hi)?;
        self.delete_varnode(vn_lo)?;
        let in_vn = self.new_varnode(env, out_size, &addr, None)?;
        let in_vn = self.set_input_varnode(env, in_vn)?;
        for &p in &piece_list {
            self.op_set_input(env, p, in_vn, 0)?;
            self.op_set_opcode(p, OpCode::CpuiCopy);
        }
        if let Some(op) = sub_hi {
            self.op_set_input(env, op, in_vn, 0)?;
        }
        if let Some(op) = sub_lo {
            self.op_set_input(env, op, in_vn, 0)?;
        }
        Ok(())
    }

    /// Replace the input varnodes that lie within the range with one larger input varnode, each
    /// old input becoming the `SUBPIECE` of it that is written at the start of the function
    /// (`adjustInputVarnodes`).
    ///
    /// # Errors
    /// An input extends past the range, is not a proper sub-range, or an edit fails.
    pub fn adjust_input_varnodes(&mut self, env: &mut FuncEnvMut<'_, '_>, addr: &Address, sz: i32) -> CoreResult<()> {
        let spaces = env.arch.spaces();
        let endaddr = addr.add(spaces, i64::from(sz) - 1);
        let vbank = &self.graph.ir.vbank;
        let from = vbank.begin_def_class_addr(DefClass::Input, addr)?;
        let to = vbank.end_def_class_addr(DefClass::Input, &endaddr)?;
        let inlist: Vec<VarnodeId> = vbank.def_iter(from, to).collect();
        for &vn in &inlist {
            let v = &vbank[vn];
            if v.offset() + (v.size() as u64 - 1) > endaddr.offset {
                return Err(CoreError::low("Cannot properly adjust input varnodes"));
            }
        }
        let mut inlist = inlist;
        for i in 0..inlist.len() {
            let vn = inlist[i];
            let v = &self.graph.ir.vbank[vn];
            let (vaddr, vsize) = (v.addr(), v.size());
            let sa = addr.justified_contain(env.arch.spaces(), sz, &vaddr, vsize, false);
            let sa = match sa {
                Some(sa) if v.is_input() && sz > vsize => sa,
                _ => return Err(CoreError::low("Bad adjustment to input varnode")),
            };
            let subop = self.new_op(2, self.baseaddr);
            self.op_set_opcode(subop, OpCode::CpuiSubpiece);
            let c = self.new_constant(env, 4, sa as u64)?;
            self.op_set_input(env, subop, c, 1)?;
            let newvn = self.new_varnode_out(env, vsize, &vaddr, subop)?;
            let bb = self.graph.basic_block(0);
            self.op_insert_begin(subop, bb)?;
            self.total_replace(env, vn, newvn)?;
            self.delete_varnode(vn)?; // Get rid of old input before creating new input
            inlist[i] = newvn;
        }
        let invn = self.new_varnode(env, sz, addr, None)?;
        let invn = self.set_input_varnode(env, invn)?;
        self.graph.ir.vbank[invn].set_write_mask();
        for vn in inlist {
            if let Some(op) = self.graph.ir.vbank[vn].def() {
                self.op_set_input(env, op, invn, 0)?;
            }
        }
        Ok(())
    }

    // ---- replacement -------------------------------------------------------------------------------

    /// Make every read of `vn` read `newvn` instead (`totalReplace`).
    ///
    /// # Errors
    /// An input cannot be set.
    pub fn total_replace(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, newvn: VarnodeId) -> CoreResult<()> {
        let readers: Vec<OpId> = self.graph.ir.vbank[vn].descend().to_vec();
        for op in readers {
            let Some(i) = self.graph.ir.obank[op].get_slot(vn) else { continue };
            self.op_set_input(env, op, newvn, i)?;
        }
        Ok(())
    }

    /// Replace every read of `vn` with the constant `val` (`totalReplaceConstant`). A marker op
    /// cannot read a constant directly, so it reads the output of one shared `COPY` of it.
    ///
    /// # Errors
    /// An op or varnode cannot be created.
    pub fn total_replace_constant(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, val: u64) -> CoreResult<()> {
        let readers: Vec<OpId> = self.graph.ir.vbank[vn].descend().to_vec();
        let size = self.graph.ir.vbank[vn].size();
        let mut copyop: Option<OpId> = None;
        for op in readers {
            let Some(i) = self.graph.ir.obank[op].get_slot(vn) else { continue };
            let newrep;
            if self.graph.ir.obank[op].is_marker() {
                // Do not put constant directly in marker
                match copyop {
                    None => {
                        let copy;
                        if let Some(def) = self.graph.ir.vbank[vn].def() {
                            let pc = self.graph.ir.obank[def].addr();
                            copy = self.new_op(1, pc);
                            self.op_set_opcode(copy, OpCode::CpuiCopy);
                            newrep = self.new_unique_out(env, size, copy)?;
                            let c = self.new_constant(env, size, val)?;
                            self.op_set_input(env, copy, c, 0)?;
                            self.op_insert_after(copy, def)?;
                        } else {
                            let bb = self.graph.basic_block(0);
                            let start = self.graph.blocks.get_start(bb);
                            copy = self.new_op(1, start);
                            self.op_set_opcode(copy, OpCode::CpuiCopy);
                            newrep = self.new_unique_out(env, size, copy)?;
                            let c = self.new_constant(env, size, val)?;
                            self.op_set_input(env, copy, c, 0)?;
                            self.op_insert_begin(copy, bb)?;
                        }
                        copyop = Some(copy);
                    }
                    Some(c) => {
                        newrep = self.graph.ir.obank[c]
                            .output()
                            .ok_or_else(|| CoreError::low("COPY has no output"))?;
                    }
                }
            } else {
                newrep = self.new_constant(env, size, val)?;
            }
            self.op_set_input(env, op, newrep, i)?;
        }
        Ok(())
    }

    /// Make all reads of `vn` unique, one copy of the defining op per reader (`splitUses`). A
    /// varnode with at most one reader is left alone.
    ///
    /// # Errors
    /// An op or varnode cannot be created.
    pub fn split_uses(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<()> {
        let Some(op) = self.graph.ir.vbank[vn].def() else { return Ok(()) };
        let readers: Vec<OpId> = self.graph.ir.vbank[vn].descend().to_vec();
        if readers.len() < 2 {
            return Ok(()); // At most one descendant
        }
        let (size, addr, ty) = {
            let v = &self.graph.ir.vbank[vn];
            (v.size(), v.addr(), v.ty())
        };
        for useop in readers {
            let Some(slot) = self.graph.ir.obank[useop].get_slot(vn) else { continue };
            let (n, pc, code) = {
                let o = &self.graph.ir.obank[op];
                (o.num_input(), o.addr(), o.code())
            };
            let newop = self.new_op(n, pc);
            let newvn = self.new_varnode(env, size, &addr, Some(ty))?;
            self.op_set_output(env, newop, newvn)?;
            self.op_set_opcode(newop, code);
            for i in 0..n {
                if let Some(inp) = self.graph.ir.obank[op].input(i) {
                    self.op_set_input(env, newop, inp, i)?;
                }
            }
            self.op_set_input(env, useop, newvn, slot)?;
            self.op_insert_before(newop, op)?;
        }
        Ok(())
    }

    /// Transform every read of `vn` into a read of a special *undefined* constant
    /// (`descend2Undef`). Returns `true` if a read in a block that has predecessors was changed.
    ///
    /// # Errors
    /// An op or varnode cannot be created.
    pub fn descend2_undef(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<bool> {
        let mut res = false;
        let sz = self.graph.ir.vbank[vn].size();
        let readers: Vec<OpId> = self.graph.ir.vbank[vn].descend().to_vec();
        for op in readers {
            let Some(parent) = self.graph.ir.obank[op].parent() else { continue };
            if self.graph.blocks[parent].is_dead() {
                continue;
            }
            if self.graph.blocks[parent].size_in() != 0 {
                res = true;
            }
            let Some(i) = self.graph.ir.obank[op].get_slot(vn) else { continue };
            let badconst = self.new_constant(env, sz, 0xBADDEF)?;
            match self.graph.ir.obank[op].code() {
                OpCode::CpuiMultiequal => {
                    // Cannot put constant directly into MULTIEQUAL
                    let inbl = self.graph.blocks[parent].in_block(i);
                    let start = self.graph.blocks.get_start(inbl);
                    let copyop = self.new_op(1, start);
                    let inputvn = self.new_unique_out(env, sz, copyop)?;
                    self.op_set_opcode(copyop, OpCode::CpuiCopy);
                    self.op_set_input(env, copyop, badconst, 0)?;
                    self.op_insert_end(copyop, inbl)?;
                    self.op_set_input(env, op, inputvn, i)?;
                }
                OpCode::CpuiIndirect => {
                    // Cannot put constant directly into INDIRECT
                    let pc = self.graph.ir.obank[op].addr();
                    let copyop = self.new_op(1, pc);
                    let inputvn = self.new_unique_out(env, sz, copyop)?;
                    self.op_set_opcode(copyop, OpCode::CpuiCopy);
                    self.op_set_input(env, copyop, badconst, 0)?;
                    self.op_insert_before(copyop, op)?;
                    self.op_set_input(env, op, inputvn, i)?;
                }
                _ => self.op_set_input(env, op, badconst, i)?,
            }
        }
        Ok(res)
    }

    /// Turn on `HighVariable`s for all varnodes (`setHighLevel`).
    ///
    /// # Errors
    /// A variable cannot be created.
    pub fn set_high_level(&mut self, env: &FuncEnv<'_, '_>) -> CoreResult<()> {
        if self.is_high_on() {
            return Ok(());
        }
        self.flags |= super::func_flags::HIGHLEVEL_ON;
        self.high_level_index = self.graph.ir.vbank.create_index();
        let all = self.vn_ids_in_loc_order();
        for vn in all {
            self.assign_high(env, vn)?;
        }
        Ok(())
    }

    /// Carry the write and force-address properties and the consumed bits of `vn` over to `new_vn`,
    /// a piece of it that starts `lsb_offset` bytes above its least significant byte
    /// (`transferVarnodeProperties`).
    pub fn transfer_varnode_properties(&mut self, vn: VarnodeId, new_vn: VarnodeId, lsb_offset: i32) {
        let mut new_consume = !0u64; // Make sure any bits shifted in above the precision of Varnode::consume are set
        if (0..8).contains(&lsb_offset) {
            let fill_bits = if lsb_offset != 0 { new_consume.wrapping_shl(8 * (8 - lsb_offset) as u32) } else { 0 };
            let old = self.graph.ir.vbank[vn].consume();
            new_consume = ((old >> (8 * lsb_offset as u32)) | fill_bits)
                & crate::decompiler::core::address::calc_mask(self.graph.ir.vbank[new_vn].size());
        }
        let vn_flags = self.graph.ir.vbank[vn].flags() & (vf::DIRECTWRITE | vf::ADDRFORCE);
        self.highs.set_varnode_flags(&mut self.graph.ir.vbank, new_vn, vn_flags); // Preserve addrforce setting
        self.graph.ir.vbank[new_vn].set_consume(new_consume);
    }

    /// The high-level variable of a varnode (`getHigh`), if variables are on.
    pub fn high_of(&self, vn: VarnodeId) -> Option<HighId> {
        self.graph.ir.vbank[vn].high()
    }

    /// The storage of a varnode as a [`VarnodeData`].
    pub fn varnode_data(&self, vn: VarnodeId) -> VarnodeData {
        let v = &self.graph.ir.vbank[vn];
        VarnodeData::new(v.space(), v.offset(), v.size() as u32)
    }
}

fn vbank_size(fd: &Funcdata, vn: VarnodeId) -> i32 {
    fd.graph.ir.vbank[vn].size()
}
