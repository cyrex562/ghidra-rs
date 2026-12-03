//! Spacebase registers: the registers that act as pointers into a virtual address space such as
//! the stack, and the constants that refer to a spacebase (`funcdata.cc`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::EntryId;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

impl Funcdata {
    /// The pointer data-type that points into the spacebase data-type of `space` for this
    /// function: `ptr(spacebase(space, entry))` of the register's size.
    fn spacebase_pointer(&self, env: &mut FuncEnvMut<'_, '_>, space: SpaceId, size: i32) -> CoreResult<TypeId> {
        let ct = env.types.get_type_spacebase(space, self.baseaddr)?;
        let ws = env.arch.spaces().space(space).word_size();
        env.types.get_type_pointer(size, ct, ws)
    }

    /// Mark the registers that map to a virtual address space (`spacebase`): every varnode that is
    /// in the base register of a spacebase space gets the `spacebase` flag, and an input one the
    /// pointer data-type.
    ///
    /// # Errors
    /// A data-type cannot be built.
    pub fn spacebase(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let nspaces = env.arch.spaces().num_spaces();
        for j in 0..nspaces {
            let spc = SpaceId(j as u8);
            let Some(space) = env.arch.spaces().get_space(spc) else { continue };
            let numspace = space.num_spacebase();
            for i in 0..numspace {
                let point = *env.arch.spaces().space(spc).spacebase(i)?;
                let ptr = self.spacebase_pointer(env, spc, point.size as i32)?;
                let addr = Address::new(point.space, point.offset);
                let vbank = &self.graph.ir.vbank;
                let group: Vec<VarnodeId> = vbank
                    .loc_iter(vbank.begin_loc_size(point.size as i32, &addr), vbank.end_loc_size(point.size as i32, &addr))
                    .collect();
                for vn in group {
                    let v = &self.graph.ir.vbank[vn];
                    if v.is_free() {
                        continue;
                    }
                    if v.is_spacebase() {
                        // This has already been marked spacebase
                        if let Some(op) = v.def() {
                            if self.graph.ir.obank[op].code() == OpCode::CpuiIntAdd {
                                self.split_uses(env, vn)?;
                            }
                        }
                    } else {
                        // Mark all base registers (not just input)
                        self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, vf::SPACEBASE);
                        if self.graph.ir.vbank[vn].is_input() {
                            // Only set type on the input spacebase register
                            self.update_varnode_type(&env.view(), vn, ptr, true, true);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Construct a new free varnode for the spacebase register of a space
    /// (`newSpacebasePtr`).
    ///
    /// # Errors
    /// The space has no base register.
    pub fn new_spacebase_ptr(&mut self, env: &mut FuncEnvMut<'_, '_>, id: SpaceId) -> CoreResult<VarnodeId> {
        let point = *env.arch.spaces().space(id).spacebase(0)?;
        self.new_varnode(env, point.size as i32, &Address::new(point.space, point.offset), None)
    }

    /// The input varnode of the spacebase register of a space, if there is one
    /// (`findSpacebaseInput`).
    ///
    /// # Errors
    /// The space has no base register.
    pub fn find_spacebase_input(&self, env: &FuncEnv<'_, '_>, id: SpaceId) -> CoreResult<Option<VarnodeId>> {
        crate::decompiler::core::database::find_spacebase_input(&self.graph.ir.vbank, env.arch.spaces(), id)
    }

    /// Get or create the input varnode of the spacebase register of a space
    /// (`constructSpacebaseInput`), typed as a pointer into the space.
    ///
    /// # Errors
    /// The space has no base register.
    pub fn construct_spacebase_input(&mut self, env: &mut FuncEnvMut<'_, '_>, id: SpaceId) -> CoreResult<VarnodeId> {
        if let Some(sp) = self.find_spacebase_input(&env.view(), id)? {
            return Ok(sp);
        }
        if env.arch.spaces().space(id).num_spacebase() == 0 {
            return Err(CoreError::low(format!(
                "Unable to construct pointer into space: {}",
                env.arch.spaces().space(id).name()
            )));
        }
        let point = *env.arch.spaces().space(id).spacebase(0)?;
        let ptr = self.spacebase_pointer(env, id, point.size as i32)?;
        let vn = self.new_varnode(env, point.size as i32, &Address::new(point.space, point.offset), Some(ptr))?;
        let vn = self.set_input_varnode(env, vn)?;
        self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, vf::SPACEBASE);
        self.update_varnode_type(&env.view(), vn, ptr, true, true);
        Ok(vn)
    }

    /// Construct a constant zero varnode typed as a pointer into the (global) spacebase of a
    /// space (`constructConstSpacebase`).
    ///
    /// # Errors
    /// A data-type cannot be built.
    pub fn construct_const_spacebase(&mut self, env: &mut FuncEnvMut<'_, '_>, id: SpaceId) -> CoreResult<VarnodeId> {
        let ct = env.types.get_type_spacebase(id, Address::invalid())?;
        let (asize, ws) = {
            let s = env.arch.spaces().space(id);
            (s.addr_size() as i32, s.word_size())
        };
        let ptr = env.types.get_type_pointer(asize, ct, ws)?;
        let vn = self.new_constant(env, asize, 0)?;
        self.update_varnode_type(&env.view(), vn, ptr, true, true);
        self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, vf::SPACEBASE);
        Ok(vn)
    }

    /// Convert a constant that refers to an address inside a mapped symbol into
    /// `PTRSUB(spacebase, offset)` plus an optional `INT_ADD` of the offset into the symbol, and
    /// a `ZEXT` or `SUBPIECE` if the original varnode had another size (`spacebaseConstant`).
    ///
    /// `op` reads the constant at `slot` (or is the `COPY` of it, which is then rewritten into the
    /// last op of the calculation); `origval` and `origsize` are the constant's value and size.
    ///
    /// # Errors
    /// A data-type, varnode or op cannot be created.
    #[allow(clippy::too_many_arguments)]
    pub fn spacebase_constant(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        slot: usize,
        entry: EntryId,
        rampoint: &Address,
        origval: u64,
        origsize: i32,
    ) -> CoreResult<()> {
        let (sz, spaceid, wordsize, truncated) = {
            let s = env.arch.spaces().space(rampoint.space);
            (s.addr_size() as i32, rampoint.space, s.word_size(), s.is_truncated())
        };
        let sb_type = env.types.get_type_spacebase(spaceid, Address::invalid())?;
        let sb_type = env.types.get_type_pointer(sz, sb_type, wordsize)?;
        let entry_addr_off = env.db.entry(entry).addr().offset;
        let mut extra = rampoint.offset.wrapping_sub(entry_addr_off); // Offset from beginning of entry
        extra = crate::decompiler::core::space::AddrSpace::byte_to_address(extra, wordsize); // Convert to address units
        let (mut add_op, mut extra_op, mut zext_op, mut sub_op): (Option<OpId>, Option<OpId>, Option<OpId>, Option<OpId>) =
            (None, None, None, None);
        let mut is_copy = false;
        if self.graph.ir.obank[op].code() == OpCode::CpuiCopy {
            // We replace COPY with final op of this calculation
            is_copy = true;
            if sz < origsize {
                zext_op = Some(op);
            } else {
                self.graph.ir.obank[op].insert_input(1); // PTRSUB, ADD, SUBPIECE all take 2 parameters
                if origsize < sz {
                    sub_op = Some(op);
                } else if extra != 0 {
                    extra_op = Some(op);
                } else {
                    add_op = Some(op);
                }
            }
        }
        let pc = self.graph.ir.obank[op].addr();
        let spacebase_vn = self.new_constant(env, sz, 0)?;
        self.update_varnode_type(&env.view(), spacebase_vn, sb_type, true, true);
        self.highs.set_varnode_flags(&mut self.graph.ir.vbank, spacebase_vn, vf::SPACEBASE);
        let add_op = match add_op {
            Some(a) => {
                self.op_set_opcode(a, OpCode::CpuiPtrsub);
                a
            }
            None => {
                let a = self.new_op(2, pc);
                self.op_set_opcode(a, OpCode::CpuiPtrsub);
                self.new_unique_out(env, sz, a)?;
                self.op_insert_before(a, op)?;
                a
            }
        };
        let mut outvn = self.graph.ir.obank[add_op].output().ok_or_else(|| CoreError::low("PTRSUB has no output"))?;
        let newconstoff = origval.wrapping_sub(extra); // everything is already in address units
        let newconst = self.new_constant(env, sz, newconstoff)?;
        self.graph.ir.vbank[newconst].set_symbol_check(crate::decompiler::core::ir::addl_flags::SYMCHECK_COMPLETE); // No longer need to check this constant as a pointer
        if truncated {
            self.graph.ir.obank[add_op].set_ptr_flow();
        }
        self.op_set_input(env, add_op, spacebase_vn, 0)?;
        self.op_set_input(env, add_op, newconst, 1)?;
        let sym = env.db.entry(entry).symbol();
        let entrytype = env.db.symbol(sym).type_id();
        let ptrentrytype = env.types.get_type_pointer_strip_array(sz, entrytype, wordsize)?;
        let mut typelock = env.db.symbol(sym).is_type_locked();
        if typelock && env.types.get(entrytype).metatype() == Metatype::Unknown {
            typelock = false;
        }
        self.update_varnode_type(&env.view(), outvn, ptrentrytype, typelock, false);
        if extra != 0 {
            let extra_op_id = match extra_op {
                Some(e) => {
                    self.op_set_opcode(e, OpCode::CpuiIntAdd);
                    e
                }
                None => {
                    let e = self.new_op(2, pc);
                    self.op_set_opcode(e, OpCode::CpuiIntAdd);
                    self.new_unique_out(env, sz, e)?;
                    self.op_insert_before(e, op)?;
                    e
                }
            };
            let extconst = self.new_constant(env, sz, extra)?;
            self.graph.ir.vbank[extconst].set_symbol_check(crate::decompiler::core::ir::addl_flags::SYMCHECK_COMPLETE);
            self.op_set_input(env, extra_op_id, outvn, 0)?;
            self.op_set_input(env, extra_op_id, extconst, 1)?;
            outvn = self.graph.ir.obank[extra_op_id].output().ok_or_else(|| CoreError::low("INT_ADD has no output"))?;
        }
        if sz < origsize {
            // The new constant is smaller than the original varnode, so we extend it
            let z = match zext_op {
                Some(z) => {
                    self.op_set_opcode(z, OpCode::CpuiIntZext);
                    z
                }
                None => {
                    let z = self.new_op(1, pc);
                    self.op_set_opcode(z, OpCode::CpuiIntZext); // Create an extension to get back to original varnode size
                    self.new_unique_out(env, origsize, z)?;
                    self.op_insert_before(z, op)?;
                    z
                }
            };
            self.op_set_input(env, z, outvn, 0)?;
            outvn = self.graph.ir.obank[z].output().ok_or_else(|| CoreError::low("INT_ZEXT has no output"))?;
        } else if origsize < sz {
            // The new constant is bigger than the original varnode, truncate it
            let s = match sub_op {
                Some(s) => {
                    self.op_set_opcode(s, OpCode::CpuiSubpiece);
                    s
                }
                None => {
                    let s = self.new_op(2, pc);
                    self.op_set_opcode(s, OpCode::CpuiSubpiece);
                    self.new_unique_out(env, origsize, s)?;
                    self.op_insert_before(s, op)?;
                    s
                }
            };
            self.op_set_input(env, s, outvn, 0)?;
            let zero = self.new_constant(env, 4, 0)?; // Take least significant piece
            self.op_set_input(env, s, zero, 1)?;
            outvn = self.graph.ir.obank[s].output().ok_or_else(|| CoreError::low("SUBPIECE has no output"))?;
        }
        if !is_copy {
            self.op_set_input(env, op, outvn, slot)?;
        }
        Ok(())
    }
}
