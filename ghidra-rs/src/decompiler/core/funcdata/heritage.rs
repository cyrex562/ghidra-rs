//! The `Funcdata` side of heritage (`funcdata.hh`, `override.cc`, `fspec.cc`): the forwarders to
//! the [`Heritage`] state the function owns, the dead-code delay override, the view of the
//! `LOAD`/`STORE` guards that the local scope reads, and `abortSpacebaseRelative`.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::CallSpecId;
use crate::decompiler::core::heritage::{GuardSnapshot, Heritage, LoadGuard};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

impl Funcdata {
    /// The heritage state (`heritage`).
    pub fn heritage_state(&self) -> &Heritage {
        &self.heritage
    }

    /// The overall count of heritage passes (`getHeritagePass`).
    pub fn get_heritage_pass(&self) -> i32 {
        self.heritage.pass()
    }

    /// The number of heritage passes performed for the space (`numHeritagePasses`); negative is the
    /// number of passes to wait before the first.
    ///
    /// # Errors
    /// The space is not heritaged.
    pub fn num_heritage_passes(&self, spc: SpaceId) -> CoreResult<i32> {
        self.heritage.num_heritage_passes(spc)
    }

    /// Note that dead code was removed from the space (`seenDeadcode`).
    pub fn seen_deadcode(&mut self, spc: SpaceId) {
        self.heritage.seen_dead_code(spc);
    }

    /// Set the number of heritage passes that are skipped before dead code in the space may be
    /// removed (`setDeadCodeDelay`).
    ///
    /// # Errors
    /// The delay is less than the delay of heritage of the space.
    pub fn set_dead_code_delay(&mut self, spc: SpaceId, delay: i32) -> CoreResult<()> {
        self.heritage.set_dead_code_delay(spc, delay)
    }

    /// Have enough passes transpired to remove dead code in the space (`deadRemovalAllowed`)?
    pub fn dead_removal_allowed(&self, spc: SpaceId) -> bool {
        self.heritage.dead_removal_allowed(spc)
    }

    /// [`dead_removal_allowed`](Self::dead_removal_allowed), also noting that dead code is
    /// removed if it is (`deadRemovalAllowedSeen`).
    pub fn dead_removal_allowed_seen(&mut self, spc: SpaceId) -> bool {
        self.heritage.dead_removal_allowed_seen(spc)
    }

    /// Has the storage of the varnode been heritaged (`isHeritaged`)?
    pub fn is_heritaged(&self, vn: VarnodeId) -> bool {
        self.heritage.heritage_pass(&self.graph.ir.vbank[vn].addr()) >= 0
    }

    /// The guarded `LOAD`s (`getLoadGuards`).
    pub fn load_guards(&self) -> &[LoadGuard] {
        self.heritage.load_guards()
    }

    /// The guarded `STORE`s (`getStoreGuards`).
    pub fn store_guards(&self) -> &[LoadGuard] {
        self.heritage.store_guards()
    }

    /// The guard record of a `STORE` op (`getStoreGuard`).
    pub fn store_guard(&self, op: OpId) -> Option<&LoadGuard> {
        self.heritage.store_guard(op)
    }

    /// Perform an entire heritage pass linking varnode reads to writes (`opHeritage`).
    ///
    /// # Errors
    /// See [`Heritage::heritage`].
    pub fn op_heritage(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let mut heritage = std::mem::take(&mut self.heritage);
        let res = heritage.heritage(self, env);
        self.heritage = heritage;
        res
    }

    /// Initialize the heritage information of each address space, once (`heritage.buildInfoList`,
    /// the call `startProcessing` makes).
    pub fn build_heritage_info_list(&mut self, env: &FuncEnv<'_, '_>) {
        self.heritage.build_info_list(env.arch.spaces());
    }

    /// Apply the dead-code delay overrides of the function to its heritage state
    /// (`Override::applyDeadCodeDelay`).
    ///
    /// # Errors
    /// A delay is less than the delay of heritage of its space, or the info list was not built.
    pub fn apply_dead_code_delay(&mut self) -> CoreResult<()> {
        let delays: Vec<(SpaceId, i32)> = self.localoverride.dead_code_delays().collect();
        for (spc, delay) in delays {
            self.heritage.set_dead_code_delay(spc, delay)?;
        }
        Ok(())
    }

    /// Ask for the dominator tree to be rebuilt by the next heritage pass
    /// (`Heritage::forceRestructure`). Changes of control flow made through `structure_reset` do
    /// this on their own.
    pub fn force_heritage_restructure(&mut self) {
        self.heritage.force_restructure();
    }

    /// Abort the attempt to recover the relative stack offset of a call (`abortSpacebaseRelative`):
    /// the stack-pointer placeholder input is removed, and the op producing it, if nothing else
    /// reads it.
    ///
    /// # Errors
    /// The call has no specification, or an op cannot be destroyed.
    pub fn abort_spacebase_relative(&mut self, env: &FuncEnvMut<'_, '_>, fc: CallSpecId) -> CoreResult<()> {
        let spec = self.calls.get(fc).ok_or_else(|| CoreError::low("Call has no specification"))?;
        let slot = spec.stack_placeholder_slot();
        if slot < 0 {
            return Ok(());
        }
        let (slot, op) = (slot as usize, spec.op());
        let vn = self.graph.ir.obank[op].input(slot);
        self.op_remove_input(&env.view(), op, slot);
        self.calls[fc].clear_stack_placeholder_slot();
        // Remove the op producing the placeholder as well
        if let Some(vn) = vn {
            let v = &self.graph.ir.vbank[vn];
            if v.has_no_descend() && env.arch.spaces().space(v.space()).space_type() == SpaceType::Internal && v.is_written() {
                if let Some(def) = v.def() {
                    self.op_destroy(&env.view(), def)?;
                }
            }
        }
        Ok(())
    }

    /// The guards of one kind as [`GuardSnapshot`]s, which still describe an active op of the
    /// code `opc` (an invalid guard adds nothing to the local scope).
    fn guard_views(&mut self, env: &mut FuncEnvMut<'_, '_>, opc: OpCode, store: bool) -> CoreResult<Vec<GuardSnapshot>> {
        let guards: Vec<LoadGuard> = if store { self.heritage.store_guards() } else { self.heritage.load_guards() }.to_vec();
        let mut res = Vec::with_capacity(guards.len());
        for guard in guards {
            let op = guard.op();
            if !guard.is_valid(&self.graph.ir.obank, opc) {
                continue;
            }
            let o = &self.graph.ir.obank[op];
            let accessed = if store { o.input(2) } else { o.output() };
            let (Some(ptr), Some(accessed)) = (o.input(1), accessed) else { continue };
            let size = self.graph.ir.vbank[accessed].size();
            let ty = self.op_context(env).type_read_facing(ptr, op)?;
            res.push(GuardSnapshot::new(&guard, opc, false, ty, size));
        }
        Ok(res)
    }

    /// The guarded `LOAD`s as the local scope reads them (`getLoadGuards` for
    /// [`restructure_local`](Self::restructure_local)).
    ///
    /// # Errors
    /// A data-type cannot be resolved.
    pub fn load_guard_views(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Vec<GuardSnapshot>> {
        self.guard_views(env, OpCode::CpuiLoad, false)
    }

    /// The guarded `STORE`s as the local scope reads them (`getStoreGuards`).
    ///
    /// # Errors
    /// A data-type cannot be resolved.
    pub fn store_guard_views(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Vec<GuardSnapshot>> {
        self.guard_views(env, OpCode::CpuiStore, true)
    }

    /// [`restructure_local`](Self::restructure_local) with the guards that heritage recorded:
    /// define the stack symbols from the varnodes (`ScopeLocal::restructureVarnode`).
    ///
    /// # Errors
    /// As [`restructure_local`](Self::restructure_local).
    pub fn restructure_local_from_heritage(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        aliasyes: bool,
        alias_block_level: i32,
    ) -> CoreResult<()> {
        let loads = self.load_guard_views(env)?;
        let stores = self.store_guard_views(env)?;
        self.restructure_local(env, aliasyes, alias_block_level, &loads, &stores)
    }

    /// [`cse_eliminate_list`](Self::cse_eliminate_list) where `Funcdata::isHeritaged` is answered
    /// by the heritage state of this function.
    ///
    /// # Errors
    /// As [`cse_eliminate_list`](Self::cse_eliminate_list).
    pub fn cse_eliminate_list_heritaged(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        list: &mut [(u32, OpId)],
        outlist: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let heritage = std::mem::take(&mut self.heritage);
        let res = self.cse_eliminate_list(env, list, outlist, |addr: &Address| heritage.heritage_pass(addr) >= 0);
        self.heritage = heritage;
        res
    }
}
