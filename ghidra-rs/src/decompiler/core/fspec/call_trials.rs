//! The state-only half of the trial and commit methods of `FuncCallSpecs` (`fspec.cc`): what they
//! read and change of the call spec itself. The halves that edit the calling function's ops and
//! varnodes are `Funcdata` methods in `funcdata/call_params.rs` (D18b), which call these.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::space_manager::AddrSpaceManager;

use super::call_specs::{CalleeInfo, FuncCallSpecs};
use super::proto_env::ProtoEnv;

impl FuncCallSpecs {
    /// Get the index of the `CALL` input that matches the given parameter, from the active input
    /// trials (`transferLockedInputParam`). Returns
    /// - `0` if the varnode can't be built,
    /// - the slot number of the input varnode to reuse,
    /// - `-1` if the parameter needs to be built from the stack.
    pub fn transfer_locked_input_param(&self, spaces: &AddrSpaceManager, startaddr: &Address, sz: i32) -> i32 {
        let lastaddr = startaddr.add(spaces, i64::from(sz) - 1);
        for i in 0..self.activeinput.num_trials() {
            let curtrial = self.activeinput.trial(i);
            if *startaddr < *curtrial.address() {
                continue;
            }
            let trialend = curtrial.address().add(spaces, i64::from(curtrial.size()) - 1);
            if trialend < lastaddr {
                continue;
            }
            if curtrial.is_definitely_not_used() {
                return 0; // Trial has already been stripped
            }
            return curtrial.slot();
        }
        if spaces.space(startaddr.space).space_type() == SpaceType::SpaceBase {
            return -1;
        }
        0
    }

    /// Forget the input trials and the stack placeholder slot, the first step of
    /// `commitNewInputs`. Returns the number of passes the trials had made.
    pub(crate) fn clear_inputs_for_commit(&mut self) -> i32 {
        self.stack_placeholder_slot = -1; // not clearStackPlaceholderSlot: the trials are cleared whole
        let num_passes = self.activeinput.num_passes();
        self.activeinput.clear();
        num_passes
    }

    /// The last step of `commitNewInputs`: unless this is a varargs call, parameter recovery is
    /// over; otherwise the pass counter is only partially reset.
    pub(crate) fn finish_commit_inputs(&mut self, num_passes: i32) {
        if !self.proto.is_dotdotdot() {
            self.clear_active_input(); // we are locked and have all our varnodes
        } else if num_passes > 0 {
            self.activeinput.finish_pass(); // don't totally reset the pass counter
        }
    }

    /// The call is now known to go to a particular function (`deindirect` sets `entryaddress`,
    /// `name` and `fd`, overwriting whatever was there, unlike `setFuncdata`).
    pub(crate) fn set_deindirect_callee(&mut self, callee: &CalleeInfo<'_>) {
        self.entryaddress = callee.address;
        self.name = callee.display_name.to_string();
        self.fd = Some(callee.id);
    }

    /// The bookkeeping half of `paramshiftModifyStop`: `true` if there is a parameter shift that
    /// has not been thrown out yet, which is now recorded as thrown out.
    pub(crate) fn begin_paramshift_removal(&mut self) -> bool {
        if self.paramshift == 0 || self.proto.is_paramshift_applied() {
            return false;
        }
        self.proto.set_paramshift_applied(true);
        true
    }

    /// Move the fixed arguments of a varargs call to the front of the input trials, so the
    /// relative order of the variable arguments is preserved (`ParamActive::sortFixedPosition`).
    ///
    /// # Errors
    /// The prototype has no model.
    pub(crate) fn sort_fixed_position_trials(&mut self, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        self.proto.sort_fixed_position(&mut self.activeinput, env)
    }

    /// Pick the most likely model of a merged model from the input trials and specialise the
    /// prototype to it (`FuncProto::resolveModel(activeinput)`).
    ///
    /// # Errors
    /// No model of the merged set matches the trials.
    pub fn resolve_model_from_trials(&mut self, arch: &Architecture<'_>) -> CoreResult<()> {
        self.proto.resolve_model(&self.activeinput, arch)
    }

    /// Derive the formal input parameters from the input trials (`deriveInputMap(activeinput)`).
    ///
    /// # Errors
    /// No model, or the model's parameter list fails.
    pub fn derive_input_map_from_trials(&mut self, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        self.proto.derive_input_map(&mut self.activeinput, env)
    }

    /// Derive the formal return value from the output trials (`deriveOutputMap(activeoutput)`).
    ///
    /// # Errors
    /// No model, or the model's parameter list fails.
    pub fn derive_output_map_from_trials(&mut self, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        self.proto.derive_output_map(&mut self.activeoutput, env)
    }
}
