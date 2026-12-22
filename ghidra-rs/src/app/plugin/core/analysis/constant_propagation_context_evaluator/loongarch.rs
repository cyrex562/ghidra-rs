//! The evaluator `LoongsonAnalyzer.flowConstants` builds: the base evaluator whose `evaluateReturn` notices a
//! return that branches to a constant address.

use super::ConstantPropagationContextEvaluator;
use crate::program::model::address::AddressSet;
use crate::program::model::listing::{FlowOverride, Instruction};
use crate::program::model::pcode::Varnode;
use crate::program::util::varnode_context::VarnodeContext;

impl ConstantPropagationContextEvaluator<'_> {
    /// `LoongsonAnalyzer`'s `evaluateReturn`: a return whose target is a constant is really a branch-and-link
    /// (unless the flow is already overridden), so the flow gets the call-return override and the analysis manager
    /// is told to analyze the flow's start again.
    pub(super) fn loongarch_evaluate_return(&self, ret_vn: &Varnode, context: &mut VarnodeContext, instruction: &dyn Instruction) {
        let from = instruction.get_min_address();
        // if flow already overridden, don't override again
        if self.flow_override_at(&from) != FlowOverride::None {
            return;
        }
        if context.is_constant(Some(ret_vn)) {
            let offset = ret_vn.get_offset();
            if offset > 3 && offset != -1 {
                // need to override the return flow to a branch
                self.set_flow_override(&from, FlowOverride::CallReturn);
                // need to analyze this flow again with the new return tag
                if let Some(flow_start) = &self.loongarch_flow_start {
                    let mut set = AddressSet::new();
                    set.add_range(flow_start, flow_start);
                    self.program.code_defined(&set);
                }
            }
        }
    }
}
