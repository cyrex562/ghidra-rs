//! Small readers shared by the rules of batch e (C++ `op->getIn(i)`, `vn->getDef()`, ...), and the
//! one place that runs a [`SubvariableFlow`] the way every `RuleSubvar*` does.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, Varnode, VarnodeId};
use crate::decompiler::core::subflow::SubvariableFlow;
use crate::decompiler::core::types::{Metatype, TypeId};

/// The varnode in input `slot` of `op` (`getIn`); a cleared slot is an error.
pub(super) fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Rule applied to an op with a missing input"))
}

/// The output of `op` (`getOut`); a missing output is an error.
pub(super) fn outp(d: &Funcdata, op: OpId) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Rule applied to an op with no output"))
}

/// The varnode `v`.
pub(super) fn vn(d: &Funcdata, v: VarnodeId) -> &Varnode {
    &d.graph.ir.vbank[v]
}

/// The defining op of a written varnode (`getDef`, `None` if the varnode is not written).
pub(super) fn def_of(d: &Funcdata, v: VarnodeId) -> Option<OpId> {
    let x = &d.graph.ir.vbank[v];
    if x.is_written() {
        x.def()
    } else {
        None
    }
}

/// The meta-type of the data-type `ty`.
pub(super) fn metatype(env: &FuncEnvMut<'_, '_>, ty: TypeId) -> Metatype {
    env.types.get(ty).metatype()
}

/// Trace `root` as a sub-variable of `mask` and, if the trace succeeds, replace it
/// (`SubvariableFlow subflow(..); if (!subflow.doTrace()) return 0; subflow.doReplacement(); return 1;`).
pub(super) fn subvar_flow(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    root: VarnodeId,
    mask: u64,
    aggressive: bool,
    sext: bool,
    big: bool,
) -> CoreResult<i32> {
    let mut flow = {
        let view = env.view();
        let mut flow = SubvariableFlow::new(d, &view, root, mask, aggressive, sext, big)?;
        if !flow.do_trace(d, &view)? {
            return Ok(0);
        }
        flow
    };
    flow.do_replacement(d, env)?;
    Ok(1)
}
