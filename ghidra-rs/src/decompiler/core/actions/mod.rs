//! The base actions of `coreaction.cc` (task D18) and the driver that runs a root action.
//!
//! Every action is a plain struct implementing [`ActionLeaf`](crate::decompiler::core::action::ActionLeaf);
//! [`register_core_actions`] binds each constructor to its C++ class name in the
//! [`ActionDatabase`](crate::decompiler::core::action::ActionDatabase). The design is recorded in
//! `docs/decompiler-shapes.md`, section D18.

mod calls;
mod cond_const;
mod cond_exe;
mod dead_code;
mod driver;
mod lifecycle;
mod misc;
mod param_recovery;
mod proto;
mod restrict;
mod stack_ptr;

#[cfg(test)]
mod leftover_tests;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use crate::decompiler::core::action::{flags, Action, ActionDatabase, ActionDbError, BuildCtx};
use crate::decompiler::core::flow::{FlowFunctions, FlowOptions};

pub use calls::*;
pub use cond_const::*;
pub use cond_exe::*;
pub use dead_code::*;
pub use driver::*;
pub use lifecycle::*;
pub use misc::*;
pub use param_recovery::*;
pub use proto::*;
pub use restrict::*;
pub use stack_ptr::*;

/// Bind the constructor of every action of this module to its C++ class name. `funcs` and `opts` are
/// what `ActionStart` follows flow with, and what `ActionDefaultParams` looks callees up in.
///
/// # Errors
/// A class is registered twice, or is not part of the universal action.
pub fn register_core_actions(
    db: &mut ActionDatabase,
    funcs: Arc<dyn FlowFunctions + Send + Sync>,
    opts: FlowOptions,
) -> Result<(), ActionDbError> {
    macro_rules! leaf {
        ($class:literal, $name:literal, $flags:expr, $make:expr) => {
            db.register_action(
                $class,
                Box::new(move |c: &BuildCtx<'_>| {
                    let make: &dyn Fn(&BuildCtx<'_>) -> Box<dyn crate::decompiler::core::action::ActionLeaf> = &$make;
                    Action::leaf($flags, $name, c.group, make(c))
                }),
            )?;
        };
    }
    {
        let funcs = funcs.clone();
        leaf!("ActionStart", "start", 0, |_c: &BuildCtx<'_>| Box::new(ActionStart::new(funcs.clone(), opts)) as Box<_>);
    }
    {
        let funcs = funcs.clone();
        leaf!("ActionDefaultParams", "defaultparams", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(
            ActionDefaultParams::new(funcs.clone())
        ) as Box<_>);
    }
    leaf!("ActionStop", "stop", 0, |_c: &BuildCtx<'_>| Box::new(ActionStop) as Box<_>);
    leaf!("ActionStartCleanUp", "startcleanup", 0, |_c: &BuildCtx<'_>| Box::new(ActionStartCleanUp) as Box<_>);
    leaf!("ActionStartTypes", "starttypes", 0, |_c: &BuildCtx<'_>| Box::new(ActionStartTypes) as Box<_>);
    leaf!("ActionSpacebase", "spacebase", 0, |_c: &BuildCtx<'_>| Box::new(ActionSpacebase) as Box<_>);
    leaf!("ActionHeritage", "heritage", 0, |_c: &BuildCtx<'_>| Box::new(ActionHeritage) as Box<_>);
    leaf!("ActionNonzeroMask", "nonzeromask", 0, |_c: &BuildCtx<'_>| Box::new(ActionNonzeroMask) as Box<_>);
    leaf!("ActionForceGoto", "forcegoto", 0, |_c: &BuildCtx<'_>| Box::new(ActionForceGoto) as Box<_>);
    leaf!("ActionUnreachable", "unreachable", 0, |_c: &BuildCtx<'_>| Box::new(ActionUnreachable) as Box<_>);
    leaf!("ActionDoNothing", "donothing", flags::RULE_REPEATAPPLY, |_c: &BuildCtx<'_>| Box::new(ActionDoNothing)
        as Box<_>);
    leaf!("ActionLateDoNothing", "latedonothing", 0, |_c: &BuildCtx<'_>| Box::new(ActionLateDoNothing) as Box<_>);
    leaf!("ActionRedundBranch", "redundbranch", 0, |_c: &BuildCtx<'_>| Box::new(ActionRedundBranch) as Box<_>);
    leaf!("ActionDeterminedBranch", "determinedbranch", 0, |_c: &BuildCtx<'_>| Box::new(ActionDeterminedBranch)
        as Box<_>);
    leaf!("ActionNormalizeSetup", "normalizesetup", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(
        ActionNormalizeSetup
    ) as Box<_>);
    leaf!("ActionMappedLocalSync", "mapped_local_sync", 0, |_c: &BuildCtx<'_>| Box::new(ActionMappedLocalSync)
        as Box<_>);
    leaf!("ActionConstbase", "constbase", 0, |_c: &BuildCtx<'_>| Box::new(ActionConstbase) as Box<_>);
    leaf!("ActionDeadCode", "deadcode", 0, |_c: &BuildCtx<'_>| Box::new(ActionDeadCode) as Box<_>);
    leaf!("ActionStackPtrFlow", "stackptrflow", 0, |c: &BuildCtx<'_>| Box::new(ActionStackPtrFlow::new(
        c.facts.stack_space
    )) as Box<_>);
    leaf!("ActionExtraPopSetup", "extrapopsetup", flags::RULE_ONCEPERFUNC, |c: &BuildCtx<'_>| Box::new(
        ActionExtraPopSetup::new(c.facts.stack_space)
    ) as Box<_>);
    leaf!("ActionVarnodeProps", "varnodeprops", 0, |_c: &BuildCtx<'_>| Box::new(ActionVarnodeProps) as Box<_>);
    leaf!("ActionDirectWrite", "directwrite", 0, |c: &BuildCtx<'_>| Box::new(ActionDirectWrite::new(
        c.flag.unwrap_or(false)
    )) as Box<_>);
    leaf!("ActionInternalStorage", "internalstorage", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(
        ActionInternalStorage
    ) as Box<_>);
    leaf!("ActionMultiCse", "multicse", 0, |_c: &BuildCtx<'_>| Box::new(ActionMultiCse) as Box<_>);
    leaf!("ActionShadowVar", "shadowvar", 0, |_c: &BuildCtx<'_>| Box::new(ActionShadowVar) as Box<_>);
    leaf!("ActionRestructureVarnode", "restructure_varnode", 0, |_c: &BuildCtx<'_>| Box::new(
        ActionRestructureVarnode::default()
    ) as Box<_>);
    leaf!("ActionFuncLink", "funclink", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(ActionFuncLink)
        as Box<_>);
    leaf!("ActionFuncLinkOutOnly", "funclink_outonly", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(
        ActionFuncLinkOutOnly
    ) as Box<_>);
    leaf!("ActionNormalizeBranches", "normalizebranches", 0, |_c: &BuildCtx<'_>| Box::new(ActionNormalizeBranches)
        as Box<_>);
    leaf!("ActionOutputPrototype", "outputprototype", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(ActionOutputPrototype)
        as Box<_>);
    leaf!("ActionRestrictLocal", "restrictlocal", 0, |_c: &BuildCtx<'_>| Box::new(ActionRestrictLocal) as Box<_>);
    leaf!("ActionSegmentize", "segmentize", 0, |_c: &BuildCtx<'_>| Box::new(ActionSegmentize::default()) as Box<_>);
    leaf!("ActionLaneDivide", "lanedivide", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(ActionLaneDivide)
        as Box<_>);
    leaf!("ActionConstantPtr", "constantptr", 0, |_c: &BuildCtx<'_>| Box::new(ActionConstantPtr::default()) as Box<_>);
    leaf!("ActionDynamicMapping", "dynamicmapping", 0, |_c: &BuildCtx<'_>| Box::new(ActionDynamicMapping) as Box<_>);
    leaf!("ActionDynamicSymbols", "dynamicsymbols", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(
        ActionDynamicSymbols
    ) as Box<_>);
    leaf!("ActionConditionalConst", "condconst", 0, |_c: &BuildCtx<'_>| Box::new(ActionConditionalConst::default())
        as Box<_>);
    leaf!("ActionConditionalExe", "conditionalexe", 0, |_c: &BuildCtx<'_>| Box::new(ActionConditionalExe) as Box<_>);
    leaf!("ActionPrototypeTypes", "prototypetypes", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(
        ActionPrototypeTypes
    ) as Box<_>);
    leaf!("ActionInputPrototype", "inputprototype", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(
        ActionInputPrototype
    ) as Box<_>);
    leaf!("ActionUnjustifiedParams", "unjustparams", 0, |_c: &BuildCtx<'_>| Box::new(ActionUnjustifiedParams)
        as Box<_>);
    leaf!("ActionLikelyTrash", "likelytrash", 0, |_c: &BuildCtx<'_>| Box::new(ActionLikelyTrash) as Box<_>);
    leaf!("ActionActiveParam", "activeparam", 0, |_c: &BuildCtx<'_>| Box::new(ActionActiveParam) as Box<_>);
    leaf!("ActionActiveReturn", "activereturn", 0, |_c: &BuildCtx<'_>| Box::new(ActionActiveReturn) as Box<_>);
    leaf!("ActionReturnRecovery", "returnrecovery", 0, |_c: &BuildCtx<'_>| Box::new(ActionReturnRecovery)
        as Box<_>);
    leaf!("ActionParamDouble", "paramdouble", 0, |_c: &BuildCtx<'_>| Box::new(ActionParamDouble) as Box<_>);
    leaf!("ActionPrototypeWarnings", "prototypewarnings", flags::RULE_ONCEPERFUNC, |_c: &BuildCtx<'_>| Box::new(
        ActionPrototypeWarnings
    ) as Box<_>);
    leaf!("ActionDeindirect", "deindirect", 0, |_c: &BuildCtx<'_>| Box::new(ActionDeindirect::new(funcs.clone()))
        as Box<_>);
    Ok(())
}
