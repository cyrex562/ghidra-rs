//! Running a root action over a function: the entry point the integration tests (and, later, the
//! decompiler front-end) use.

use std::sync::Arc;

use crate::decompiler::core::action::{
    perform_guarded, Action, ActionControl, ActionDatabase, ActionDbError, ActionError, ArchFacts,
};
use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::flow::{FlowFunctions, FlowOptions};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::rules::{
    register_batch_a, register_batch_b, register_batch_c, register_batch_d, register_batch_e, register_batch_f, register_batch_g,
    register_bitfield, register_double,
};

use super::register_core_actions_inner;

/// What a run of a root action reports.
#[derive(Debug, Default)]
pub struct RunReport {
    /// The classes of the root's grouplist that have no constructor and were left out.
    pub skipped: Vec<String>,
    /// The messages the action framework produced (`Architecture::printWarning`).
    pub messages: Vec<String>,
}

/// Why [`run_root`] failed.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// The root could not be derived.
    #[error(transparent)]
    Database(#[from] ActionDbError),
    /// An action failed.
    #[error(transparent)]
    Action(#[from] ActionError),
}

/// An [`ActionDatabase`] with every action and rule that is ported registered, for an architecture.
///
/// # Errors
/// A class is registered twice (a porting error).
pub fn standard_database(
    arch: &Architecture<'_>,
    funcs: Arc<dyn FlowFunctions + Send + Sync>,
    opts: FlowOptions,
) -> Result<ActionDatabase, ActionDbError> {
    let mut db = ActionDatabase::new();
    // `FlowInfo` reads `glb->max_instructions`: the architecture's limit is the one that applies
    let opts = FlowOptions { max_instructions: arch.max_instructions(), ..opts };
    register_everything(&mut db, funcs, opts, true)?;
    db.universal_action(ArchFacts::from_architecture(arch));
    db.build_default_groups();
    Ok(db)
}

/// Register every ported action and rule; `recover_jump_tables` is the flag of
/// [`register_core_actions_inner`].
fn register_everything(
    db: &mut ActionDatabase,
    funcs: Arc<dyn FlowFunctions + Send + Sync>,
    opts: FlowOptions,
    recover_jump_tables: bool,
) -> Result<(), ActionDbError> {
    register_batch_a(db)?;
    register_batch_b(db)?;
    register_batch_c(db)?;
    register_batch_d(db)?;
    register_batch_e(db)?;
    register_batch_f(db)?;
    register_double(db)?;
    register_batch_g(db)?;
    register_bitfield(db)?;
    register_core_actions_inner(db, funcs, opts, recover_jump_tables)
}

/// Derive the `jumptable` root for `ActionStart` to recover jump tables during flow with: every class
/// of the root that is ported (what is left out is the same as for [`run_root`]), from a database of its
/// own whose `ActionStart` does not recover tables. `None` if the root comes out empty.
pub(super) fn jump_root(
    facts: &ArchFacts,
    funcs: Arc<dyn FlowFunctions + Send + Sync>,
    opts: FlowOptions,
) -> Option<Action> {
    let mut db = ActionDatabase::new();
    register_everything(&mut db, funcs, opts, false).ok()?;
    db.universal_action(facts.clone());
    db.build_default_groups();
    db.derive_action_allow_missing("jumptable").ok()?;
    db.take_root("jumptable")
}

/// Derive the root action `root` from the registered classes only (reporting what is left out, see
/// [`ActionDatabase::derive_action_allow_missing`]) and run it over `data` once.
///
/// # Errors
/// The root does not exist, or an action fails or panics.
pub fn run_root(
    db: &mut ActionDatabase,
    root: &str,
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
) -> Result<RunReport, RunError> {
    run_root_until(db, root, data, env, None, None, None)
}

/// [`run_root`], stopped with [`ActionError::Cancelled`] once `deadline` has passed. The C++ actions cannot be
/// interrupted: the Java side kills the decompiler process when its timeout runs out, which is what a deadline
/// stands for in-process. Stock Ghidra needs it: the stack-array rules of some functions (`__udivei4` of
/// `shapes-mips-O0`) never settle, so `ActionRestructureVarnode` runs again and again until the process is killed.
///
/// `work_limit` stops the run the same way once the actions have made that many checks (see
/// [`ActionControl::work_limit`]): the limit that does not depend on how fast the host is.
///
/// `cancel_check` is asked at every check; once it answers `true` the run stops the same way (the Java side kills the
/// decompiler process when the task's monitor is cancelled).
///
/// # Errors
/// As [`run_root`], or [`ActionError::Cancelled`] when the deadline passes, the work limit is reached or `cancel_check`
/// answers `true`.
pub fn run_root_until(
    db: &mut ActionDatabase,
    root: &str,
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    deadline: Option<std::time::Instant>,
    work_limit: Option<u64>,
    cancel_check: Option<&dyn Fn() -> bool>,
) -> Result<RunReport, RunError> {
    let skipped = db.derive_action_allow_missing(root)?;
    db.set_current(root)?;
    let mut ctl = ActionControl::new();
    ctl.deadline = deadline;
    ctl.work_limit = work_limit;
    ctl.cancel_check = cancel_check;
    let act = db.get_current_mut().ok_or_else(|| ActionDbError::NoSuchGroup(root.to_string()))?;
    act.reset(data, env).map_err(ActionError::from)?;
    perform_guarded(act, data, env, &mut ctl)?;
    Ok(RunReport { skipped, messages: ctl.messages })
}
