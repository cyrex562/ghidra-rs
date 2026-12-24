//! Shared state and the extension traits of the action framework (`action.hh`).

use std::fmt;

use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::OpId;
use crate::decompiler::opcodes::op_code::OpCode;

/// `Action::ruleflags`: boolean behaviour properties of an action.
pub mod flags {
    /// Apply the action repeatedly until no change (`rule_repeatapply`).
    pub const RULE_REPEATAPPLY: u32 = 4;
    /// Apply once per function (`rule_onceperfunc`).
    pub const RULE_ONCEPERFUNC: u32 = 8;
    /// Makes a change only once per function (`rule_oneactperfunc`).
    pub const RULE_ONEACTPERFUNC: u32 = 16;
    /// Print debug messages for this action (`rule_debug`).
    pub const RULE_DEBUG: u32 = 32;
    /// If this action makes a change, issue a warning (`rule_warnings_on`).
    pub const RULE_WARNINGS_ON: u32 = 64;
    /// A warning has been issued for this action (`rule_warnings_given`).
    pub const RULE_WARNINGS_GIVEN: u32 = 128;
}

/// `Action::statusflags`: where an action is in its life cycle.
pub mod status {
    /// At start of action (`status_start`).
    pub const START: u32 = 1;
    /// At start after a breakpoint (`status_breakstarthit`).
    pub const BREAKSTARTHIT: u32 = 2;
    /// Repeating the same action (`status_repeat`).
    pub const REPEAT: u32 = 4;
    /// In the middle of the action (`status_mid`).
    pub const MID: u32 = 8;
    /// Completed once, for once-per-function actions (`status_end`).
    pub const END: u32 = 16;
    /// Completed fully but indicated an action break (`status_actionbreak`).
    pub const ACTIONBREAK: u32 = 32;
}

/// `Action::breakflags`: break points of an action or rule.
pub mod breakpoint {
    /// Break at the beginning of the action (`break_start`).
    pub const BREAK_START: u32 = 1;
    /// Temporary break at the start of the action (`tmpbreak_start`).
    pub const TMPBREAK_START: u32 = 2;
    /// Break if a change has been made (`break_action`).
    pub const BREAK_ACTION: u32 = 4;
    /// Temporary break on a change (`tmpbreak_action`).
    pub const TMPBREAK_ACTION: u32 = 8;
}

/// `Rule::typeflags`: properties of a rule.
pub mod rule_type {
    /// The rule is disabled (`type_disable`).
    pub const DISABLE: u32 = 1;
    /// Print debug info specific to this rule (`rule_debug`).
    pub const DEBUG: u32 = 2;
    /// A warning is issued if the rule is applied (`warnings_on`).
    pub const WARNINGS_ON: u32 = 4;
    /// A warning has been given before (`warnings_given`).
    pub const WARNINGS_GIVEN: u32 = 8;
}

/// Why an action run stopped without finishing.
#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    /// The cancellation flag of the [`ActionControl`] was raised (time-out or user abort).
    #[error("decompilation cancelled")]
    Cancelled,
    /// A `LowlevelError` thrown by an action or rule.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// An action or rule panicked (reported by [`perform_guarded`](super::perform_guarded)).
    #[error("panic while applying actions: {0}")]
    Panicked(String),
}

/// Result alias of the action run.
pub type ActionResult<T> = Result<T, ActionError>;

/// What a run shares with its caller: the cancellation flag and the message sink.
#[derive(Default)]
pub struct ActionControl<'c> {
    /// Raised by another thread to stop the run; checked before each member action and rule application.
    pub cancel: Option<&'c std::sync::atomic::AtomicBool>,
    /// The time at which the run is stopped, as the Java side kills a decompiler process that has run past its
    /// timeout (`DecompileProcess` disposes the process when `DecompInterface.decompileFunction` times out).
    /// The C++ actions have no such check and a function whose actions never settle runs until then.
    pub deadline: Option<std::time::Instant>,
    /// The most checks ([`check`](Self::check) and [`check_rule`](Self::check_rule) calls) a run may make before it is
    /// stopped as the deadline stops it. A check happens once per member action and once per rule application, so the
    /// count measures the work done and, unlike `deadline`, comes out the same in a debug build, a release build and on a
    /// slower or busier host: stock's timeout is a limit on the work of a native process, and a wall clock stands for it
    /// faithfully only when the host runs the actions as fast as stock does.
    pub work_limit: Option<u64>,
    /// Asked at every check whether the caller has given up on the run (a `TaskMonitor` another thread cancels); the run
    /// then stops with [`ActionError::Cancelled`], as the Java side kills the decompiler process when its monitor is
    /// cancelled.
    pub cancel_check: Option<&'c (dyn Fn() -> bool + 'c)>,
    /// The messages that C++ sends to `Architecture::printWarning` (`"Applied action x"`).
    pub messages: Vec<String>,
    /// Calls to [`check`](Self::check) so far: the clock is read only on every [`DEADLINE_CHECK_INTERVAL`]th one.
    ticks: std::cell::Cell<u32>,
    /// Checks made so far, against [`work_limit`](Self::work_limit).
    work: std::cell::Cell<u64>,
}

/// How many calls of [`ActionControl::check`] share one reading of the clock. A rule pool checks before every rule
/// application (tens of millions of them on a function of a few thousand blocks), and `Instant::now` is a system call on
/// hosts whose clock source is not the TSC.
const DEADLINE_CHECK_INTERVAL: u32 = 1024;

impl<'c> ActionControl<'c> {
    /// A control with no cancellation flag.
    pub fn new() -> Self {
        ActionControl { cancel: None, deadline: None, work_limit: None, cancel_check: None, messages: Vec::new(), ticks: std::cell::Cell::new(0), work: std::cell::Cell::new(0) }
    }

    /// A control that stops when `flag` becomes `true`.
    pub fn with_cancel(flag: &'c std::sync::atomic::AtomicBool) -> Self {
        ActionControl { cancel: Some(flag), deadline: None, work_limit: None, cancel_check: None, messages: Vec::new(), ticks: std::cell::Cell::new(0), work: std::cell::Cell::new(0) }
    }

    /// A control that stops once `deadline` has passed.
    pub fn with_deadline(deadline: std::time::Instant) -> Self {
        ActionControl { cancel: None, deadline: Some(deadline), work_limit: None, cancel_check: None, messages: Vec::new(), ticks: std::cell::Cell::new(0), work: std::cell::Cell::new(0) }
    }

    /// Count one check and fail with [`ActionError::Cancelled`] once there have been more than `work_limit` of them.
    fn count_work(&self) -> ActionResult<()> {
        let work = self.work.get() + 1;
        self.work.set(work);
        match self.work_limit {
            Some(limit) if work > limit => Err(ActionError::Cancelled),
            _ => Ok(()),
        }
    }

    /// Fail with [`ActionError::Cancelled`] if the flag is raised or the deadline has passed.
    pub(crate) fn check(&self) -> ActionResult<()> {
        self.count_work()?;
        match self.cancel {
            Some(f) if f.load(std::sync::atomic::Ordering::Relaxed) => return Err(ActionError::Cancelled),
            _ => {}
        }
        if self.cancel_check.is_some_and(|asked| asked()) {
            return Err(ActionError::Cancelled);
        }
        match self.deadline {
            Some(d) if std::time::Instant::now() >= d => Err(ActionError::Cancelled),
            _ => Ok(()),
        }
    }

    /// [`check`](Self::check) for the inner loop of a rule pool, which asks before every rule application: the flag is
    /// read every time, the clock only every [`DEADLINE_CHECK_INTERVAL`]th time.
    pub(crate) fn check_rule(&self) -> ActionResult<()> {
        self.count_work()?;
        match self.cancel {
            Some(f) if f.load(std::sync::atomic::Ordering::Relaxed) => return Err(ActionError::Cancelled),
            _ => {}
        }
        if self.cancel_check.is_some_and(|asked| asked()) {
            return Err(ActionError::Cancelled);
        }
        match self.deadline {
            Some(d) => {
                let ticks = self.ticks.get().wrapping_add(1);
                self.ticks.set(ticks);
                if ticks % DEADLINE_CHECK_INTERVAL == 0 && std::time::Instant::now() >= d {
                    Err(ActionError::Cancelled)
                } else {
                    Ok(())
                }
            }
            None => Ok(()),
        }
    }
}

/// The state every [`Action`](super::Action) carries (the data members of the C++ base class).
#[derive(Clone, Debug)]
pub struct ActionBase {
    pub(super) lcount: i32,
    pub(super) count: i32,
    pub(super) status: u32,
    pub(super) breakpoint: u32,
    pub(super) flags: u32,
    pub(super) count_tests: u32,
    pub(super) count_apply: u32,
    pub(super) name: String,
    pub(super) basegroup: String,
}

impl ActionBase {
    /// Specify the name, group and properties of an action (`Action::Action`).
    pub fn new(flags: u32, name: &str, group: &str) -> Self {
        ActionBase {
            lcount: 0,
            count: 0,
            status: status::START,
            breakpoint: 0,
            flags,
            count_tests: 0,
            count_apply: 0,
            name: name.to_string(),
            basegroup: group.to_string(),
        }
    }

    /// The action's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The base group the action belongs to (empty for composites).
    pub fn group(&self) -> &str {
        &self.basegroup
    }

    /// The current status, one of the [`status`] values.
    pub fn status(&self) -> u32 {
        self.status
    }

    /// The behaviour flags, [`flags`].
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// The break points set on this action, [`breakpoint`].
    pub fn breakpoints(&self) -> u32 {
        self.breakpoint
    }

    /// Number of changes made so far in this run (`count`).
    pub fn count(&self) -> i32 {
        self.count
    }

    /// Number of times `apply` was invoked (`getNumTests`).
    pub fn num_tests(&self) -> u32 {
        self.count_tests
    }

    /// Number of times `apply` made changes (`getNumApply`).
    pub fn num_apply(&self) -> u32 {
        self.count_apply
    }

    /// Warn that this action applied, once, if warnings are on (`issueWarning`).
    pub(super) fn issue_warning(&mut self, ctl: &mut ActionControl<'_>) {
        if self.flags & (flags::RULE_WARNINGS_ON | flags::RULE_WARNINGS_GIVEN) == flags::RULE_WARNINGS_ON {
            self.flags |= flags::RULE_WARNINGS_GIVEN;
            ctl.messages.push(format!("Applied action {}", self.name));
        }
    }

    /// Check (and clear if temporary) the start break point (`checkStartBreak`).
    pub(super) fn check_start_break(&mut self) -> bool {
        if self.breakpoint & (breakpoint::BREAK_START | breakpoint::TMPBREAK_START) != 0 {
            self.breakpoint &= !breakpoint::TMPBREAK_START;
            return true;
        }
        false
    }

    /// Check (and clear if temporary) the action break point (`checkActionBreak`).
    pub(super) fn check_action_break(&mut self) -> bool {
        if self.breakpoint & (breakpoint::BREAK_ACTION | breakpoint::TMPBREAK_ACTION) != 0 {
            self.breakpoint &= !breakpoint::TMPBREAK_ACTION;
            return true;
        }
        false
    }

    /// Enable warnings for this action (`turnOnWarnings`).
    pub fn turn_on_warnings(&mut self) {
        self.flags |= flags::RULE_WARNINGS_ON;
    }

    /// Disable warnings for this action (`turnOffWarnings`).
    pub fn turn_off_warnings(&mut self) {
        self.flags &= !flags::RULE_WARNINGS_ON;
    }
}

/// A *leaf* action: one large-scale transformation of the function (the `Action*` classes of
/// `coreaction.cc` and the other action files).
///
/// The framework owns the name, group, flags, counters and break points ([`ActionBase`]); the leaf
/// owns only its own per-function state.
pub trait ActionLeaf {
    /// Make a single attempt to apply the action (`Action::apply`), returning the number of changes
    /// made. The framework adds it to the action's `count`.
    ///
    /// # Errors
    /// Whatever the C++ throws as a `LowlevelError`.
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError>;

    /// Purge state specific to the previous function (`Action::reset`).
    ///
    /// # Errors
    /// Whatever the C++ throws as a `LowlevelError`.
    fn reset(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        Ok(())
    }

    /// Reset any statistics the leaf keeps of its own (`Action::resetStats`).
    fn reset_stats(&mut self) {}

    /// Print the statistics of the leaf (`Action::printStatistics`); the default is the base line.
    ///
    /// # Errors
    /// The writer failed.
    fn print_statistics(&self, base: &ActionBase, s: &mut dyn fmt::Write) -> fmt::Result {
        writeln!(s, "{} Tested={} Applied={}", base.name, base.count_tests, base.count_apply)
    }
}

/// The state every [`Rule`] carries.
#[derive(Clone, Debug)]
pub struct RuleBase {
    pub(super) flags: u32,
    pub(super) breakpoint: u32,
    pub(super) name: String,
    pub(super) basegroup: String,
    pub(super) count_tests: u32,
    pub(super) count_apply: u32,
}

impl RuleBase {
    /// Construct given group, properties and name (`Rule::Rule`; note the C++ argument order).
    pub fn new(group: &str, flags: u32, name: &str) -> Self {
        RuleBase {
            flags,
            breakpoint: 0,
            name: name.to_string(),
            basegroup: group.to_string(),
            count_tests: 0,
            count_apply: 0,
        }
    }

    /// The rule's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The group the rule belongs to.
    pub fn group(&self) -> &str {
        &self.basegroup
    }

    /// Number of attempted applications.
    pub fn num_tests(&self) -> u32 {
        self.count_tests
    }

    /// Number of successful applications.
    pub fn num_apply(&self) -> u32 {
        self.count_apply
    }

    /// Set a break point (`setBreak`).
    pub fn set_break(&mut self, tp: u32) {
        self.breakpoint |= tp;
    }

    /// Clear a break point (`clearBreak`).
    pub fn clear_break(&mut self, tp: u32) {
        self.breakpoint &= !tp;
    }

    /// Clear all break points (`clearBreakPoints`).
    pub fn clear_break_points(&mut self) {
        self.breakpoint = 0;
    }

    /// The break point toggles (`getBreakPoint`).
    pub fn break_point(&self) -> u32 {
        self.breakpoint
    }

    /// Enable warnings for the rule (`turnOnWarnings`).
    pub fn turn_on_warnings(&mut self) {
        self.flags |= rule_type::WARNINGS_ON;
    }

    /// Disable warnings for the rule (`turnOffWarnings`).
    pub fn turn_off_warnings(&mut self) {
        self.flags &= !rule_type::WARNINGS_ON;
    }

    /// Is the rule disabled (`isDisabled`)?
    pub fn is_disabled(&self) -> bool {
        self.flags & rule_type::DISABLE != 0
    }

    /// Disable the rule within its pool (`setDisable`).
    pub fn set_disable(&mut self) {
        self.flags |= rule_type::DISABLE;
    }

    /// Enable the rule within its pool (`clearDisable`).
    pub fn clear_disable(&mut self) {
        self.flags &= !rule_type::DISABLE;
    }

    /// The property flags, [`rule_type`].
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Check (and clear if temporary) the action break point (`Rule::checkActionBreak`).
    pub(super) fn check_action_break(&mut self) -> bool {
        if self.breakpoint & (breakpoint::BREAK_ACTION | breakpoint::TMPBREAK_ACTION) != 0 {
            self.breakpoint &= !breakpoint::TMPBREAK_ACTION;
            return true;
        }
        false
    }

    /// Warn once, if enabled, that the rule applied (`Rule::issueWarning`).
    pub(super) fn issue_warning(&mut self, ctl: &mut ActionControl<'_>) {
        if self.flags & (rule_type::WARNINGS_ON | rule_type::WARNINGS_GIVEN) == rule_type::WARNINGS_ON {
            self.flags |= rule_type::WARNINGS_GIVEN;
            ctl.messages.push(format!("Applied rule {}", self.name));
        }
    }
}

/// A single transformation applied at one [`PcodeOp`](crate::decompiler::core::ir::PcodeOp) (`Rule`).
///
/// Rules are pooled into an [`ActionPool`](super::ActionKind::Pool), which offers each op to the
/// rules registered for its op-code. A rule may keep state specific to one function; `reset`
/// purges it.
pub trait Rule {
    /// The shared state of the rule.
    fn base(&self) -> &RuleBase;

    /// The shared state of the rule, mutably.
    fn base_mut(&mut self) -> &mut RuleBase;

    /// The op-codes the rule may apply to (`getOpList`); by default every op-code.
    fn op_list(&self) -> Vec<OpCode> {
        (0..OpCode::CpuiMax.ordinal()).filter_map(OpCode::from_ordinal).collect()
    }

    /// Attempt to apply the rule at `op` (`applyOp`). Returns positive if a change was made
    /// (the amount is added to the pool's count), zero otherwise.
    ///
    /// # Errors
    /// Whatever the C++ throws as a `LowlevelError`.
    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError>;

    /// Purge state specific to the previous function (`Rule::reset`).
    ///
    /// # Errors
    /// Whatever the C++ throws as a `LowlevelError`.
    fn reset(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        Ok(())
    }

    /// Reset the rule's own statistics (`Rule::resetStats`, after the counts are zeroed).
    fn reset_stats(&mut self) {}

    /// Print the statistics of the rule (`Rule::printStatistics`).
    ///
    /// # Errors
    /// The writer failed.
    fn print_statistics(&self, s: &mut dyn fmt::Write) -> fmt::Result {
        let b = self.base();
        writeln!(s, "{} Tested={} Applied={}", b.name, b.count_tests, b.count_apply)
    }
}
