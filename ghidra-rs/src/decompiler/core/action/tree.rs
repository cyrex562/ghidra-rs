//! `Action`, `ActionGroup`, `ActionRestartGroup` and `ActionPool` (`action.hh/.cc`).

use std::fmt::{self, Write as _};

use crate::decompiler::core::address::SeqNum;
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::base::{
    breakpoint, flags, rule_type, status, ActionBase, ActionControl, ActionError, ActionLeaf, ActionResult, Rule,
};

use crate::decompiler::core::ir::OpId;

/// The members of an [`ActionGroup`](ActionKind::Group) and the cursor into them (`list`, `state`).
pub struct GroupState {
    list: Vec<Action>,
    /// Index of the member being applied; `list.len()` once the group completed.
    state: usize,
}

impl GroupState {
    fn new() -> Self {
        GroupState { list: Vec::new(), state: usize::MAX }
    }
}

/// The restart bookkeeping of an [`ActionRestartGroup`](ActionKind::RestartGroup).
pub struct RestartState {
    group: GroupState,
    maxrestarts: i32,
    curstart: i32,
}

/// The rules of an [`ActionPool`](ActionKind::Pool) and the cursor of the current pass.
pub struct PoolState {
    allrules: Vec<Box<dyn Rule>>,
    /// For each op-code ordinal, indexes into `allrules` in registration order (`perop`).
    perop: Vec<Vec<usize>>,
    /// The op up for rule application (`op_state`); `None` at the end of the pass.
    op_state: Option<OpId>,
    /// Position within the rules of the current op's op-code (`rule_index`).
    rule_index: usize,
}

impl PoolState {
    fn new() -> Self {
        PoolState {
            allrules: Vec::new(),
            perop: vec![Vec::new(); OpCode::CpuiMax.ordinal()],
            op_state: None,
            rule_index: 0,
        }
    }
}

/// What kind of action an [`Action`] is.
pub enum ActionKind {
    /// A list of actions applied in sequence (`ActionGroup`).
    Group(GroupState),
    /// A group that restarts when the function asks for it (`ActionRestartGroup`).
    RestartGroup(RestartState),
    /// A pool of rules applied across every op (`ActionPool`).
    Pool(PoolState),
    /// A single transformation implemented by a later task (`Action` subclasses).
    Leaf(Box<dyn ActionLeaf>),
}

/// A large-scale transformation of a function's data-flow: a leaf, a group, a restart group or
/// a pool of rules (`Action` and its three composite subclasses).
pub struct Action {
    base: ActionBase,
    kind: ActionKind,
}

impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let k = match self.kind {
            ActionKind::Group(_) => "group",
            ActionKind::RestartGroup(_) => "restart group",
            ActionKind::Pool(_) => "pool",
            ActionKind::Leaf(_) => "leaf",
        };
        write!(f, "Action({k} {})", self.base.name)
    }
}

/// Pull the next token from a `:` separated list of action and rule names (`next_specifyterm`).
fn next_specifyterm(specify: &str) -> (&str, &str) {
    match specify.find(':') {
        Some(p) => (&specify[..p], &specify[p + 1..]),
        None => (specify, ""),
    }
}

fn indent(s: &mut dyn fmt::Write, n: i32) -> fmt::Result {
    for _ in 0..n {
        s.write_char(' ')?;
    }
    Ok(())
}

impl Action {
    /// An empty [`ActionGroup`](ActionKind::Group) (`ActionGroup::ActionGroup`).
    pub fn group(flags: u32, name: &str) -> Action {
        Action { base: ActionBase::new(flags, name, ""), kind: ActionKind::Group(GroupState::new()) }
    }

    /// An empty [`ActionRestartGroup`](ActionKind::RestartGroup) allowing `max` restarts.
    pub fn restart_group(flags: u32, name: &str, max: i32) -> Action {
        Action {
            base: ActionBase::new(flags, name, ""),
            kind: ActionKind::RestartGroup(RestartState { group: GroupState::new(), maxrestarts: max, curstart: 0 }),
        }
    }

    /// An empty [`ActionPool`](ActionKind::Pool) (`ActionPool::ActionPool`).
    pub fn pool(flags: u32, name: &str) -> Action {
        Action { base: ActionBase::new(flags, name, ""), kind: ActionKind::Pool(PoolState::new()) }
    }

    /// A leaf action with its name, group and behaviour flags.
    pub fn leaf(flags: u32, name: &str, group: &str, leaf: Box<dyn ActionLeaf>) -> Action {
        Action { base: ActionBase::new(flags, name, group), kind: ActionKind::Leaf(leaf) }
    }

    /// The shared state of the action.
    pub fn base(&self) -> &ActionBase {
        &self.base
    }

    /// The kind of the action.
    pub fn kind(&self) -> &ActionKind {
        &self.kind
    }

    /// The action's name (`getName`).
    pub fn name(&self) -> &str {
        &self.base.name
    }

    /// The action's group (`getGroup`).
    pub fn group_name(&self) -> &str {
        &self.base.basegroup
    }

    /// The current status (`getStatus`), one of [`status`].
    pub fn status(&self) -> u32 {
        self.base.status
    }

    /// How many times `apply` was invoked (`getNumTests`).
    pub fn num_tests(&self) -> u32 {
        self.base.count_tests
    }

    /// How many times `apply` made changes (`getNumApply`).
    pub fn num_apply(&self) -> u32 {
        self.base.count_apply
    }

    /// The member actions of a group, `None` for a pool or leaf.
    pub fn members(&self) -> Option<&[Action]> {
        match &self.kind {
            ActionKind::Group(g) => Some(&g.list),
            ActionKind::RestartGroup(r) => Some(&r.group.list),
            _ => None,
        }
    }

    /// The rules of a pool in registration order, `None` for any other kind.
    pub fn rules(&self) -> Option<&[Box<dyn Rule>]> {
        match &self.kind {
            ActionKind::Pool(p) => Some(&p.allrules),
            _ => None,
        }
    }

    /// Add an action to the end of a group (`ActionGroup::addAction`).
    ///
    /// # Errors
    /// `self` is not a group.
    pub fn add_action(&mut self, ac: Action) -> Result<(), CoreError> {
        match &mut self.kind {
            ActionKind::Group(g) => g.list.push(ac),
            ActionKind::RestartGroup(r) => r.group.list.push(ac),
            _ => return Err(CoreError::low(format!("Action {} is not a group", self.base.name))),
        }
        Ok(())
    }

    /// Add a rule to a pool, registering it for each op-code it lists (`ActionPool::addRule`).
    ///
    /// # Errors
    /// `self` is not a pool.
    pub fn add_rule(&mut self, rl: Box<dyn Rule>) -> Result<(), CoreError> {
        let ActionKind::Pool(p) = &mut self.kind else {
            return Err(CoreError::low(format!("Action {} is not a pool", self.base.name)));
        };
        let idx = p.allrules.len();
        for opc in rl.op_list() {
            p.perop[opc.ordinal()].push(idx);
        }
        p.allrules.push(rl);
        Ok(())
    }

    // ---- running ----------------------------------------------------------------------------

    /// Run this action until completion or a break point occurs (`Action::perform`).
    ///
    /// Returns the number of changes, or `-1` for a break point; a following call continues from it.
    ///
    /// # Errors
    /// [`ActionError::Cancelled`] if the control's flag is raised, or the failure of a member.
    pub fn perform(
        &mut self,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ctl: &mut ActionControl<'_>,
    ) -> ActionResult<i32> {
        ctl.check()?;
        loop {
            let mut run = false;
            match self.base.status {
                status::START => {
                    self.base.count = 0; // No changes made yet by this action
                    if self.base.check_start_break() {
                        self.base.status = status::BREAKSTARTHIT;
                        return Ok(-1);
                    }
                    self.base.count_tests += 1;
                    self.base.lcount = self.base.count;
                    run = true;
                }
                status::BREAKSTARTHIT | status::REPEAT => {
                    self.base.lcount = self.base.count;
                    run = true;
                }
                status::MID => run = true,
                status::END => return Ok(0), // Applied, do not repeat until reset
                _ => {}                      // status_actionbreak: we do not reapply
            }
            if run {
                let res = self.apply(data, env, ctl)?;
                if res < 0 {
                    self.base.status = status::MID;
                    return Ok(res);
                } else if self.base.lcount < self.base.count {
                    self.base.issue_warning(ctl);
                    self.base.count_apply += 1;
                    if self.base.check_action_break() {
                        self.base.status = status::ACTIONBREAK;
                        return Ok(-1);
                    }
                }
            }
            self.base.status = status::REPEAT;
            if !(self.base.lcount < self.base.count && self.base.flags & flags::RULE_REPEATAPPLY != 0) {
                break;
            }
        }
        if self.base.flags & (flags::RULE_ONCEPERFUNC | flags::RULE_ONEACTPERFUNC) != 0 {
            if self.base.count > 0 || self.base.flags & flags::RULE_ONCEPERFUNC != 0 {
                self.base.status = status::END;
            } else {
                self.base.status = status::START;
            }
        } else {
            self.base.status = status::START;
        }
        Ok(self.base.count)
    }

    /// A single attempt to apply the action (`Action::apply`): `0` for completion, `-1` for partial
    /// completion because of a break point.
    fn apply(
        &mut self,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ctl: &mut ActionControl<'_>,
    ) -> ActionResult<i32> {
        let Action { base, kind } = self;
        match kind {
            ActionKind::Leaf(leaf) => {
                base.count += leaf.apply(data, env)?;
                Ok(0)
            }
            ActionKind::Group(g) => apply_group(base, g, data, env, ctl),
            ActionKind::RestartGroup(r) => apply_restart(base, r, data, env, ctl),
            ActionKind::Pool(p) => apply_pool(base, p, data, env, ctl),
        }
    }

    /// Reset the action (and its members) for a new function (`Action::reset`).
    ///
    /// # Errors
    /// The failure of a member's reset.
    pub fn reset(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        self.base.status = status::START;
        self.base.flags &= !flags::RULE_WARNINGS_GIVEN;
        match &mut self.kind {
            ActionKind::Leaf(l) => l.reset(data, env)?,
            ActionKind::Group(g) => {
                for ac in &mut g.list {
                    ac.reset(data, env)?;
                }
            }
            ActionKind::RestartGroup(r) => {
                r.curstart = 0;
                for ac in &mut r.group.list {
                    ac.reset(data, env)?;
                }
            }
            ActionKind::Pool(p) => {
                for rl in &mut p.allrules {
                    rl.base_mut().flags &= !rule_type::WARNINGS_GIVEN;
                    rl.reset(data, env)?;
                }
            }
        }
        Ok(())
    }

    /// Reset all the counts to zero (`resetStats`).
    pub fn reset_stats(&mut self) {
        self.base.count_tests = 0;
        self.base.count_apply = 0;
        match &mut self.kind {
            ActionKind::Leaf(l) => l.reset_stats(),
            ActionKind::Group(g) => g.list.iter_mut().for_each(Action::reset_stats),
            ActionKind::RestartGroup(r) => r.group.list.iter_mut().for_each(Action::reset_stats),
            ActionKind::Pool(p) => {
                for rl in &mut p.allrules {
                    rl.base_mut().count_tests = 0;
                    rl.base_mut().count_apply = 0;
                    rl.reset_stats();
                }
            }
        }
    }

    /// Clear all break points set on this action and its members (`clearBreakPoints`).
    pub fn clear_break_points(&mut self) {
        match &mut self.kind {
            ActionKind::Group(g) => g.list.iter_mut().for_each(Action::clear_break_points),
            ActionKind::RestartGroup(r) => r.group.list.iter_mut().for_each(Action::clear_break_points),
            ActionKind::Pool(p) => p.allrules.iter_mut().for_each(|r| r.base_mut().clear_break_points()),
            ActionKind::Leaf(_) => {}
        }
        self.base.breakpoint = 0;
    }

    /// Enable debug printing on the action or rule called `nm` (`turnOnDebug`); `true` if found.
    pub fn turn_on_debug(&mut self, nm: &str) -> bool {
        self.set_debug(nm, true)
    }

    /// Disable debug printing on the action or rule called `nm` (`turnOffDebug`); `true` if found.
    pub fn turn_off_debug(&mut self, nm: &str) -> bool {
        self.set_debug(nm, false)
    }

    fn set_debug(&mut self, nm: &str, on: bool) -> bool {
        if nm == self.base.name {
            if on {
                self.base.flags |= flags::RULE_DEBUG;
            } else {
                self.base.flags &= !flags::RULE_DEBUG;
            }
            return true;
        }
        match &mut self.kind {
            ActionKind::Group(g) => g.list.iter_mut().any(|a| a.set_debug(nm, on)),
            ActionKind::RestartGroup(r) => r.group.list.iter_mut().any(|a| a.set_debug(nm, on)),
            ActionKind::Pool(p) => {
                for rl in &mut p.allrules {
                    if rl.base().name == nm {
                        if on {
                            rl.base_mut().flags |= rule_type::DEBUG;
                        } else {
                            rl.base_mut().flags &= !rule_type::DEBUG;
                        }
                        return true;
                    }
                }
                false
            }
            ActionKind::Leaf(_) => false,
        }
    }

    // ---- lookup by name ---------------------------------------------------------------------

    /// Index path from `self` to the sub-action named by `specify`, `None` if absent or ambiguous.
    fn action_path(&self, specify: &str) -> Option<Vec<usize>> {
        match &self.kind {
            ActionKind::Group(g) => self.group_action_path(&g.list, specify),
            ActionKind::RestartGroup(r) => self.group_action_path(&r.group.list, specify),
            _ => (self.base.name == specify).then(Vec::new),
        }
    }

    fn group_action_path(&self, list: &[Action], specify: &str) -> Option<Vec<usize>> {
        let (token, mut remain) = next_specifyterm(specify);
        if self.base.name == token {
            if remain.is_empty() {
                return Some(Vec::new());
            }
        } else {
            remain = specify; // Still have to match entire specify
        }
        let mut last = None;
        let mut matchcount = 0;
        for (i, ac) in list.iter().enumerate() {
            if let Some(mut p) = ac.action_path(remain) {
                p.insert(0, i);
                last = Some(p);
                matchcount += 1;
                if matchcount > 1 {
                    return None;
                }
            }
        }
        last
    }

    /// Index path to a rule: the member path of its pool and the rule's index in the pool.
    fn rule_path(&self, specify: &str) -> Option<(Vec<usize>, usize)> {
        match &self.kind {
            ActionKind::Group(g) => self.group_rule_path(&g.list, specify),
            ActionKind::RestartGroup(r) => self.group_rule_path(&r.group.list, specify),
            ActionKind::Pool(p) => {
                let (token, mut remain) = next_specifyterm(specify);
                if self.base.name == token {
                    if remain.is_empty() {
                        return None; // Match, but not a rule
                    }
                } else {
                    remain = specify;
                }
                let mut last = None;
                let mut matchcount = 0;
                for (i, rl) in p.allrules.iter().enumerate() {
                    if rl.base().name == remain {
                        last = Some(i);
                        matchcount += 1;
                        if matchcount > 1 {
                            return None;
                        }
                    }
                }
                last.map(|i| (Vec::new(), i))
            }
            ActionKind::Leaf(_) => None,
        }
    }

    fn group_rule_path(&self, list: &[Action], specify: &str) -> Option<(Vec<usize>, usize)> {
        let (token, mut remain) = next_specifyterm(specify);
        if self.base.name == token {
            if remain.is_empty() {
                return None;
            }
        } else {
            remain = specify;
        }
        let mut last = None;
        let mut matchcount = 0;
        for (i, ac) in list.iter().enumerate() {
            if let Some((mut p, r)) = ac.rule_path(remain) {
                p.insert(0, i);
                last = Some((p, r));
                matchcount += 1;
                if matchcount > 1 {
                    return None;
                }
            }
        }
        last
    }

    fn at(&self, path: &[usize]) -> &Action {
        let mut cur = self;
        for &i in path {
            cur = &cur.members().expect("path through a group")[i];
        }
        cur
    }

    fn at_mut(&mut self, path: &[usize]) -> &mut Action {
        let mut cur = self;
        for &i in path {
            cur = match &mut cur.kind {
                ActionKind::Group(g) => &mut g.list[i],
                ActionKind::RestartGroup(r) => &mut r.group.list[i],
                _ => unreachable!("path through a group"),
            };
        }
        cur
    }

    /// Retrieve a sub-action by its `:` separated name path (`getSubAction`); `None` if it does not
    /// exist or the name is ambiguous.
    pub fn get_sub_action(&self, specify: &str) -> Option<&Action> {
        self.action_path(specify).map(|p| self.at(&p))
    }

    /// Mutable form of [`get_sub_action`](Self::get_sub_action).
    pub fn get_sub_action_mut(&mut self, specify: &str) -> Option<&mut Action> {
        let p = self.action_path(specify)?;
        Some(self.at_mut(&p))
    }

    /// Retrieve a sub-rule by its name path (`getSubRule`).
    pub fn get_sub_rule(&self, specify: &str) -> Option<&dyn Rule> {
        let (p, i) = self.rule_path(specify)?;
        Some(&**self.at(&p).rules()?.get(i)?)
    }

    /// Mutable form of [`get_sub_rule`](Self::get_sub_rule).
    pub fn get_sub_rule_mut(&mut self, specify: &str) -> Option<&mut dyn Rule> {
        let (p, i) = self.rule_path(specify)?;
        match &mut self.at_mut(&p).kind {
            ActionKind::Pool(pool) => Some(&mut *pool.allrules[i]),
            _ => None,
        }
    }

    /// Place a break point of type `tp` on this action or a sub-action/rule (`setBreakPoint`).
    pub fn set_break_point(&mut self, tp: u32, specify: &str) -> bool {
        if let Some(ac) = self.get_sub_action_mut(specify) {
            ac.base.breakpoint |= tp;
            return true;
        }
        if let Some(rl) = self.get_sub_rule_mut(specify) {
            rl.base_mut().set_break(tp);
            return true;
        }
        false
    }

    /// Toggle the "applied" warning of this action or a sub-action/rule (`setWarning`).
    pub fn set_warning(&mut self, val: bool, specify: &str) -> bool {
        if let Some(ac) = self.get_sub_action_mut(specify) {
            if val {
                ac.base.turn_on_warnings();
            } else {
                ac.base.turn_off_warnings();
            }
            return true;
        }
        if let Some(rl) = self.get_sub_rule_mut(specify) {
            if val {
                rl.base_mut().turn_on_warnings();
            } else {
                rl.base_mut().turn_off_warnings();
            }
            return true;
        }
        false
    }

    /// Disable a rule within this action by its name path (`disableRule`).
    pub fn disable_rule(&mut self, specify: &str) -> bool {
        match self.get_sub_rule_mut(specify) {
            Some(rl) => {
                rl.base_mut().set_disable();
                true
            }
            None => false,
        }
    }

    /// Enable a rule within this action by its name path (`enableRule`).
    pub fn enable_rule(&mut self, specify: &str) -> bool {
        match self.get_sub_rule_mut(specify) {
            Some(rl) => {
                rl.base_mut().clear_disable();
                true
            }
            None => false,
        }
    }

    // ---- printing ---------------------------------------------------------------------------

    /// Print a description of this action for a console listing (`Action::print` and overrides).
    /// `num` is the index of this action; the next free index is returned.
    ///
    /// # Errors
    /// The writer failed.
    pub fn print(&self, s: &mut dyn fmt::Write, num: i32, depth: i32) -> Result<i32, fmt::Error> {
        let b = &self.base;
        write!(s, "{num:>4}")?;
        s.write_str(if b.flags & flags::RULE_REPEATAPPLY != 0 { " repeat " } else { "        " })?;
        s.write_char(if b.flags & flags::RULE_ONCEPERFUNC != 0 { '!' } else { ' ' })?;
        s.write_char(if b.breakpoint & (breakpoint::BREAK_START | breakpoint::TMPBREAK_START) != 0 { 'S' } else { ' ' })?;
        s.write_char(if b.breakpoint & (breakpoint::BREAK_ACTION | breakpoint::TMPBREAK_ACTION) != 0 { 'A' } else { ' ' })?;
        indent(s, depth * 5 + 2)?;
        s.write_str(&b.name)?;
        let mut num = num + 1;
        match &self.kind {
            ActionKind::Leaf(_) => {}
            ActionKind::Group(g) => num = self.print_members(s, &g.list, g.state, num, depth)?,
            ActionKind::RestartGroup(r) => num = self.print_members(s, &r.group.list, r.group.state, num, depth)?,
            ActionKind::Pool(p) => {
                writeln!(s)?;
                let depth = depth + 1;
                for rl in &p.allrules {
                    write!(s, "{num:>4}")?;
                    s.write_char(if rl.base().is_disabled() { 'D' } else { ' ' })?;
                    let bp = rl.base().break_point();
                    s.write_char(if bp & (breakpoint::BREAK_ACTION | breakpoint::TMPBREAK_ACTION) != 0 { 'A' } else { ' ' })?;
                    indent(s, depth * 5 + 2)?;
                    writeln!(s, "{}", rl.base().name)?;
                    num += 1;
                }
            }
        }
        Ok(num)
    }

    fn print_members(
        &self,
        s: &mut dyn fmt::Write,
        list: &[Action],
        state: usize,
        mut num: i32,
        depth: i32,
    ) -> Result<i32, fmt::Error> {
        writeln!(s)?;
        for (i, ac) in list.iter().enumerate() {
            num = ac.print(s, num, depth + 1)?;
            if state == i {
                s.write_str("  <-- ")?;
            }
            writeln!(s)?;
        }
        Ok(num)
    }

    /// Print the name and the next step to execute (`printState`). A pool in the middle of a pass
    /// prints the sequence number of its current op, which needs `data` and the spaces.
    ///
    /// # Errors
    /// The writer failed.
    pub fn print_state(&self, s: &mut dyn fmt::Write, data: &Funcdata, spaces: &AddrSpaceManager) -> fmt::Result {
        s.write_str(&self.base.name)?;
        match self.base.status {
            status::REPEAT | status::BREAKSTARTHIT | status::START => s.write_str(" start")?,
            status::MID => s.write_char(':')?,
            status::END => s.write_str(" end")?,
            _ => {}
        }
        if self.base.status == status::MID {
            match &self.kind {
                ActionKind::Group(g) => {
                    if let Some(sub) = g.list.get(g.state) {
                        sub.print_state(s, data, spaces)?;
                    }
                }
                ActionKind::RestartGroup(r) => {
                    if let Some(sub) = r.group.list.get(r.group.state) {
                        sub.print_state(s, data, spaces)?;
                    }
                }
                ActionKind::Pool(p) => {
                    if let Some(op) = p.op_state {
                        let sq: SeqNum = data.graph.ir.obank[op].seq_num();
                        write!(s, " {}", sq.display(spaces))?;
                    }
                }
                ActionKind::Leaf(_) => {}
            }
        }
        Ok(())
    }

    /// Dump the statistics of this action and its members (`printStatistics`).
    ///
    /// # Errors
    /// The writer failed.
    pub fn print_statistics(&self, s: &mut dyn fmt::Write) -> fmt::Result {
        match &self.kind {
            ActionKind::Leaf(l) => l.print_statistics(&self.base, s),
            kind => {
                writeln!(s, "{} Tested={} Applied={}", self.base.name, self.base.count_tests, self.base.count_apply)?;
                match kind {
                    ActionKind::Group(g) => g.list.iter().try_for_each(|a| a.print_statistics(s)),
                    ActionKind::RestartGroup(r) => r.group.list.iter().try_for_each(|a| a.print_statistics(s)),
                    ActionKind::Pool(p) => p.allrules.iter().try_for_each(|r| r.print_statistics(s)),
                    ActionKind::Leaf(_) => Ok(()),
                }
            }
        }
    }
}

/// `ActionGroup::apply`.
fn apply_group(
    base: &mut ActionBase,
    g: &mut GroupState,
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ctl: &mut ActionControl<'_>,
) -> ActionResult<i32> {
    if base.status != status::MID {
        g.state = 0; // Initialize the derived action
    }
    while g.state < g.list.len() {
        let res = g.list[g.state].perform(data, env, ctl)?;
        if res > 0 {
            // A change was made
            base.count += res;
            if base.check_action_break() {
                g.state += 1;
                return Ok(-1);
            }
        } else if res < 0 {
            return Ok(-1); // Partial completion of member equates to partial completion of group
        }
        g.state += 1;
    }
    Ok(0)
}

/// `ActionRestartGroup::apply`.
fn apply_restart(
    base: &mut ActionBase,
    r: &mut RestartState,
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ctl: &mut ActionControl<'_>,
) -> ActionResult<i32> {
    if r.curstart == -1 {
        return Ok(0); // Already completed
    }
    loop {
        let res = apply_group(base, &mut r.group, data, env, ctl)?;
        if res != 0 {
            return Ok(res);
        }
        if !data.has_restart_pending() {
            r.curstart = -1;
            return Ok(0);
        }
        if data.is_jumptable_recovery_on() {
            return Ok(0); // Don't restart within jumptable recovery
        }
        r.curstart += 1;
        if r.curstart > r.maxrestarts {
            data.warning_header("Exceeded maximum restarts with more pending");
            r.curstart = -1;
            return Ok(0);
        }
        data.clear(env)?; // Architecture::clearAnalysis
        data.clear_warnings(); // ... which also clears the analysis-generated `warning`/`warningheader` comments
        for ac in &mut r.group.list {
            ac.reset(data, env)?; // Reset everything but ourselves
        }
        base.status = status::START;
    }
}

/// `ActionPool::apply`.
fn apply_pool(
    base: &mut ActionBase,
    p: &mut PoolState,
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ctl: &mut ActionControl<'_>,
) -> ActionResult<i32> {
    if base.status != status::MID {
        p.op_state = data.graph.ir.obank.first_all(); // Initialize the derived action
        p.rule_index = 0;
    }
    while let Some(op) = p.op_state {
        if process_op(base, p, op, data, env, ctl)? != 0 {
            return Ok(-1);
        }
    }
    Ok(0)
}

/// `ActionPool::processOp`: apply the next possible rule to an op, advancing the cursor when done.
fn process_op(
    base: &mut ActionBase,
    p: &mut PoolState,
    op: OpId,
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ctl: &mut ActionControl<'_>,
) -> ActionResult<i32> {
    if data.graph.ir.obank[op].is_dead() {
        p.op_state = data.graph.ir.obank.next_all(op);
        data.op_dead_and_gone(op)?;
        p.rule_index = 0;
        return Ok(0);
    }
    let mut opc = data.graph.ir.obank[op].code();
    while p.rule_index < p.perop[opc.ordinal()].len() {
        let ri = p.perop[opc.ordinal()][p.rule_index];
        p.rule_index += 1;
        let rl = &mut p.allrules[ri];
        if rl.base().is_disabled() {
            continue;
        }
        ctl.check_rule()?;
        rl.base_mut().count_tests += 1;
        let res = rl.apply_op(op, data, env)?;
        if res > 0 {
            rl.base_mut().count_apply += 1;
            base.count += res;
            rl.base_mut().issue_warning(ctl);
            if rl.base_mut().check_action_break() {
                return Ok(-1);
            }
            if data.graph.ir.obank[op].is_dead() {
                break;
            }
            let now = data.graph.ir.obank[op].code();
            if opc != now {
                // The set of rules to apply to this op has changed
                opc = now;
                p.rule_index = 0;
            }
        }
    }
    p.op_state = data.graph.ir.obank.next_all(op);
    p.rule_index = 0;
    Ok(0)
}

/// Run `action` on one function, turning a panic into [`ActionError::Panicked`].
///
/// A panic inside a rule must not take the whole process down (roadmap risk 8); the function being
/// decompiled is in an unknown state afterwards and should be discarded.
///
/// # Errors
/// As [`Action::perform`], or [`ActionError::Panicked`].
pub fn perform_guarded(
    action: &mut Action,
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ctl: &mut ActionControl<'_>,
) -> ActionResult<i32> {
    let run = std::panic::AssertUnwindSafe(|| action.perform(data, env, ctl));
    match std::panic::catch_unwind(run) {
        Ok(r) => r,
        Err(payload) => {
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            Err(ActionError::Panicked(msg))
        }
    }
}
