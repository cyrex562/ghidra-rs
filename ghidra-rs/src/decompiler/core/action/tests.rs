//! Tests of the action framework. The leaves and rules here exist only to observe the framework
//! (order, repetition, restarts, dispatch, break points, cancellation); the real actions are D18-D21.
//! The expectations come from `action.cc`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use slotmap::SlotMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{FuncId, Scope, ScopeId};
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
use crate::decompiler::core::fspec::tests::toy::a;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, OpId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::*;

// ---- fixtures -----------------------------------------------------------------------------------

fn funcid() -> FuncId {
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    m.insert(())
}

struct Fx<'a> {
    w: World<'a>,
    fd: Funcdata,
    bl: BlockId,
}

fn fx(toy: &crate::decompiler::core::fspec::tests::toy::Toy) -> Fx<'_> {
    let mut w = World::new(toy);
    let glb: ScopeId = w.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let entry = a(w.arch.default_code_space(), 0x1000);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, entry, None, 0x40, &mut w.env()).unwrap();
    let g = fd.graph.bblocks();
    let bl = fd.graph.blocks.new_block_basic(g).unwrap();
    let (s, e) = (a(w.arch.default_code_space(), 0x1000), a(w.arch.default_code_space(), 0x1fff));
    fd.graph.blocks.set_initial_range(bl, s, e).unwrap();
    Fx { w, fd, bl }
}

impl Fx<'_> {
    /// A live op with no inputs at code offset `off`.
    fn op(&mut self, off: u64, opc: OpCode) -> OpId {
        let at = a(self.w.arch.default_code_space(), off);
        let op = self.fd.new_op(0, at);
        self.fd.op_set_opcode(op, opc);
        self.fd.op_insert_end(op, self.bl).unwrap();
        op
    }
}

/// The offset of an op's address, the label the tests log.
fn off_of(data: &Funcdata, op: OpId) -> u64 {
    data.graph.ir.obank[op].seq_num().addr().offset
}

/// A leaf that logs its calls and makes a scripted number of changes per call.
struct Probe {
    tx: Sender<String>,
    tag: &'static str,
    changes: Vec<i32>,
    calls: usize,
    hook: Option<fn(&mut Funcdata)>,
}

impl ActionLeaf for Probe {
    fn apply(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        self.tx.send(self.tag.to_string()).unwrap();
        if let Some(h) = self.hook {
            h(data);
        }
        let n = self.changes.get(self.calls).copied().unwrap_or(0);
        self.calls += 1;
        Ok(n)
    }

    fn reset(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        self.tx.send(format!("reset:{}", self.tag)).unwrap();
        self.calls = 0;
        Ok(())
    }
}

fn probe(tx: &Sender<String>, tag: &'static str, changes: &[i32]) -> Action {
    Action::leaf(
        0,
        tag,
        "g",
        Box::new(Probe { tx: tx.clone(), tag, changes: changes.to_vec(), calls: 0, hook: None }),
    )
}

fn probe_hook(tx: &Sender<String>, tag: &'static str, changes: &[i32], hook: fn(&mut Funcdata)) -> Action {
    Action::leaf(
        0,
        tag,
        "g",
        Box::new(Probe { tx: tx.clone(), tag, changes: changes.to_vec(), calls: 0, hook: Some(hook) }),
    )
}

/// What a test rule does at an op; returns the rule's result.
type RuleHook = fn(OpId, &mut Funcdata, &mut FuncEnvMut<'_, '_>) -> i32;

struct TestRule {
    base: RuleBase,
    ops: Vec<OpCode>,
    tx: Sender<String>,
    hook: Option<RuleHook>,
}

impl Rule for TestRule {
    fn base(&self) -> &RuleBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut RuleBase {
        &mut self.base
    }

    fn op_list(&self) -> Vec<OpCode> {
        if self.ops.is_empty() {
            (0..OpCode::CpuiMax.ordinal()).filter_map(OpCode::from_ordinal).collect()
        } else {
            self.ops.clone()
        }
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        self.tx.send(format!("{}@{:x}", self.base.name(), off_of(data, op))).unwrap();
        Ok(self.hook.map_or(0, |h| h(op, data, env)))
    }
}

fn rule(tx: &Sender<String>, name: &str, ops: &[OpCode], hook: Option<RuleHook>) -> Box<dyn Rule> {
    Box::new(TestRule { base: RuleBase::new("g", 0, name), ops: ops.to_vec(), tx: tx.clone(), hook })
}

fn drain(rx: &Receiver<String>) -> Vec<String> {
    rx.try_iter().collect()
}

fn run(ac: &mut Action, fx: &mut Fx<'_>) -> ActionResult<i32> {
    let mut ctl = ActionControl::new();
    ac.perform(&mut fx.fd, &mut fx.w.env(), &mut ctl)
}

fn group_of(flags: u32, name: &str, members: Vec<Action>) -> Action {
    let mut g = Action::group(flags, name);
    for m in members {
        g.add_action(m).unwrap();
    }
    g
}

// ---- groups -------------------------------------------------------------------------------------

#[test]
fn group_applies_members_in_order_and_sums_changes() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(0, "grp", vec![probe(&tx, "A", &[1]), probe(&tx, "B", &[]), probe(&tx, "C", &[2])]);
    assert_eq!(run(&mut g, &mut f).unwrap(), 3);
    assert_eq!(drain(&rx), ["A", "B", "C"]);
    assert_eq!(g.num_tests(), 1);
    assert_eq!(g.num_apply(), 1);
    assert_eq!(g.status(), status::START);
    // member statistics: B made no change
    assert_eq!(g.members().unwrap()[1].num_apply(), 0);
    assert_eq!(g.members().unwrap()[2].num_apply(), 1);
}

#[test]
fn repeat_apply_runs_until_no_change() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(flags::RULE_REPEATAPPLY, "grp", vec![probe(&tx, "A", &[1, 1, 1])]);
    assert_eq!(run(&mut g, &mut f).unwrap(), 3);
    assert_eq!(drain(&rx).len(), 4); // three changing passes and the one that settles
    assert_eq!(g.num_tests(), 1); // tests count performs, not repeats
    assert_eq!(g.num_apply(), 1 + 1 + 1); // every repeat that changed something counts
}

#[test]
fn once_per_function_does_not_repeat_until_reset() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(flags::RULE_ONCEPERFUNC, "grp", vec![probe(&tx, "A", &[1, 1])]);
    assert_eq!(run(&mut g, &mut f).unwrap(), 1);
    assert_eq!(g.status(), status::END);
    assert_eq!(run(&mut g, &mut f).unwrap(), 0);
    assert_eq!(drain(&rx), ["A"]);
    g.reset(&mut f.fd, &mut f.w.env()).unwrap();
    assert_eq!(g.status(), status::START);
    assert_eq!(drain(&rx), ["reset:A"]);
}

#[test]
fn one_act_per_function_only_ends_after_a_change() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, _rx) = channel();
    let mut g = group_of(flags::RULE_ONEACTPERFUNC, "grp", vec![probe(&tx, "A", &[0, 1])]);
    assert_eq!(run(&mut g, &mut f).unwrap(), 0);
    assert_eq!(g.status(), status::START); // nothing changed: may try again
    assert_eq!(run(&mut g, &mut f).unwrap(), 1);
    assert_eq!(g.status(), status::END);
}

// ---- restart groups -----------------------------------------------------------------------------

fn request_restart(data: &mut Funcdata) {
    data.set_restart_pending(true);
}

#[test]
fn restart_group_clears_resets_and_reruns_once() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = Action::restart_group(0, "rg", 1);
    // the first call asks for a restart, later calls do not
    g.add_action(Action::leaf(
        0,
        "R",
        "g",
        Box::new(RestartOnce { tx: tx.clone(), calls: 0 }),
    ))
    .unwrap();
    g.add_action(probe(&tx, "B", &[])).unwrap();
    assert_eq!(run(&mut g, &mut f).unwrap(), 0);
    assert_eq!(drain(&rx), ["R", "B", "reset:R", "reset:B", "R", "B"]);
    assert!(!f.fd.has_restart_pending());
    // completed: a further apply does nothing until reset
    assert_eq!(run(&mut g, &mut f).unwrap(), 0);
    assert!(drain(&rx).is_empty());
}

struct RestartOnce {
    tx: Sender<String>,
    calls: usize,
}

impl ActionLeaf for RestartOnce {
    fn apply(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        self.tx.send("R".into()).unwrap();
        if self.calls == 0 {
            data.set_restart_pending(true);
        }
        self.calls += 1;
        Ok(0)
    }

    fn reset(&mut self, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        self.tx.send("reset:R".into()).unwrap();
        Ok(())
    }
}

/// A leaf that warns, and asks for a restart on its first call only.
struct WarnThenRestart {
    calls: usize,
}

impl ActionLeaf for WarnThenRestart {
    fn apply(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        data.warning_header(&format!("pass {}", self.calls));
        if self.calls == 0 {
            data.set_restart_pending(true);
        }
        self.calls += 1;
        Ok(0)
    }
}

#[test]
fn restart_group_forgets_the_warnings_of_the_analysis_it_restarts() {
    // `Architecture::clearAnalysis` clears the `warning` and `warningheader` comments, so only the
    // warnings of the analysis that completes are printed
    let t = toy();
    let mut f = fx(&t);
    let mut g = Action::restart_group(0, "rg", 1);
    g.add_action(Action::leaf(0, "W", "g", Box::new(WarnThenRestart { calls: 0 }))).unwrap();
    assert_eq!(run(&mut g, &mut f).unwrap(), 0);
    let texts: Vec<&str> = f.fd.warnings().iter().map(|w| w.text.as_str()).collect();
    assert_eq!(texts, ["WARNING: pass 1"]);
}

#[test]
fn restart_group_gives_up_after_max_restarts_with_a_warning() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = Action::restart_group(0, "rg", 1);
    g.add_action(probe_hook(&tx, "R", &[], request_restart)).unwrap();
    assert_eq!(run(&mut g, &mut f).unwrap(), 0);
    // initial pass + the one allowed restart; the second request exceeds the maximum
    assert_eq!(drain(&rx).iter().filter(|s| *s == "R").count(), 2);
    assert!(f.fd.warnings().iter().any(|w| w.text.contains("Exceeded maximum restarts with more pending")));
}

#[test]
fn restart_group_without_pending_request_runs_once() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = Action::restart_group(0, "rg", 3);
    g.add_action(probe(&tx, "A", &[])).unwrap();
    run(&mut g, &mut f).unwrap();
    assert_eq!(drain(&rx), ["A"]);
}

// ---- pools --------------------------------------------------------------------------------------

fn pool_of(flags: u32, name: &str, rules: Vec<Box<dyn Rule>>) -> Action {
    let mut p = Action::pool(flags, name);
    for r in rules {
        p.add_rule(r).unwrap();
    }
    p
}

#[test]
fn pool_dispatches_rules_by_opcode_in_registration_order() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    f.op(0x1004, OpCode::CpuiIntAdd);
    f.op(0x1008, OpCode::CpuiCopy);
    let (tx, rx) = channel();
    let mut p = pool_of(
        0,
        "pool",
        vec![
            rule(&tx, "onadd", &[OpCode::CpuiIntAdd], None),
            rule(&tx, "all", &[], None),
            rule(&tx, "oncopy", &[OpCode::CpuiCopy], None),
        ],
    );
    assert_eq!(run(&mut p, &mut f).unwrap(), 0);
    assert_eq!(
        drain(&rx),
        ["all@1000", "oncopy@1000", "onadd@1004", "all@1004", "all@1008", "oncopy@1008"]
    );
    let rules = p.rules().unwrap();
    assert_eq!((rules[0].base().num_tests(), rules[1].base().num_tests(), rules[2].base().num_tests()), (1, 3, 2));
}

fn kill_this_and_next(op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> i32 {
    // kill the op under the cursor and the one after it
    let next = data.graph.ir.obank.next_all(op).unwrap();
    data.op_destroy(&env.view(), op).unwrap();
    data.op_destroy(&env.view(), next).unwrap();
    1
}

#[test]
fn pool_survives_ops_deleted_while_iterating() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    f.op(0x1004, OpCode::CpuiCopy);
    f.op(0x1008, OpCode::CpuiCopy);
    f.op(0x100c, OpCode::CpuiIntAdd);
    let (tx, rx) = channel();
    let mut p = pool_of(
        0,
        "pool",
        vec![rule(&tx, "kill", &[OpCode::CpuiCopy], Some(kill_this_and_next)), rule(&tx, "all", &[], None)],
    );
    // 1000 is killed (the rest of its rules are skipped), 1004 is dead when met and is
    // discarded, 1008 is visited and kills 100c, which is then discarded as well.
    assert_eq!(run(&mut p, &mut f).unwrap(), 2);
    assert_eq!(drain(&rx), ["kill@1000", "kill@1008"]);
    // the op that was dead-and-gone has left the bank, the ones killed under the cursor linger
    let live: Vec<u64> = f.fd.graph.ir.obank.iter_all().map(|o| off_of(&f.fd, o)).collect();
    assert_eq!(live, [0x1000, 0x1008]);
    assert_eq!(f.fd.graph.ir.obank.num_alive(), 0);
}

fn spawn_later_op(op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> i32 {
    let at = a(env.arch.default_code_space(), 0x2000);
    let new = data.new_op(0, at);
    data.op_set_opcode(new, OpCode::CpuiIntAdd);
    let bl = data.graph.ir.obank[op].parent().unwrap();
    data.op_insert_end(new, bl).unwrap();
    1
}

#[test]
fn pool_visits_ops_created_ahead_of_the_cursor_in_the_same_pass() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    let (tx, rx) = channel();
    let mut p = pool_of(
        0,
        "pool",
        vec![rule(&tx, "spawn", &[OpCode::CpuiCopy], Some(spawn_later_op)), rule(&tx, "add", &[OpCode::CpuiIntAdd], None)],
    );
    assert_eq!(run(&mut p, &mut f).unwrap(), 1);
    assert_eq!(drain(&rx), ["spawn@1000", "add@2000"]);
}

fn negate_it(op: OpId, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> i32 {
    data.op_set_opcode(op, OpCode::CpuiIntNegate);
    1
}

#[test]
fn pool_rescans_the_rules_when_a_rule_changes_the_opcode() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    let (tx, rx) = channel();
    let mut p = pool_of(
        0,
        "pool",
        vec![
            rule(&tx, "neg", &[OpCode::CpuiCopy], Some(negate_it)),
            rule(&tx, "afterwards", &[OpCode::CpuiIntNegate], None),
            rule(&tx, "copyonly", &[OpCode::CpuiCopy], None),
        ],
    );
    assert_eq!(run(&mut p, &mut f).unwrap(), 1);
    // `copyonly` no longer applies once the op is a negate; `afterwards` does
    assert_eq!(drain(&rx), ["neg@1000", "afterwards@1000"]);
}

#[test]
fn pool_repeat_apply_runs_passes_until_quiet() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    let (tx, rx) = channel();
    let mut p = pool_of(flags::RULE_REPEATAPPLY, "pool", vec![rule(&tx, "neg", &[OpCode::CpuiCopy], Some(negate_it))]);
    assert_eq!(run(&mut p, &mut f).unwrap(), 1);
    assert_eq!(drain(&rx).len(), 1); // the op is no longer a copy on the second pass
}

#[test]
fn disabled_rule_is_skipped_and_can_be_reenabled_by_path() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    let (tx, rx) = channel();
    let mut g = group_of(0, "top", vec![pool_of(0, "pool", vec![rule(&tx, "r1", &[], None), rule(&tx, "r2", &[], None)])]);
    assert!(g.disable_rule("top:pool:r1"));
    run(&mut g, &mut f).unwrap();
    assert_eq!(drain(&rx), ["r2@1000"]);
    assert!(g.enable_rule("pool:r1"));
    assert!(!g.disable_rule("nosuchrule"));
    run(&mut g, &mut f).unwrap();
    assert_eq!(drain(&rx), ["r1@1000", "r2@1000"]);
}

// ---- break points, status ---------------------------------------------------------------------

#[test]
fn start_break_point_stops_before_the_action_and_resumes() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(0, "grp", vec![probe(&tx, "A", &[1]), probe(&tx, "B", &[1, 1, 1])]);
    assert!(g.set_break_point(breakpoint::TMPBREAK_START, "grp:B"));
    assert_eq!(run(&mut g, &mut f).unwrap(), -1);
    assert_eq!(drain(&rx), ["A"]);
    assert_eq!(g.status(), status::MID);
    assert_eq!(g.get_sub_action("B").unwrap().status(), status::BREAKSTARTHIT);
    // the temporary break point was consumed: continue to the end
    assert_eq!(run(&mut g, &mut f).unwrap(), 2);
    assert_eq!(drain(&rx), ["B"]);
    // a permanent start break fires every time
    assert!(g.set_break_point(breakpoint::BREAK_START, "B"));
    assert_eq!(run(&mut g, &mut f).unwrap(), -1);
    assert_eq!(run(&mut g, &mut f).unwrap(), 1);
    assert_eq!(run(&mut g, &mut f).unwrap(), -1);
    g.clear_break_points();
    assert_eq!(g.get_sub_action("B").unwrap().base().breakpoints(), 0);
}

#[test]
fn action_break_point_fires_after_a_change_and_continues_with_the_count() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(0, "grp", vec![probe(&tx, "A", &[2]), probe(&tx, "B", &[3])]);
    assert!(g.set_break_point(breakpoint::TMPBREAK_ACTION, "A"));
    assert_eq!(run(&mut g, &mut f).unwrap(), -1);
    assert_eq!(g.get_sub_action("A").unwrap().status(), status::ACTIONBREAK);
    assert_eq!(drain(&rx), ["A"]);
    // the break was in A, so the group itself had not applied B yet; continue
    assert_eq!(run(&mut g, &mut f).unwrap(), 5);
    assert_eq!(drain(&rx), ["B"]);
}

#[test]
fn group_action_break_point_resumes_after_the_member_that_changed() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(0, "grp", vec![probe(&tx, "A", &[1]), probe(&tx, "B", &[1])]);
    assert!(g.set_break_point(breakpoint::TMPBREAK_ACTION, "grp"));
    assert_eq!(run(&mut g, &mut f).unwrap(), -1);
    assert_eq!(drain(&rx), ["A"]);
    assert_eq!(run(&mut g, &mut f).unwrap(), 2);
    assert_eq!(drain(&rx), ["B"]); // A is not reapplied
}

fn change_always(_op: OpId, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> i32 {
    1
}

#[test]
fn rule_break_point_interrupts_the_pool_pass_and_resumes_at_the_same_op() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    f.op(0x1004, OpCode::CpuiCopy);
    let (tx, rx) = channel();
    let mut p = pool_of(0, "pool", vec![rule(&tx, "r", &[OpCode::CpuiCopy], Some(change_always)), rule(&tx, "s", &[OpCode::CpuiCopy], None)]);
    assert!(p.set_break_point(breakpoint::TMPBREAK_ACTION, "r"));
    assert_eq!(run(&mut p, &mut f).unwrap(), -1);
    assert_eq!(p.status(), status::MID);
    assert_eq!(drain(&rx), ["r@1000"]);
    assert_eq!(run(&mut p, &mut f).unwrap(), 2);
    // resumes with the next rule on the same op, then the second op
    assert_eq!(drain(&rx), ["s@1000", "r@1004", "s@1004"]);
}

#[test]
fn print_state_and_listing_reflect_the_tree() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, _rx) = channel();
    let mut g = group_of(
        flags::RULE_REPEATAPPLY,
        "top",
        vec![probe(&tx, "A", &[]), pool_of(0, "pool", vec![rule(&tx, "r1", &[], None)])],
    );
    g.set_break_point(breakpoint::BREAK_START, "A");
    let mut s = String::new();
    let next = g.print(&mut s, 0, 0).unwrap();
    assert_eq!(next, 4, "{s}");
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 5, "{s:?}"); // the pool ends its own last line and the group adds a newline
    // number, " repeat " or 8 blanks, the three marks (once, start, action), depth*5+2 blanks, the name
    assert_eq!(lines[0], format!("{:>4} repeat {}{}top", 0, "   ", " ".repeat(2)));
    assert_eq!(lines[1], format!("{:>4}{}{}{}A", 1, " ".repeat(8), " S ", " ".repeat(7)));
    assert_eq!(lines[2], format!("{:>4}{}{}{}pool", 2, " ".repeat(8), "   ", " ".repeat(7)));
    // a rule: number, disabled mark, action-break mark, depth*5+2 blanks
    assert_eq!(lines[3], format!("{:>4}{}{}r1", 3, "  ", " ".repeat(12)));
    assert_eq!(lines[4], "");
    let mut st = String::new();
    g.print_state(&mut st, &f.fd, f.w.arch.spaces()).unwrap();
    assert_eq!(st, "top start");
    // stop in the middle: the leaf's start break
    assert_eq!(run(&mut g, &mut f).unwrap(), -1);
    let mut st = String::new();
    g.print_state(&mut st, &f.fd, f.w.arch.spaces()).unwrap();
    assert_eq!(st, "top:A start");
}

// ---- statistics -------------------------------------------------------------------------------

#[test]
fn statistics_count_tests_and_applications_and_reset() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    f.op(0x1004, OpCode::CpuiCopy);
    let (tx, _rx) = channel();
    let mut g = group_of(
        0,
        "top",
        vec![probe(&tx, "A", &[1]), pool_of(0, "pool", vec![rule(&tx, "r", &[OpCode::CpuiCopy], Some(change_always))])],
    );
    run(&mut g, &mut f).unwrap();
    let mut s = String::new();
    g.print_statistics(&mut s).unwrap();
    assert_eq!(s, "top Tested=1 Applied=1\nA Tested=1 Applied=1\npool Tested=1 Applied=1\nr Tested=2 Applied=2\n");
    g.reset_stats();
    let mut s = String::new();
    g.print_statistics(&mut s).unwrap();
    assert_eq!(s, "top Tested=0 Applied=0\nA Tested=0 Applied=0\npool Tested=0 Applied=0\nr Tested=0 Applied=0\n");
}

#[test]
fn warnings_are_issued_once_per_function() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    f.op(0x1004, OpCode::CpuiCopy);
    let (tx, _rx) = channel();
    let mut g = group_of(
        0,
        "top",
        vec![probe(&tx, "A", &[1, 1]), pool_of(0, "pool", vec![rule(&tx, "r", &[OpCode::CpuiCopy], Some(change_always))])],
    );
    assert!(g.set_warning(true, "A"));
    assert!(g.set_warning(true, "r"));
    let mut ctl = ActionControl::new();
    g.perform(&mut f.fd, &mut f.w.env(), &mut ctl).unwrap();
    g.perform(&mut f.fd, &mut f.w.env(), &mut ctl).unwrap();
    assert_eq!(ctl.messages, ["Applied action A", "Applied rule r"]);
    g.reset(&mut f.fd, &mut f.w.env()).unwrap();
    g.perform(&mut f.fd, &mut f.w.env(), &mut ctl).unwrap();
    assert_eq!(ctl.messages.len(), 4);
    assert!(g.set_warning(false, "A"));
    assert!(!g.set_warning(true, "nonesuch"));
}

#[test]
fn debug_flag_toggles_by_name() {
    let t = toy();
    let (tx, _rx) = channel();
    let mut g = group_of(0, "top", vec![probe(&tx, "A", &[]), pool_of(0, "pool", vec![rule(&tx, "r", &[], None)])]);
    assert!(g.turn_on_debug("A"));
    assert_ne!(g.get_sub_action("A").unwrap().base().flags() & flags::RULE_DEBUG, 0);
    assert!(g.turn_off_debug("A"));
    assert_eq!(g.get_sub_action("A").unwrap().base().flags() & flags::RULE_DEBUG, 0);
    assert!(g.turn_on_debug("r"));
    assert_ne!(g.get_sub_rule("r").unwrap().base().flags() & rule_type::DEBUG, 0);
    assert!(!g.turn_on_debug("zzz"));
    let _ = t;
}

// ---- lookup by name ---------------------------------------------------------------------------

#[test]
fn sub_action_and_sub_rule_lookup_follows_the_colon_path_and_rejects_ambiguity() {
    let (tx, _rx) = channel();
    let inner = group_of(0, "inner", vec![probe(&tx, "dup", &[]), probe(&tx, "uniq", &[])]);
    let mut top = group_of(
        0,
        "top",
        vec![inner, probe(&tx, "dup", &[]), pool_of(0, "pool", vec![rule(&tx, "r", &[], None), rule(&tx, "same", &[], None)])],
    );
    top.add_action(pool_of(0, "pool2", vec![rule(&tx, "same", &[], None)])).unwrap();
    assert_eq!(top.get_sub_action("top").unwrap().name(), "top");
    assert_eq!(top.get_sub_action("top:inner:uniq").unwrap().name(), "uniq");
    assert_eq!(top.get_sub_action("uniq").unwrap().name(), "uniq");
    assert_eq!(top.get_sub_action("inner:dup").unwrap().name(), "dup");
    assert!(top.get_sub_action("dup").is_none(), "two matches are ambiguous");
    assert!(top.get_sub_action("top:nothing").is_none());
    assert_eq!(top.get_sub_rule("pool:r").unwrap().base().name(), "r");
    assert!(top.get_sub_rule("same").is_none(), "two pools hold a rule of that name");
    assert_eq!(top.get_sub_rule("pool:same").unwrap().base().name(), "same");
    assert!(top.get_sub_rule("pool").is_none(), "a pool is not a rule");
    assert!(top.get_sub_rule("uniq").is_none());
    assert!(top.get_sub_rule_mut("r").is_some());
}

// ---- cancellation -----------------------------------------------------------------------------

#[test]
fn raised_flag_cancels_before_anything_runs() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(0, "grp", vec![probe(&tx, "A", &[1])]);
    let flag = AtomicBool::new(true);
    let mut ctl = ActionControl::with_cancel(&flag);
    assert!(matches!(g.perform(&mut f.fd, &mut f.w.env(), &mut ctl), Err(ActionError::Cancelled)));
    assert!(drain(&rx).is_empty());
}

#[test]
fn a_passed_deadline_cancels_before_anything_runs() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(0, "grp", vec![probe(&tx, "A", &[1])]);
    let mut ctl = ActionControl::with_deadline(std::time::Instant::now());
    assert!(matches!(g.perform(&mut f.fd, &mut f.w.env(), &mut ctl), Err(ActionError::Cancelled)));
    assert!(drain(&rx).is_empty());
}

#[test]
fn a_deadline_in_the_future_lets_the_run_finish() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let mut g = group_of(0, "grp", vec![probe(&tx, "A", &[])]);
    let mut ctl = ActionControl::with_deadline(std::time::Instant::now() + std::time::Duration::from_secs(3600));
    assert!(g.perform(&mut f.fd, &mut f.w.env(), &mut ctl).is_ok());
    assert_eq!(drain(&rx), ["A"]);
}

#[test]
fn the_rule_check_reads_the_clock_only_every_so_many_calls_but_the_flag_every_time() {
    // A rule pool asks before every rule application; the deadline is looked at on every 1024th ask, so a passed
    // deadline cancels within 1024 rule applications, while `check` (one per action) looks every time.
    let ctl = ActionControl::with_deadline(std::time::Instant::now());
    assert!(matches!(ctl.check(), Err(ActionError::Cancelled)));
    let asks_until_cancelled = (1..=4096).find(|_| ctl.check_rule().is_err()).expect("a passed deadline cancels");
    assert_eq!(asks_until_cancelled, 1024);
    let flag = AtomicBool::new(true);
    assert!(matches!(ActionControl::with_cancel(&flag).check_rule(), Err(ActionError::Cancelled)));
    let later = ActionControl::with_deadline(std::time::Instant::now() + std::time::Duration::from_secs(3600));
    assert!((0..5000).all(|_| later.check_rule().is_ok()));
}

#[test]
fn the_work_limit_cancels_after_that_many_checks_whatever_the_clock_says() {
    // `check` and `check_rule` each count one unit of work; the run is cancelled by the check after the limit-th, with
    // no deadline set, and an unlimited control never cancels.
    let mut ctl = ActionControl::new();
    ctl.work_limit = Some(10);
    assert!((0..5).all(|_| ctl.check().is_ok()));
    assert!((0..5).all(|_| ctl.check_rule().is_ok()));
    assert!(matches!(ctl.check_rule(), Err(ActionError::Cancelled)));
    assert!(matches!(ctl.check(), Err(ActionError::Cancelled)));
    let unlimited = ActionControl::new();
    assert!((0..5000).all(|_| unlimited.check().is_ok() && unlimited.check_rule().is_ok()));
}

#[test]
fn a_cancel_check_answered_by_another_thread_stops_the_run_between_member_actions() {
    // 100 member actions of 20 ms each would take two seconds; another thread cancels after 50 ms. The run stops at the
    // next check, with far fewer members done, as a monitor cancelled mid-decompile must stop it.
    struct Slow(Arc<std::sync::atomic::AtomicUsize>);
    impl ActionLeaf for Slow {
        fn apply(&mut self, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
            std::thread::sleep(std::time::Duration::from_millis(20));
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        }
    }
    let t = toy();
    let mut f = fx(&t);
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let members = (0..100).map(|i| Action::leaf(0, &format!("slow{i}"), "g", Box::new(Slow(done.clone())))).collect();
    let mut g = group_of(0, "grp", members);
    let raised = Arc::new(AtomicBool::new(false));
    let canceller = {
        let raised = raised.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            raised.store(true, Ordering::Relaxed);
        })
    };
    let asked = || raised.load(Ordering::Relaxed);
    let mut ctl = ActionControl::new();
    ctl.cancel_check = Some(&asked);
    let started = std::time::Instant::now();
    assert!(matches!(g.perform(&mut f.fd, &mut f.w.env(), &mut ctl), Err(ActionError::Cancelled)));
    canceller.join().unwrap();
    assert!(started.elapsed() < std::time::Duration::from_millis(1000), "took {:?}", started.elapsed());
    let n = done.load(Ordering::Relaxed);
    assert!((1..50).contains(&n), "{n} members ran");
}

struct Canceller {
    flag: Arc<AtomicBool>,
}

impl ActionLeaf for Canceller {
    fn apply(&mut self, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        self.flag.store(true, Ordering::Relaxed);
        Ok(0)
    }
}

#[test]
fn cancellation_between_member_actions() {
    let t = toy();
    let mut f = fx(&t);
    let (tx, rx) = channel();
    let flag = Arc::new(AtomicBool::new(false));
    let mut g = group_of(
        0,
        "grp",
        vec![probe(&tx, "A", &[]), Action::leaf(0, "stop", "g", Box::new(Canceller { flag: flag.clone() })), probe(&tx, "C", &[])],
    );
    let mut ctl = ActionControl::with_cancel(&flag);
    assert!(matches!(g.perform(&mut f.fd, &mut f.w.env(), &mut ctl), Err(ActionError::Cancelled)));
    assert_eq!(drain(&rx), ["A"]);
}

#[test]
fn cancellation_between_rule_applications_of_a_pool() {
    let t = toy();
    let mut f = fx(&t);
    f.op(0x1000, OpCode::CpuiCopy);
    f.op(0x1004, OpCode::CpuiCopy);
    let (tx, rx) = channel();
    let flag = Arc::new(AtomicBool::new(false));
    static RAISE: AtomicBool = AtomicBool::new(false);
    fn raise(_o: OpId, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> i32 {
        RAISE.store(true, Ordering::Relaxed);
        0
    }
    let _ = &flag;
    let mut p = pool_of(0, "pool", vec![rule(&tx, "r", &[OpCode::CpuiCopy], Some(raise))]);
    let mut ctl = ActionControl::with_cancel(&RAISE);
    assert!(matches!(p.perform(&mut f.fd, &mut f.w.env(), &mut ctl), Err(ActionError::Cancelled)));
    assert_eq!(drain(&rx), ["r@1000"]); // the second op never got its turn
}

#[test]
fn guarded_run_reports_a_panic() {
    struct Boom;
    impl ActionLeaf for Boom {
        fn apply(&mut self, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
            panic!("rule exploded");
        }
    }
    let t = toy();
    let mut f = fx(&t);
    let mut ac = Action::leaf(0, "boom", "g", Box::new(Boom));
    let mut ctl = ActionControl::new();
    match perform_guarded(&mut ac, &mut f.fd, &mut f.w.env(), &mut ctl) {
        Err(ActionError::Panicked(m)) => assert!(m.contains("rule exploded")),
        other => panic!("expected a panic report, got {other:?}"),
    }
}

#[test]
fn errors_from_leaves_propagate() {
    struct Bad;
    impl ActionLeaf for Bad {
        fn apply(&mut self, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
            Err(CoreError::low("bad"))
        }
    }
    let t = toy();
    let mut f = fx(&t);
    let mut g = group_of(0, "g", vec![Action::leaf(0, "bad", "g", Box::new(Bad))]);
    assert!(matches!(run(&mut g, &mut f), Err(ActionError::Core(_))));
}

#[test]
fn structure_errors_are_reported() {
    let (tx, _rx) = channel();
    let mut leaf = probe(&tx, "A", &[]);
    assert!(leaf.add_action(probe(&tx, "B", &[])).is_err());
    assert!(leaf.add_rule(rule(&tx, "r", &[], None)).is_err());
    let mut g = Action::group(0, "g");
    assert!(g.add_rule(rule(&tx, "r", &[], None)).is_err());
}

// ---- the database -----------------------------------------------------------------------------

/// A leaf the registry tests use for every class: the framework only needs its name and group.
struct Nop;

impl ActionLeaf for Nop {
    fn apply(&mut self, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        Ok(0)
    }
}

struct NopRule(RuleBase);

impl Rule for NopRule {
    fn base(&self) -> &RuleBase {
        &self.0
    }

    fn base_mut(&mut self) -> &mut RuleBase {
        &mut self.0
    }

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiCopy]
    }

    fn apply_op(&mut self, _o: OpId, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        Ok(0)
    }
}

/// Register a constructor for every leaf and rule class. A leaf named after its class, with the
/// bool argument visible in the name (`ActionDirectWrite/true`).
fn register_all(db: &mut ActionDatabase) {
    for class in db.spec().leaf_classes() {
        db.register_action(
            class,
            Box::new(move |ctx| {
                let name = match ctx.flag {
                    Some(b) => format!("{class}/{b}"),
                    None => class.to_string(),
                };
                Action::leaf(0, &name, ctx.group, Box::new(Nop))
            }),
        )
        .unwrap();
    }
    for class in db.spec().rule_classes() {
        db.register_rule(class, Box::new(move |ctx| Box::new(NopRule(RuleBase::new(ctx.group, 0, class))))).unwrap();
    }
}

fn leaves_of(ac: &Action, out: &mut Vec<(String, String)>) {
    match ac.members() {
        Some(ms) => ms.iter().for_each(|m| leaves_of(m, out)),
        None => match ac.rules() {
            Some(rs) => out.extend(rs.iter().map(|r| (r.base().name().to_string(), r.base().group().to_string()))),
            None => out.push((ac.name().to_string(), ac.group_name().to_string())),
        },
    }
}

fn flat(ac: &Action) -> Vec<(String, String)> {
    let mut v = Vec::new();
    leaves_of(ac, &mut v);
    v
}

#[test]
fn default_groups_match_build_default_groups() {
    let mut db = ActionDatabase::new();
    db.build_default_groups();
    assert!(db.is_default_groups());
    let count = |g: &str| db.get_group(g).unwrap().len();
    // the member counts of the C++ initialiser lists (without the "" terminator)
    assert_eq!(
        (count("decompile"), count("jumptable"), count("normalize"), count("paramid"), count("register"), count("firstpass")),
        (32, 11, 18, 17, 3, 1)
    );
    let decompile = db.get_group("decompile").unwrap();
    for g in ["base", "protorecovery_a", "typerecovery", "casts", "bitfields", "floatprecision", "conditionalexe"] {
        assert!(decompile.contains(g), "{g}");
    }
    for g in ["noproto", "protorecovery_b", "normalanalysis", "siganalysis", "normalizebranches"] {
        assert!(!decompile.contains(g), "{g}");
    }
    let jt = db.get_group("jumptable").unwrap();
    assert!(jt.contains("noproto") && jt.contains("normalizebranches") && !jt.contains("typerecovery"));
    assert!(db.get_group("normalize").unwrap().contains("normalanalysis"));
    assert!(db.get_group("paramid").unwrap().contains("siganalysis"));
    assert_eq!(db.get_group("register").unwrap().iter().collect::<Vec<_>>(), ["analysis", "base", "subvar"]);
    assert_eq!(db.get_group("nope"), Err(ActionDbError::NoSuchGroup("nope".into())));
    // idempotent while nothing changed
    db.build_default_groups();
    db.add_to_group("firstpass", "extra");
    assert!(!db.is_default_groups());
    db.build_default_groups();
    assert_eq!(db.get_group("firstpass").unwrap().len(), 1);
}

#[test]
fn group_list_editing() {
    let mut db = ActionDatabase::new();
    db.set_group("mine", &["a", "b", "", "c"]);
    assert_eq!(db.get_group("mine").unwrap().iter().collect::<Vec<_>>(), ["a", "b"]);
    assert!(db.add_to_group("mine", "c"));
    assert!(!db.add_to_group("mine", "c"));
    assert!(db.remove_from_group("mine", "a"));
    assert!(!db.remove_from_group("mine", "a"));
    db.clone_group("mine", "yours").unwrap();
    assert_eq!(db.get_group("yours").unwrap(), db.get_group("mine").unwrap());
    assert!(db.clone_group("none", "x").is_err());
    db.set_group("mine", &["z"]); // setGroup replaces
    assert_eq!(db.get_group("mine").unwrap().iter().collect::<Vec<_>>(), ["z"]);
}

#[test]
fn universal_spec_has_the_structure_of_universal_action() {
    let spec = universal_spec();
    let SpecNode::Group(u) = &spec else { panic!("root is a group") };
    assert_eq!((u.name, u.flags, u.restarts), ("universal", flags::RULE_ONCEPERFUNC, Some(1)));
    let names: Vec<&str> = u.members.iter().map(SpecNode::name).collect();
    assert_eq!(
        &names[..9],
        [
            "ActionStart",
            "ActionConstbase",
            "ActionNormalizeSetup",
            "ActionDefaultParams",
            "ActionExtraPopSetup",
            "ActionPrototypeTypes",
            "ActionFuncLink",
            "ActionFuncLinkOutOnly",
            "fullloop"
        ]
    );
    assert_eq!(names[9..13], ["ActionMappedLocalSync", "ActionStartCleanUp", "cleanup", "ActionPreferComplement"]);
    assert_eq!(*names.last().unwrap(), "ActionStop");
    let SpecNode::Group(full) = &u.members[8] else { panic!() };
    assert_eq!((full.flags, full.restarts), (flags::RULE_REPEATAPPLY, None));
    let fnames: Vec<&str> = full.members.iter().map(SpecNode::name).collect();
    assert_eq!(fnames[0], "mainloop");
    assert_eq!(fnames[1..], ["ActionLikelyTrash", "ActionDirectWrite", "ActionDirectWrite", "ActionDeadCode", "ActionDoNothing", "ActionSwitchNorm", "ActionReturnSplit", "ActionUnjustifiedParams", "ActionStartTypes", "ActionActiveReturn"]);
    let SpecNode::Group(main) = &full.members[0] else { panic!() };
    let SpecNode::Group(stall) = main.members.iter().find(|m| m.name() == "stackstall").unwrap() else { panic!() };
    let SpecNode::Pool(oppool1) = &stall.members[0] else { panic!() };
    assert_eq!(oppool1.name, "oppool1");
    assert!(oppool1.extra_rules);
    assert_eq!(oppool1.rules.len(), 134);
    assert_eq!((oppool1.rules[0].class, oppool1.rules[0].group), ("RuleEarlyRemoval", "deadcode"));
    assert_eq!(oppool1.rules.last().unwrap().class, "RuleDoubleOut");
    assert_eq!(stall.members.iter().skip(1).map(SpecNode::name).collect::<Vec<_>>(), ["ActionLaneDivide", "ActionMultiCse", "ActionShadowVar", "ActionDeindirect", "ActionStackPtrFlow"]);
    let SpecNode::Pool(oppool2) = main.members.iter().find(|m| m.name() == "oppool2").unwrap() else { panic!() };
    assert_eq!(oppool2.rules.iter().map(|r| r.class).collect::<Vec<_>>(), ["RulePushPtr", "RuleStructOffset0", "RulePtrArith", "RuleLoadVarnode", "RuleStoreVarnode"]);
    let SpecNode::Pool(cleanup) = u.members.iter().find(|m| m.name() == "cleanup").unwrap() else { panic!() };
    assert_eq!(cleanup.rules.len(), 22); // 12.2 added RuleAndStructure
    assert!(!cleanup.extra_rules);
    // the bool arguments
    let SpecNode::Leaf(dw) = &main.members[7] else { panic!() };
    assert_eq!((dw.class, dw.group, dw.flag), ("ActionDirectWrite", "protorecovery_a", Some(true)));
    // every group tag used is known to at least one default root, or is one of the extras
    let used = spec.group_tags();
    let mut db = ActionDatabase::new();
    db.build_default_groups();
    let known: std::collections::BTreeSet<&str> =
        ["decompile", "jumptable", "normalize", "paramid", "register", "firstpass"].iter().flat_map(|g| db.get_group(g).unwrap().iter()).collect();
    for t in &used {
        assert!(known.contains(t), "group tag {t} is in no default root");
    }
}

#[test]
fn missing_constructors_are_reported_by_name_and_nothing_is_stubbed() {
    let mut db = ActionDatabase::new();
    db.build_default_groups();
    let err = db.set_current("firstpass").unwrap_err();
    // the leaves tagged "base", once each, in tree order
    let ActionDbError::MissingMembers { root, missing } = err else { panic!("{err:?}") };
    assert_eq!(root, "firstpass");
    assert_eq!(
        missing[..6],
        ["ActionStart", "ActionConstbase", "ActionDefaultParams", "ActionExtraPopSetup", "ActionUnreachable", "ActionVarnodeProps"]
    );
    assert_eq!(*missing.last().unwrap(), "ActionStop");
    assert!(!missing.iter().any(|m| m.starts_with("Rule")));
    assert!(db.get_current().is_none());
    assert!(!db.is_registered("firstpass"));
    assert_eq!(db.get_current_name(), "firstpass");
    // the full tree needs every class
    let all = db.unregistered_classes();
    assert!(all.contains(&"RuleCollectTerms".to_string()) && all.contains(&"ActionHeritage".to_string()));
    // register all but one: the error names exactly that one
    register_all_but(&mut db, "ActionDeadCode");
    let err = db.set_current("jumptable").unwrap_err();
    assert_eq!(err, ActionDbError::MissingMembers { root: "jumptable".into(), missing: vec!["ActionDeadCode".into()] });
    db.register_action(
        "ActionDeadCode",
        Box::new(|ctx| Action::leaf(0, "deadcode", ctx.group, Box::new(Nop))),
    )
    .unwrap();
    assert!(db.set_current("jumptable").unwrap().is_some());
}

fn register_all_but(db: &mut ActionDatabase, skip: &str) {
    for class in db.spec().leaf_classes() {
        if class == skip {
            continue;
        }
        db.register_action(class, Box::new(move |ctx| Action::leaf(0, class, ctx.group, Box::new(Nop)))).unwrap();
    }
    for class in db.spec().rule_classes() {
        db.register_rule(class, Box::new(move |ctx| Box::new(NopRule(RuleBase::new(ctx.group, 0, class))))).unwrap();
    }
}

#[test]
fn registry_rejects_unknown_duplicate_and_mismatched_constructors() {
    let mut db = ActionDatabase::new();
    let ctor = || -> ActionCtor { Box::new(|ctx| Action::leaf(0, "x", ctx.group, Box::new(Nop))) };
    assert_eq!(db.register_action("ActionNoSuch", ctor()), Err(ActionDbError::UnknownClass("ActionNoSuch".into())));
    assert_eq!(
        db.register_rule("RuleNoSuch", Box::new(|ctx| Box::new(NopRule(RuleBase::new(ctx.group, 0, "x"))))),
        Err(ActionDbError::UnknownClass("RuleNoSuch".into()))
    );
    // a rule class is not a leaf class
    assert!(db.register_action("RuleCollectTerms", ctor()).is_err());
    db.register_action("ActionStart", ctor()).unwrap();
    assert_eq!(db.register_action("ActionStart", ctor()), Err(ActionDbError::DuplicateClass("ActionStart".into())));
    // a constructor that ignores the group is caught
    let mut db = ActionDatabase::new();
    register_all_but(&mut db, "ActionStart");
    db.register_action("ActionStart", Box::new(|_| Action::leaf(0, "start", "wrong", Box::new(Nop)))).unwrap();
    db.build_default_groups();
    assert_eq!(
        db.set_current("firstpass").unwrap_err(),
        ActionDbError::GroupMismatch { class: "ActionStart".into(), expected: "base".into(), got: "wrong".into() }
    );
}

#[test]
fn derived_roots_keep_exactly_the_members_of_their_groups() {
    let mut db = ActionDatabase::new();
    register_all(&mut db);
    db.universal_action(ArchFacts::default());
    db.reset_defaults().unwrap();
    assert_eq!(db.get_current_name(), "decompile");
    for root in ["decompile", "jumptable", "normalize", "paramid", "register", "firstpass"] {
        let list = db.get_group(root).unwrap().clone();
        let ac = db.set_current(root).unwrap().expect("not empty");
        let got = flat(ac);
        // every kept member is in the grouplist, and every spec member that is in it was kept
        assert!(got.iter().all(|(_, g)| list.contains(g)), "{root}");
        let mut expected = Vec::new();
        fn want(n: &SpecNode, list: &ActionGroupList, out: &mut Vec<String>) {
            match n {
                SpecNode::Group(g) => g.members.iter().for_each(|m| want(m, list, out)),
                SpecNode::Pool(p) => out.extend(p.rules.iter().filter(|r| list.contains(r.group)).map(|r| r.class.to_string())),
                SpecNode::Leaf(l) => {
                    if list.contains(l.group) {
                        out.push(match l.flag {
                            Some(b) => format!("{}/{b}", l.class),
                            None => l.class.to_string(),
                        })
                    }
                }
            }
        }
        want(db.spec(), &list, &mut expected);
        assert_eq!(got.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(), expected, "{root}");
    }
    // the root named like the group, with the universal's own name and flags
    let fp = db.set_current("firstpass").unwrap().unwrap();
    assert_eq!(fp.name(), "universal");
    assert!(matches!(fp.kind(), ActionKind::RestartGroup(_)));
    assert_eq!(fp.base().flags(), flags::RULE_ONCEPERFUNC);
    let names = flat(fp).into_iter().map(|(n, _)| n).collect::<Vec<_>>();
    assert_eq!(names.first().unwrap(), "ActionStart");
    assert_eq!(names.last().unwrap(), "ActionStop");
    // nested groups that lose all members vanish; those that keep some keep their path
    assert!(fp.get_sub_action("universal:fullloop:mainloop:ActionHeritage").is_some());
    assert!(fp.get_sub_action("oppool1").is_none());
    assert!(fp.get_sub_action("cleanup").is_none());
    // "decompile" has the pools
    let dc = db.set_current("decompile").unwrap().unwrap();
    assert!(dc.get_sub_rule("oppool1:RuleCollectTerms").is_some());
    assert!(dc.get_sub_rule("oppool1:RuleSubvarAnd").is_some());
    assert!(dc.get_sub_action("ActionFuncLinkOutOnly").is_none());
    let jt = db.set_current("jumptable").unwrap().unwrap();
    assert!(jt.get_sub_rule("oppool1:RuleSubvarAnd").is_some());
    assert!(jt.get_sub_rule("oppool1:RuleDoubleLoad").is_none()); // doubleload is not in `jumptable`
    assert!(jt.get_sub_action("ActionFuncLinkOutOnly").is_some()); // noproto only there
    // the two ActionDirectWrite entries went to different groups
    let count = |root: &str, n: &str| flat(db.get_root(root).unwrap()).iter().filter(|(x, _)| x == n).count();
    assert_eq!(count("decompile", "ActionDirectWrite/true"), 2); // mainloop and fullloop
    assert_eq!(count("decompile", "ActionDirectWrite/false"), 0);
    assert_eq!(count("normalize", "ActionDirectWrite/false"), 2);
    assert_eq!(count("normalize", "ActionDirectWrite/true"), 0);
    assert!(db.is_registered("normalize"));
}

#[test]
fn universal_root_contains_everything_and_set_current_returns_the_cached_root() {
    let mut db = ActionDatabase::new();
    register_all(&mut db);
    let all = db.spec().clone();
    let leaves = {
        let mut n = 0;
        fn count(n: &mut usize, s: &SpecNode) {
            match s {
                SpecNode::Group(g) => g.members.iter().for_each(|m| count(n, m)),
                SpecNode::Pool(p) => *n += p.rules.len(),
                SpecNode::Leaf(_) => *n += 1,
            }
        }
        count(&mut n, &all);
        n
    };
    let u = db.build_universal().unwrap();
    assert_eq!(flat(u).len(), leaves);
    assert!(db.is_registered(UNIVERSAL_NAME));
    assert_eq!(db.set_current(UNIVERSAL_NAME).unwrap().unwrap().name(), "universal");
    // a derived root is built once: its statistics survive a second set_current
    db.build_default_groups();
    db.set_current("register").unwrap();
    db.get_current_mut().unwrap().set_break_point(breakpoint::BREAK_START, "ActionStart");
    db.set_current("register").unwrap();
    assert_ne!(db.get_current().unwrap().get_sub_action("ActionStart").unwrap().base().breakpoints(), 0);
}

#[test]
fn toggle_action_rederives_the_root() {
    let mut db = ActionDatabase::new();
    register_all(&mut db);
    db.build_default_groups();
    db.set_current("firstpass").unwrap();
    let before = flat(db.get_current().unwrap()).len();
    let after = db.toggle_action("firstpass", "noproto", true).unwrap().unwrap();
    assert_eq!(flat(after).len(), before + 1); // ActionFuncLinkOutOnly
    assert_eq!(flat(db.get_current().unwrap()).len(), before + 1);
    assert!(db.get_group("firstpass").unwrap().contains("noproto"));
    let after = db.toggle_action("firstpass", "noproto", false).unwrap().unwrap();
    assert_eq!(flat(after).len(), before);
    // removing every group leaves an empty root
    db.toggle_action("firstpass", "base", false).unwrap();
    assert!(db.get_root("firstpass").is_none());
    assert!(db.is_registered("firstpass"));
    assert!(db.get_current().is_none());
}

#[test]
fn derive_without_a_grouplist_fails_like_get_group() {
    let mut db = ActionDatabase::new();
    register_all(&mut db);
    assert_eq!(db.set_current("nothing").unwrap_err(), ActionDbError::NoSuchGroup("nothing".into()));
    assert_eq!(db.get_current_name(), "nothing");
}

#[test]
fn extra_pool_rules_join_oppool1_when_their_group_is_selected() {
    let mut db = ActionDatabase::new();
    register_all(&mut db);
    db.add_extra_pool_rule("analysis", Box::new(|ctx| Box::new(NopRule(RuleBase::new(ctx.group, 0, "cpurule")))));
    db.add_extra_pool_rule("nodejoin", Box::new(|ctx| Box::new(NopRule(RuleBase::new(ctx.group, 0, "cpurule2")))));
    db.build_default_groups();
    let reg = db.set_current("register").unwrap().unwrap(); // analysis, base, subvar
    assert!(reg.get_sub_rule("oppool1:cpurule").is_some());
    assert!(reg.get_sub_rule("oppool1:cpurule2").is_none());
    // they come after the rules of the spec
    let pool = reg.get_sub_action("oppool1").unwrap();
    assert_eq!(pool.rules().unwrap().last().unwrap().base().name(), "cpurule");
}

#[test]
fn arch_facts_reach_constructors() {
    let t = toy();
    let w = World::new(&t);
    let facts = ArchFacts::from_architecture(&w.arch);
    assert_eq!(facts.stack_space, w.arch.stack_space());
    assert!(facts.default_data_space.is_some());
    let mut db = ActionDatabase::new();
    register_all_but(&mut db, "ActionExtraPopSetup");
    let seen = Arc::new(AtomicBool::new(false));
    let seen2 = seen.clone();
    let expect = facts.stack_space;
    db.register_action(
        "ActionExtraPopSetup",
        Box::new(move |ctx| {
            seen2.store(ctx.facts.stack_space == expect && expect.is_some(), Ordering::Relaxed);
            Action::leaf(0, "extrapopsetup", ctx.group, Box::new(Nop))
        }),
    )
    .unwrap();
    db.universal_action(facts);
    db.build_default_groups();
    db.set_current("firstpass").unwrap();
    assert!(seen.load(Ordering::Relaxed));
}

#[test]
fn reset_defaults_keeps_the_universal_root_and_drops_the_rest() {
    let mut db = ActionDatabase::new();
    register_all(&mut db);
    db.build_default_groups();
    db.build_universal().unwrap();
    db.set_current("register").unwrap();
    db.set_group("custom", &["base"]);
    db.set_current("custom").unwrap();
    assert!(db.is_registered("custom"));
    db.reset_defaults().unwrap();
    assert!(db.is_registered(UNIVERSAL_NAME));
    assert!(!db.is_registered("custom") && !db.is_registered("register"));
    assert_eq!(db.get_current_name(), "decompile");
    assert!(db.get_group("custom").is_err(), "default groups are rebuilt (custom ones are gone)");
}

#[test]
fn derived_tree_runs_through_perform() {
    // a derived root applies like any other tree
    let t = toy();
    let mut f = fx(&t);
    let mut db = ActionDatabase::new();
    register_all(&mut db);
    db.build_default_groups();
    db.set_current("firstpass").unwrap();
    let mut ctl = ActionControl::new();
    let root = db.get_current_mut().unwrap();
    assert_eq!(root.perform(&mut f.fd, &mut f.w.env(), &mut ctl).unwrap(), 0);
    assert_eq!(root.status(), status::END); // universal is rule_onceperfunc
    assert_eq!(root.num_tests(), 1);
    let _ = Address::invalid();
}
