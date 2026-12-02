//! `register_batch_a`: the classes become resolvable in the `ActionDatabase`.

use crate::decompiler::core::action::{ActionLeaf, RuleBase};
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::funcdata::FuncEnvMut;

use super::*;

/// Every registered class and the name string of its C++ constructor.
const CLASSES: [(&str, &str); 42] = [
    ("RuleCollectTerms", "collect_terms"),
    ("RuleTermOrder", "termorder"),
    ("RulePiece2Zext", "piece2zext"),
    ("RulePiece2Sext", "piece2sext"),
    ("RuleBxor2NotEqual", "bxor2notequal"),
    ("RuleOrMask", "ormask"),
    ("RuleAndMask", "andmask"),
    ("RuleOrConsume", "orconsume"),
    ("RuleOrCollapse", "orcollapse"),
    ("RuleAndOrLump", "andorlump"),
    ("RuleNegateIdentity", "negateidentity"),
    ("RuleShiftBitops", "shiftbitops"),
    ("RuleRightShiftAnd", "rightshiftand"),
    ("RuleIntLessEqual", "intlessequal"),
    ("RulePullsubMulti", "pullsub_multi"),
    ("RulePullsubIndirect", "pullsub_indirect"),
    ("RulePushMulti", "push_multi"),
    ("RuleNotDistribute", "notdistribute"),
    ("RuleHighOrderAnd", "highorderand"),
    ("RuleAndDistribute", "anddistribute"),
    ("RuleLessOne", "lessone"),
    ("RuleRangeMeld", "rangemeld"),
    ("RuleFloatRange", "floatrange"),
    ("RuleAndCommute", "andcommute"),
    ("RuleAndPiece", "andpiece"),
    ("RuleAndZext", "andzext"),
    ("RuleAndCompare", "andcompare"),
    ("RuleDoubleSub", "doublesub"),
    ("RuleDoubleShift", "doubleshift"),
    ("RuleDoubleArithShift", "doublearithshift"),
    ("RuleConcatShift", "concatshift"),
    ("RuleLeftRight", "leftright"),
    ("RuleShiftCompare", "shiftcompare"),
    ("RuleLessEqual", "lessequal"),
    ("RuleLessNotEqual", "lessnotequal"),
    ("RuleTrivialArith", "trivialarith"),
    ("RuleTrivialBool", "trivialbool"),
    ("RuleZextEliminate", "zexteliminate"),
    ("RuleSlessToLess", "slesstoless"),
    ("RuleZextSless", "zextsless"),
    ("RuleBitUndistribute", "bitundistribute"),
    ("RuleBooleanUndistribute", "booleanundistribute"),
];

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

    fn apply_op(
        &mut self,
        _o: OpId,
        _d: &mut Funcdata,
        _e: &mut FuncEnvMut<'_, '_>,
    ) -> Result<i32, CoreError> {
        Ok(0)
    }
}

#[test]
fn the_batch_registers_every_class_under_its_cpp_name() {
    let mut db = ActionDatabase::new();
    let before = db.unregistered_classes();
    register_batch_a(&mut db).unwrap();
    let after = db.unregistered_classes();
    for (class, _) in CLASSES {
        assert!(before.iter().any(|c| c == class), "{class} is in the universal action");
        assert!(!after.iter().any(|c| c == class), "{class} is registered");
    }
    assert_eq!(before.len() - after.len(), CLASSES.len());
    // the two rules of the range that wait for Heritage are still missing
    for class in ["RuleEarlyRemoval", "RuleSelectCse"] {
        assert!(after.iter().any(|c| c == class), "{class} is not ported yet");
    }
    // registering twice, or a class that is not in the universal action, is refused
    assert!(matches!(register_batch_a(&mut db), Err(ActionDbError::DuplicateClass(_))));
    let ctor = || -> crate::decompiler::core::action::RuleCtor { Box::new(|ctx| Box::new(RuleEquality::new(ctx.group))) };
    assert_eq!(db.register_rule("RuleEquality", ctor()), Err(ActionDbError::UnknownClass("RuleEquality".into())));
}

#[test]
fn registered_rules_are_built_into_the_universal_action_with_their_group() {
    let mut db = ActionDatabase::new();
    register_batch_a(&mut db).unwrap();
    // everything else is a placeholder that does nothing, only so that the tree can be built
    let leaves = db.spec().leaf_classes();
    for class in db.unregistered_classes() {
        if let Some(&leaf) = leaves.iter().find(|&&l| l == class) {
            db.register_action(leaf, Box::new(move |ctx| Action::leaf(0, leaf, ctx.group, Box::new(Nop)))).unwrap();
        } else if let Some(&rule) = db.spec().rule_classes().iter().find(|&&r| r == class) {
            db.register_rule(rule, Box::new(move |ctx| Box::new(NopRule(RuleBase::new(ctx.group, 0, rule))))).unwrap();
        }
    }
    let root = db.build_universal().unwrap();
    let mut found: Vec<(String, String)> = Vec::new();
    fn walk(ac: &Action, out: &mut Vec<(String, String)>) {
        if let Some(ms) = ac.members() {
            ms.iter().for_each(|m| walk(m, out));
        } else if let Some(rs) = ac.rules() {
            out.extend(rs.iter().map(|r| (r.base().name().to_string(), r.base().group().to_string())));
        }
    }
    walk(root, &mut found);
    for (class, name) in CLASSES {
        let hits: Vec<_> = found.iter().filter(|(n, _)| n == name).collect();
        assert_eq!(hits.len(), 1, "{class} ({name}) appears once in the universal action");
        assert!(!hits[0].1.is_empty());
    }
    let group_of = |name: &str| found.iter().find(|(n, _)| n == name).unwrap().1.clone();
    assert_eq!(group_of("termorder"), "analysis");
    assert_eq!(group_of("push_multi"), "nodejoin");
    assert_eq!(group_of("rangemeld"), "analysis");
}

#[test]
fn every_rule_lists_the_op_codes_it_is_applied_to() {
    let rules: Vec<Box<dyn Rule>> = vec![
        Box::new(RuleCollectTerms::new("g")),
        Box::new(RuleTermOrder::new("g")),
        Box::new(RuleEquality::new("g")),
        Box::new(RulePiece2Zext::new("g")),
        Box::new(RulePullsubMulti::new("g")),
        Box::new(RuleRangeMeld::new("g")),
        Box::new(RuleShiftBitops::new("g")),
        Box::new(RuleTrivialBool::new("g")),
        Box::new(RuleZextEliminate::new("g")),
    ];
    let lens: Vec<usize> = rules.iter().map(|r| r.op_list().len()).collect();
    assert_eq!(lens, vec![1, 16, 2, 1, 1, 2, 4, 3, 4]);
    assert!(rules.iter().all(|r| r.base().group() == "g" && !r.base().is_disabled()));
    assert_eq!(RuleShiftBitops::new("g").op_list()[2], OpCode::CpuiSubpiece);
}
