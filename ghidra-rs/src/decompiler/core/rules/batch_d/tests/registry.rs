//! `register_batch_d`: the classes become resolvable in the `ActionDatabase`.

use crate::decompiler::core::action::{Action, ActionDbError, ActionLeaf, RuleBase};
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::funcdata::FuncEnvMut;

use super::*;

/// Every registered class and the name string of its C++ constructor.
const CLASSES: [(&str, &str); 27] = [
    ("RuleSignDiv2", "signdiv2"),
    ("RuleDivChain", "divchain"),
    ("RuleSignForm", "signform"),
    ("RuleSignForm2", "signform2"),
    ("RuleSignNearMult", "signnearmult"),
    ("RuleModOpt", "modopt"),
    ("RuleSignMod2nOpt", "signmod2nopt"),
    ("RuleSignMod2Opt", "signmod2opt"),
    ("RuleSignMod2nOpt2", "signmod2nopt2"),
    ("RuleSegment", "segment"),
    ("RulePtrFlow", "ptrflow"),
    ("RuleNegateNegate", "negatenegate"),
    ("RuleConditionalMove", "conditionalmove"),
    ("RuleFloatCast", "floatcast"),
    ("RuleIgnoreNan", "ignorenan"),
    ("RuleUnsigned2Float", "unsigned2float"),
    ("RuleInt2FloatCollapse", "int2floatcollapse"),
    ("RuleFuncPtrEncoding", "funcptrencoding"),
    ("RuleThreeWayCompare", "threewaycompare"),
    ("RulePopcountBoolXor", "popcountboolxor"),
    ("RulePiecePathology", "piecepathology"),
    ("RuleXorSwap", "xorswap"),
    ("RuleLzcountShiftBool", "lzcountshiftbool"),
    ("RuleFloatSign", "floatsign"),
    ("RuleFloatSignCleanup", "floatsigncleanup"),
    ("RuleOrCompare", "orcompare"),
    ("RuleExpandLoad", "expandload"),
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

    fn apply_op(&mut self, _o: OpId, _d: &mut Funcdata, _e: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        Ok(0)
    }
}

#[test]
fn the_batch_registers_every_class_under_its_cpp_name() {
    let mut db = ActionDatabase::new();
    let before = db.unregistered_classes();
    register_batch_d(&mut db).unwrap();
    let after = db.unregistered_classes();
    for (class, _) in CLASSES {
        assert!(before.iter().any(|c| c == class), "{class} is in the universal action");
        assert!(!after.iter().any(|c| c == class), "{class} is registered");
    }
    assert_eq!(before.len() - after.len(), CLASSES.len());
    assert!(matches!(register_batch_d(&mut db), Err(ActionDbError::DuplicateClass(_))));
}

#[test]
fn registered_rules_are_built_into_the_universal_action_with_their_group() {
    let mut db = ActionDatabase::new();
    register_batch_d(&mut db).unwrap();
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
    }
    let group_of = |name: &str| found.iter().find(|(n, _)| n == name).unwrap().1.clone();
    assert_eq!(group_of("signdiv2"), "analysis");
    assert_eq!(group_of("segment"), "segment");
    assert_eq!(group_of("conditionalmove"), "conditionalexe");
    assert_eq!(group_of("floatcast"), "floatprecision");
    assert_eq!(group_of("piecepathology"), "protorecovery");
    assert_eq!(group_of("expandload"), "cleanup");
}

#[test]
fn rules_list_the_op_codes_the_cpp_get_op_list_pushes() {
    let g = "g";
    assert_eq!(RuleSignDiv2::new(g).op_list(), vec![CpuiIntSright]);
    assert_eq!(RuleDivChain::new(g).op_list(), vec![CpuiIntDiv, CpuiIntSdiv]);
    assert_eq!(RuleModOpt::new(g).op_list(), vec![CpuiIntDiv, CpuiIntSdiv]);
    assert_eq!(RuleSegment::new(g).op_list(), vec![CpuiSegmentop]);
    assert_eq!(RuleFloatCast::new(g).op_list(), vec![CpuiFloatFloat2float, CpuiFloatTrunc]);
    assert_eq!(
        RuleThreeWayCompare::new(g).op_list(),
        vec![CpuiIntSless, CpuiIntSlessequal, CpuiIntEqual, CpuiIntNotequal]
    );
    assert_eq!(RuleFloatSign::new(g).op_list().len(), 18);
    assert_eq!(RuleFloatSignCleanup::new(g).op_list(), vec![CpuiIntAnd, CpuiIntXor]);
    assert_eq!(RuleExpandLoad::new(g).op_list(), vec![CpuiLoad]);
    assert_eq!(RuleLzcountShiftBool::new(g).op_list(), vec![CpuiLzcount]);
    assert!(RuleSignDiv2::new(g).base().group() == g && !RuleSignDiv2::new(g).base().is_disabled());
}
