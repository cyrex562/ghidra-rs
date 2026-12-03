//! The structure of the universal action and of the default root actions.
//!
//! `universal_spec` is `ActionDatabase::universalAction` (`coreaction.cc`) with the constructor calls
//! replaced by class names: every group, pool, leaf and rule appears in the order, nesting and group
//! tag that the C++ declares. The constructors themselves are registered by the tasks that port the
//! classes (D18-D21); see [`ActionDatabase`](super::ActionDatabase).
//!
//! The arguments that the C++ passes beyond the group tag are not part of the structure, except for
//! the `bool` ones (`ActionDirectWrite("protorecovery_a", true)`), which are
//! [`LeafSpec::flag`](super::spec::LeafSpec::flag). `stackspace` (`ActionExtraPopSetup`,
//! `ActionStackPtrFlow`) and `conf` (`RulePtrFlow`) come from
//! [`ArchFacts`](super::ArchFacts).

use super::base::flags;
use super::spec::{GroupSpec, PoolSpec, SpecNode};

/// The default root actions and their groups (`ActionDatabase::buildDefaultGroups`).
pub const DEFAULT_GROUPS: &[(&str, &[&str])] = &[
    (
        "decompile",
        &[
            "base", "protorecovery", "protorecovery_a", "deindirect", "localrecovery", "deadcode", "typerecovery",
            "stackptrflow", "blockrecovery", "stackvars", "deadcontrolflow", "switchnorm", "cleanup", "splitcopy",
            "splitpointer", "merge", "dynamic", "casts", "analysis", "fixateglobals", "fixateproto", "constsequence",
            "bitfields", "segment", "returnsplit", "nodejoin", "doubleload", "doubleprecis", "unreachable", "subvar",
            "floatprecision", "conditionalexe", "",
        ],
    ),
    (
        "jumptable",
        &[
            "base", "noproto", "localrecovery", "deadcode", "stackptrflow", "stackvars", "analysis", "segment",
            "subvar", "normalizebranches", "conditionalexe", "",
        ],
    ),
    (
        "normalize",
        &[
            "base", "protorecovery", "protorecovery_b", "deindirect", "localrecovery", "deadcode", "stackptrflow",
            "normalanalysis", "stackvars", "deadcontrolflow", "analysis", "fixateproto", "nodejoin", "unreachable",
            "subvar", "floatprecision", "normalizebranches", "conditionalexe", "",
        ],
    ),
    (
        "paramid",
        &[
            "base", "protorecovery", "protorecovery_b", "deindirect", "localrecovery", "deadcode", "typerecovery",
            "stackptrflow", "siganalysis", "stackvars", "deadcontrolflow", "analysis", "fixateproto", "unreachable",
            "subvar", "floatprecision", "conditionalexe", "",
        ],
    ),
    ("register", &["base", "analysis", "subvar", ""]),
    ("firstpass", &["base", ""]),
];

/// The universal action: every possible component, as data (`ActionDatabase::universalAction`).
pub fn universal_spec() -> SpecNode {


    let mut act = GroupSpec::restart("universal", flags::RULE_ONCEPERFUNC, 1);

    act.add_leaf("ActionStart", "base");
    act.add_leaf("ActionConstbase", "base");
    act.add_leaf("ActionNormalizeSetup", "normalanalysis");
    act.add_leaf("ActionDefaultParams", "base");
    // C++ (disabled): act->addAction( new ActionParamShiftStart("paramshift") );
    act.add_leaf("ActionExtraPopSetup", "base"); // C++ passes `stackspace`
    act.add_leaf("ActionPrototypeTypes", "protorecovery");
    act.add_leaf("ActionFuncLink", "protorecovery");
    act.add_leaf("ActionFuncLinkOutOnly", "noproto");
    let mut actfullloop = GroupSpec::new("fullloop", flags::RULE_REPEATAPPLY);
    let mut actmainloop = GroupSpec::new("mainloop", flags::RULE_REPEATAPPLY);
    actmainloop.add_leaf("ActionUnreachable", "base");
    actmainloop.add_leaf("ActionVarnodeProps", "base");
    actmainloop.add_leaf("ActionHeritage", "base");
    actmainloop.add_leaf("ActionParamDouble", "protorecovery");
    actmainloop.add_leaf("ActionSegmentize", "base");
    actmainloop.add_leaf("ActionInternalStorage", "base");
    actmainloop.add_leaf("ActionForceGoto", "blockrecovery");
    actmainloop.add_leaf_flag("ActionDirectWrite", "protorecovery_a", true);
    actmainloop.add_leaf_flag("ActionDirectWrite", "protorecovery_b", false);
    actmainloop.add_leaf("ActionActiveParam", "protorecovery");
    actmainloop.add_leaf("ActionReturnRecovery", "protorecovery");
    // C++ (disabled): actmainloop->addAction( new ActionParamShiftStop("paramshift") );
    actmainloop.add_leaf("ActionRestrictLocal", "localrecovery");
    actmainloop.add_leaf("ActionDeadCode", "deadcode");
    actmainloop.add_leaf("ActionDynamicMapping", "dynamic");
    actmainloop.add_leaf("ActionSpacebase", "base");
    actmainloop.add_leaf("ActionNonzeroMask", "analysis");
    actmainloop.add_leaf("ActionInferTypes", "typerecovery");
    actmainloop.add_leaf("ActionRestructureVarnode", "localrecovery");
    let mut actstackstall = GroupSpec::new("stackstall", flags::RULE_REPEATAPPLY);
    let mut actprop = PoolSpec::new("oppool1", flags::RULE_REPEATAPPLY);
    actprop.add_rule("RuleEarlyRemoval", "deadcode");
    actprop.add_rule("RuleTermOrder", "analysis");
    actprop.add_rule("RuleSelectCse", "analysis");
    actprop.add_rule("RuleCollectTerms", "analysis");
    actprop.add_rule("RulePullsubMulti", "analysis");
    actprop.add_rule("RulePullsubIndirect", "analysis");
    actprop.add_rule("RulePushMulti", "nodejoin");
    actprop.add_rule("RuleSborrow", "analysis");
    actprop.add_rule("RuleScarry", "analysis");
    actprop.add_rule("RuleIntLessEqual", "analysis");
    actprop.add_rule("RuleTrivialArith", "analysis");
    actprop.add_rule("RuleTrivialBool", "analysis");
    actprop.add_rule("RuleTrivialShift", "analysis");
    actprop.add_rule("RuleSignShift", "analysis");
    actprop.add_rule("RuleTestSign", "analysis");
    actprop.add_rule("RuleIdentityEl", "analysis");
    actprop.add_rule("RuleOrMask", "analysis");
    actprop.add_rule("RuleAndMask", "analysis");
    actprop.add_rule("RuleOrConsume", "analysis");
    actprop.add_rule("RuleOrCollapse", "analysis");
    actprop.add_rule("RuleAndOrLump", "analysis");
    actprop.add_rule("RuleShiftBitops", "analysis");
    actprop.add_rule("RuleRightShiftAnd", "analysis");
    actprop.add_rule("RuleNotDistribute", "analysis");
    actprop.add_rule("RuleHighOrderAnd", "analysis");
    actprop.add_rule("RuleAndDistribute", "analysis");
    actprop.add_rule("RuleAndCommute", "analysis");
    actprop.add_rule("RuleAndPiece", "analysis");
    actprop.add_rule("RuleAndZext", "analysis");
    actprop.add_rule("RuleAndCompare", "analysis");
    actprop.add_rule("RuleDoubleSub", "analysis");
    actprop.add_rule("RuleDoubleShift", "analysis");
    actprop.add_rule("RuleDoubleArithShift", "analysis");
    actprop.add_rule("RuleConcatShift", "analysis");
    actprop.add_rule("RuleLeftRight", "analysis");
    actprop.add_rule("RuleShiftCompare", "analysis");
    actprop.add_rule("RuleShift2Mult", "analysis");
    actprop.add_rule("RuleShiftPiece", "analysis");
    actprop.add_rule("RuleMultiCollapse", "analysis");
    actprop.add_rule("RuleAliasUpdate", "analysis");
    actprop.add_rule("Rule2Comp2Mult", "analysis");
    actprop.add_rule("RuleSub2Add", "analysis");
    actprop.add_rule("RuleCarryElim", "analysis");
    actprop.add_rule("RuleBxor2NotEqual", "analysis");
    actprop.add_rule("RuleLess2Zero", "analysis");
    actprop.add_rule("RuleLessEqual2Zero", "analysis");
    actprop.add_rule("RuleSLess2Zero", "analysis");
    actprop.add_rule("RuleEqual2Zero", "analysis");
    actprop.add_rule("RuleEqual2Constant", "analysis");
    actprop.add_rule("RuleThreeWayCompare", "analysis");
    actprop.add_rule("RuleXorCollapse", "analysis");
    actprop.add_rule("RuleAddMultCollapse", "analysis");
    actprop.add_rule("RuleCollapseConstants", "analysis");
    actprop.add_rule("RuleTransformCpool", "analysis");
    actprop.add_rule("RulePropagateCopy", "analysis");
    actprop.add_rule("RuleZextEliminate", "analysis");
    actprop.add_rule("RuleSlessToLess", "analysis");
    actprop.add_rule("RuleZextSless", "analysis");
    actprop.add_rule("RuleBitUndistribute", "analysis");
    actprop.add_rule("RuleBooleanUndistribute", "analysis");
    actprop.add_rule("RuleBooleanDedup", "analysis");
    actprop.add_rule("RuleBoolZext", "analysis");
    actprop.add_rule("RuleBooleanNegate", "analysis");
    actprop.add_rule("RuleLogic2Bool", "analysis");
    actprop.add_rule("RuleSubExtComm", "analysis");
    actprop.add_rule("RuleSubCommute", "analysis");
    actprop.add_rule("RuleConcatCommute", "analysis");
    actprop.add_rule("RuleConcatZext", "analysis");
    actprop.add_rule("RuleZextCommute", "analysis");
    actprop.add_rule("RuleZextShiftZext", "analysis");
    actprop.add_rule("RuleShiftAnd", "analysis");
    actprop.add_rule("RuleConcatZero", "analysis");
    actprop.add_rule("RuleConcatLeftShift", "analysis");
    actprop.add_rule("RuleSubZext", "analysis");
    actprop.add_rule("RuleSubCancel", "analysis");
    actprop.add_rule("RuleShiftSub", "analysis");
    actprop.add_rule("RuleHumptyDumpty", "analysis");
    actprop.add_rule("RuleDumptyHump", "analysis");
    actprop.add_rule("RuleHumptyOr", "analysis");
    actprop.add_rule("RuleNegateIdentity", "analysis");
    actprop.add_rule("RuleSubNormal", "analysis");
    actprop.add_rule("RulePositiveDiv", "analysis");
    actprop.add_rule("RuleDivTermAdd", "analysis");
    actprop.add_rule("RuleDivTermAdd2", "analysis");
    actprop.add_rule("RuleDivOpt", "analysis");
    actprop.add_rule("RuleSignForm", "analysis");
    actprop.add_rule("RuleSignForm2", "analysis");
    actprop.add_rule("RuleSignDiv2", "analysis");
    actprop.add_rule("RuleDivChain", "analysis");
    actprop.add_rule("RuleSignNearMult", "analysis");
    actprop.add_rule("RuleModOpt", "analysis");
    actprop.add_rule("RuleSignMod2nOpt", "analysis");
    actprop.add_rule("RuleSignMod2nOpt2", "analysis");
    actprop.add_rule("RuleSignMod2Opt", "analysis");
    actprop.add_rule("RuleSwitchSingle", "analysis");
    actprop.add_rule("RuleCondNegate", "analysis");
    actprop.add_rule("RuleBoolNegate", "analysis");
    actprop.add_rule("RuleLessEqual", "analysis");
    actprop.add_rule("RuleLessNotEqual", "analysis");
    actprop.add_rule("RuleLessOne", "analysis");
    actprop.add_rule("RuleRangeMeld", "analysis");
    actprop.add_rule("RuleFloatRange", "analysis");
    actprop.add_rule("RulePiece2Zext", "analysis");
    actprop.add_rule("RulePiece2Sext", "analysis");
    actprop.add_rule("RulePopcountBoolXor", "analysis");
    actprop.add_rule("RuleXorSwap", "analysis");
    actprop.add_rule("RuleLzcountShiftBool", "analysis");
    actprop.add_rule("RuleFloatSign", "analysis");
    actprop.add_rule("RuleOrCompare", "analysis");
    actprop.add_rule("RuleSubvarAnd", "subvar");
    actprop.add_rule("RuleSubvarSubpiece", "subvar");
    actprop.add_rule("RuleSplitFlow", "subvar");
    actprop.add_rule("RulePtrFlow", "subvar");
    actprop.add_rule("RuleSubvarCompZero", "subvar");
    actprop.add_rule("RuleSubvarShift", "subvar");
    actprop.add_rule("RuleSubvarZext", "subvar");
    actprop.add_rule("RuleSubvarSext", "subvar");
    actprop.add_rule("RuleNegateNegate", "analysis");
    actprop.add_rule("RuleConditionalMove", "conditionalexe");
    actprop.add_rule("RuleOrPredicate", "conditionalexe");
    actprop.add_rule("RuleFuncPtrEncoding", "analysis");
    actprop.add_rule("RuleSubfloatConvert", "floatprecision");
    actprop.add_rule("RuleFloatCast", "floatprecision");
    actprop.add_rule("RuleIgnoreNan", "floatprecision");
    actprop.add_rule("RuleUnsigned2Float", "analysis");
    actprop.add_rule("RuleInt2FloatCollapse", "analysis");
    actprop.add_rule("RulePtraddUndo", "typerecovery");
    actprop.add_rule("RulePtrsubUndo", "typerecovery");
    actprop.add_rule("RuleSegment", "segment");
    actprop.add_rule("RulePiecePathology", "protorecovery");

    actprop.add_rule("RuleDoubleLoad", "doubleload");
    actprop.add_rule("RuleDoubleStore", "doubleprecis");
    actprop.add_rule("RuleDoubleIn", "doubleprecis");
    actprop.add_rule("RuleDoubleOut", "doubleprecis");
    // C++: the architecture's extra_pool_rules are appended here.
    actprop.extra_rules = true;
    actstackstall.add_pool(actprop);
    actstackstall.add_leaf("ActionLaneDivide", "base");
    actstackstall.add_leaf("ActionMultiCse", "analysis");
    actstackstall.add_leaf("ActionShadowVar", "analysis");
    actstackstall.add_leaf("ActionDeindirect", "deindirect");
    actstackstall.add_leaf("ActionStackPtrFlow", "stackptrflow"); // C++ passes `stackspace`
    actmainloop.add_group(actstackstall);
    actmainloop.add_leaf("ActionRedundBranch", "deadcontrolflow");
    actmainloop.add_leaf("ActionBlockStructure", "blockrecovery");
    actmainloop.add_leaf("ActionConstantPtr", "typerecovery");
    let mut actprop2 = PoolSpec::new("oppool2", flags::RULE_REPEATAPPLY);

    actprop2.add_rule("RulePushPtr", "typerecovery");
    actprop2.add_rule("RuleStructOffset0", "typerecovery");
    actprop2.add_rule("RulePtrArith", "typerecovery");
    // C++ (disabled): actprop2->addRule( new RuleIndirectConcat("analysis") );
    actprop2.add_rule("RuleLoadVarnode", "stackvars");
    actprop2.add_rule("RuleStoreVarnode", "stackvars");
    actmainloop.add_pool(actprop2);
    actmainloop.add_leaf("ActionDeterminedBranch", "unreachable");
    actmainloop.add_leaf("ActionUnreachable", "unreachable");
    actmainloop.add_leaf("ActionNodeJoin", "nodejoin");
    actmainloop.add_leaf("ActionConditionalExe", "conditionalexe");
    actmainloop.add_leaf("ActionConditionalConst", "analysis");
    actfullloop.add_group(actmainloop);
    actfullloop.add_leaf("ActionLikelyTrash", "protorecovery");
    actfullloop.add_leaf_flag("ActionDirectWrite", "protorecovery_a", true);
    actfullloop.add_leaf_flag("ActionDirectWrite", "protorecovery_b", false);
    actfullloop.add_leaf("ActionDeadCode", "deadcode");
    actfullloop.add_leaf("ActionDoNothing", "deadcontrolflow");
    actfullloop.add_leaf("ActionSwitchNorm", "switchnorm");
    actfullloop.add_leaf("ActionReturnSplit", "returnsplit");
    actfullloop.add_leaf("ActionUnjustifiedParams", "protorecovery");
    actfullloop.add_leaf("ActionStartTypes", "typerecovery");
    actfullloop.add_leaf("ActionActiveReturn", "protorecovery");
    act.add_group(actfullloop);
    act.add_leaf("ActionMappedLocalSync", "localrecovery");
    act.add_leaf("ActionStartCleanUp", "cleanup");
    let mut actcleanup = PoolSpec::new("cleanup", flags::RULE_REPEATAPPLY);

    actcleanup.add_rule("RuleMultNegOne", "cleanup");
    actcleanup.add_rule("RuleAddUnsigned", "cleanup");
    actcleanup.add_rule("Rule2Comp2Sub", "cleanup");
    actcleanup.add_rule("RuleDumptyHumpLate", "cleanup");
    actcleanup.add_rule("RuleSubRight", "cleanup");
    actcleanup.add_rule("RuleFloatSignCleanup", "cleanup");
    actcleanup.add_rule("RuleExpandLoad", "cleanup");
    actcleanup.add_rule("RulePtrsubCharConstant", "cleanup");
    actcleanup.add_rule("RuleExtensionPush", "cleanup");
    actcleanup.add_rule("RulePieceStructure", "cleanup");
    actcleanup.add_rule("RuleAndStructure", "cleanup");
    actcleanup.add_rule("RuleSplitCopy", "splitcopy");
    actcleanup.add_rule("RuleSplitLoad", "splitpointer");
    actcleanup.add_rule("RuleSplitStore", "splitpointer");
    actcleanup.add_rule("RuleStringCopy", "constsequence");
    actcleanup.add_rule("RuleStringStore", "constsequence");
    actcleanup.add_rule("RuleBitFieldStore", "bitfields");
    actcleanup.add_rule("RuleBitFieldOut", "bitfields");
    actcleanup.add_rule("RuleBitFieldLoad", "bitfields");
    actcleanup.add_rule("RuleBitFieldIn", "bitfields");
    actcleanup.add_rule("RulePullAbsorb", "bitfields");
    actcleanup.add_rule("RuleInsertAbsorb", "bitfields");
    act.add_pool(actcleanup);

    act.add_leaf_flag("ActionPreferComplement", "blockrecovery", true);
    act.add_leaf_flag("ActionStructureTransform", "blockrecovery", true);
    act.add_leaf("ActionNormalizeBranches", "normalizebranches");
    act.add_leaf("ActionAssignHigh", "merge");
    act.add_leaf("ActionMergeRequired", "merge");
    act.add_leaf("ActionMarkExplicit", "merge");
    act.add_leaf("ActionMarkImplied", "merge");
    act.add_leaf("ActionMergeMultiEntry", "merge");
    act.add_leaf("ActionMergeCopy", "merge");
    act.add_leaf("ActionDominantCopy", "merge");
    act.add_leaf("ActionDynamicSymbols", "dynamic");
    act.add_leaf("ActionMarkIndirectOnly", "merge");
    act.add_leaf("ActionMergeAdjacent", "merge");
    act.add_leaf("ActionMergeType", "merge");
    act.add_leaf("ActionHideShadow", "merge");
    act.add_leaf("ActionCopyMarker", "merge");
    act.add_leaf("ActionLateDoNothing", "blockrecovery");
    act.add_leaf("ActionBlockStructure", "blockrecovery");
    act.add_leaf_flag("ActionPreferComplement", "blockrecovery", false);
    act.add_leaf_flag("ActionStructureTransform", "blockrecovery", false);
    act.add_leaf("ActionOutputPrototype", "localrecovery");
    act.add_leaf("ActionInputPrototype", "fixateproto");
    act.add_leaf("ActionMapGlobals", "fixateglobals");
    act.add_leaf("ActionDynamicSymbols", "dynamic");
    act.add_leaf("ActionNameVars", "merge");
    act.add_leaf("ActionSetCasts", "casts");
    act.add_leaf("ActionFinalStructure", "blockrecovery");
    act.add_leaf("ActionPrototypeWarnings", "protorecovery");
    act.add_leaf("ActionStop", "base");
    SpecNode::Group(act)
}
