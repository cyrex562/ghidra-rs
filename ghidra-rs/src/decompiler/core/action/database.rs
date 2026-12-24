//! `ActionGroupList` and `ActionDatabase` (`action.hh/.cc`), with the constructor registry that
//! replaces `Action::clone`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::space::SpaceId;

use super::base::Rule;
use super::spec::{GroupSpec, LeafSpec, PoolSpec, SpecNode};
use super::tree::Action;
use super::universal::{universal_spec, DEFAULT_GROUPS};

/// The name of the *universal* root action (`ActionDatabase::universalname`).
pub const UNIVERSAL_NAME: &str = "universal";

/// The list of groups defining a *root* action (`ActionGroupList`).
///
/// Any rule or leaf action belongs to a group; the actions and rules that belong to any group in
/// this list together form a root action.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionGroupList {
    list: BTreeSet<String>,
}

impl ActionGroupList {
    /// Does the list contain a group (`contains`)?
    pub fn contains(&self, nm: &str) -> bool {
        self.list.contains(nm)
    }

    /// The group names in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.list.iter().map(String::as_str)
    }

    /// Number of groups.
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Is the list empty?
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
}

/// What `universalAction(Architecture *conf)` captured from the architecture.
///
/// The action constructors that take `stackspace` or `conf` in C++ read it from here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchFacts {
    /// The stack space (`getStackSpace`), for `ActionExtraPopSetup` and `ActionStackPtrFlow`.
    pub stack_space: Option<SpaceId>,
    /// The default data space (`getDefaultDataSpace`), for `RulePtrFlow`.
    pub default_data_space: Option<SpaceId>,
    /// `getDefaultDataSpace()->isTruncated()` (`RulePtrFlow::hasTruncations`).
    pub default_data_space_truncated: bool,
}

impl ArchFacts {
    /// Read the facts off an architecture.
    pub fn from_architecture(arch: &Architecture<'_>) -> Self {
        let dflt = arch.default_data_space();
        ArchFacts {
            stack_space: arch.stack_space(),
            default_data_space: Some(dflt),
            default_data_space_truncated: arch.spaces().space(dflt).is_truncated(),
        }
    }
}

/// What a registered constructor is told about the object to build.
#[derive(Debug)]
pub struct BuildCtx<'f> {
    /// The group tag from the spec; the object must report it as its group.
    pub group: &'static str,
    /// The extra `bool` argument of the spec entry, if it has one.
    pub flag: Option<bool>,
    /// What the architecture contributes.
    pub facts: &'f ArchFacts,
}

/// Constructs a leaf action.
pub type ActionCtor = Box<dyn Fn(&BuildCtx<'_>) -> Action + Send + Sync>;
/// Constructs a rule.
pub type RuleCtor = Box<dyn Fn(&BuildCtx<'_>) -> Box<dyn Rule> + Send + Sync>;

/// A CPU specific rule that the architecture adds to the main pool (`Architecture::extra_pool_rules`).
struct ExtraRule {
    group: &'static str,
    ctor: RuleCtor,
}

/// Why building or looking up a root action failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ActionDbError {
    /// `Action group does not exist: ...` (`getGroup`).
    #[error("Action group does not exist: {0}")]
    NoSuchGroup(String),
    /// A root action needs classes whose constructors are not registered (their ports are pending).
    #[error("cannot build action {root}: no constructor registered for {}", .missing.join(", "))]
    MissingMembers {
        /// The root being built.
        root: String,
        /// Every missing class, in tree order.
        missing: Vec<String>,
    },
    /// A registered constructor built an object of a different group than the spec says.
    #[error("constructor of {class} built group {got:?}, the universal action says {expected:?}")]
    GroupMismatch {
        /// The class.
        class: String,
        /// The group in the spec.
        expected: String,
        /// The group the object reported.
        got: String,
    },
    /// The class name is not used by the universal action.
    #[error("{0} is not a member of the universal action")]
    UnknownClass(String),
    /// A constructor is already registered for the class.
    #[error("a constructor for {0} is already registered")]
    DuplicateClass(String),
}

/// Database of root [`Action`]s that can be used to transform a function (`ActionDatabase`).
///
/// Root actions are derived from the universal action, which has every possible sub-action in it,
/// through a grouplist naming the subset of groups to keep. The universal action's structure is
/// the [`SpecNode`] tree of [`universal_spec`]; the constructors for its members are registered
/// with [`register_action`](Self::register_action) / [`register_rule`](Self::register_rule) by the
/// modules that port them.
pub struct ActionDatabase {
    currentactname: String,
    groupmap: BTreeMap<String, ActionGroupList>,
    /// Derived root actions; `None` is a root that came out empty (C++ registers a NULL).
    actionmap: BTreeMap<String, Option<Action>>,
    is_default_groups: bool,
    spec: SpecNode,
    facts: ArchFacts,
    actions: HashMap<String, ActionCtor>,
    rules: HashMap<String, RuleCtor>,
    extra_rules: Vec<ExtraRule>,
}

impl Default for ActionDatabase {
    fn default() -> Self {
        Self::new()
    }
}

/// The universal action's structure, built once.
fn universal_spec_cached() -> &'static SpecNode {
    static SPEC: std::sync::OnceLock<SpecNode> = std::sync::OnceLock::new();
    SPEC.get_or_init(universal_spec)
}

/// The leaf-action classes and the rule classes of the universal action: they never change, and registering the
/// whole library asks for them once per class.
fn universal_classes() -> &'static (std::collections::HashSet<&'static str>, std::collections::HashSet<&'static str>) {
    static CLASSES: std::sync::OnceLock<(std::collections::HashSet<&'static str>, std::collections::HashSet<&'static str>)> =
        std::sync::OnceLock::new();
    CLASSES.get_or_init(|| {
        let spec = universal_spec();
        (spec.leaf_classes().into_iter().collect(), spec.rule_classes().into_iter().collect())
    })
}

impl ActionDatabase {
    /// An empty database over the universal spec (`ActionDatabase::ActionDatabase`).
    pub fn new() -> Self {
        ActionDatabase {
            currentactname: String::new(),
            groupmap: BTreeMap::new(),
            actionmap: BTreeMap::new(),
            is_default_groups: false,
            spec: universal_spec_cached().clone(),
            facts: ArchFacts::default(),
            actions: HashMap::new(),
            rules: HashMap::new(),
            extra_rules: Vec::new(),
        }
    }

    /// The structure of the universal action.
    pub fn spec(&self) -> &SpecNode {
        &self.spec
    }

    // ---- registry ---------------------------------------------------------------------------

    /// Bind a leaf action class named in the universal action to its constructor.
    ///
    /// # Errors
    /// The class is not a leaf of the universal action, or is already registered.
    pub fn register_action(&mut self, class: &str, ctor: ActionCtor) -> Result<(), ActionDbError> {
        if !universal_classes().0.contains(class) {
            return Err(ActionDbError::UnknownClass(class.to_string()));
        }
        if self.actions.contains_key(class) {
            return Err(ActionDbError::DuplicateClass(class.to_string()));
        }
        self.actions.insert(class.to_string(), ctor);
        Ok(())
    }

    /// Bind a rule class named in the universal action to its constructor.
    ///
    /// # Errors
    /// The class is not a rule of the universal action, or is already registered.
    pub fn register_rule(&mut self, class: &str, ctor: RuleCtor) -> Result<(), ActionDbError> {
        if !universal_classes().1.contains(class) {
            return Err(ActionDbError::UnknownClass(class.to_string()));
        }
        if self.rules.contains_key(class) {
            return Err(ActionDbError::DuplicateClass(class.to_string()));
        }
        self.rules.insert(class.to_string(), ctor);
        Ok(())
    }

    /// Add a CPU specific rule to the main pool of the universal action (`extra_pool_rules`).
    /// Roots derived afterwards contain it when `group` is in their grouplist.
    pub fn add_extra_pool_rule(&mut self, group: &'static str, ctor: RuleCtor) {
        self.extra_rules.push(ExtraRule { group, ctor });
    }

    /// The classes of the universal action with no registered constructor, in tree order.
    pub fn unregistered_classes(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        collect_missing(&self.spec, None, &self.actions, &self.rules, &mut out);
        out
    }

    // ---- the C++ interface ------------------------------------------------------------------

    /// Record what the architecture contributes to the universal action and discard every derived
    /// root (`universalAction(conf)`: the tree is rebuilt from the registry on demand). Callers
    /// follow with [`reset_defaults`](Self::reset_defaults).
    pub fn universal_action(&mut self, facts: ArchFacts) {
        self.facts = facts;
        self.actionmap.clear();
    }

    /// Instantiate the whole universal action and register it as the root `"universal"`.
    ///
    /// # Errors
    /// [`ActionDbError::MissingMembers`] unless every member's constructor is registered.
    pub fn build_universal(&mut self) -> Result<&Action, ActionDbError> {
        self.derive_action(UNIVERSAL_NAME)?;
        Ok(self.actionmap.get(UNIVERSAL_NAME).and_then(Option::as_ref).expect("universal is never empty"))
    }

    /// Clear out (possibly altered) root actions, reset the default groups and set the default
    /// root `"decompile"` (`resetDefaults`).
    ///
    /// # Errors
    /// As [`set_current`](Self::set_current).
    pub fn reset_defaults(&mut self) -> Result<(), ActionDbError> {
        let universal = self.actionmap.remove(UNIVERSAL_NAME);
        self.actionmap.clear();
        if let Some(u) = universal {
            self.actionmap.insert(UNIVERSAL_NAME.to_string(), u);
        }
        self.build_default_groups();
        self.set_current("decompile")?;
        Ok(())
    }

    /// (Re)build the default root actions: decompile, jumptable, normalize, paramid, register, firstpass
    /// (`buildDefaultGroups`).
    pub fn build_default_groups(&mut self) {
        if self.is_default_groups {
            return;
        }
        self.groupmap.clear();
        for (name, members) in DEFAULT_GROUPS {
            self.set_group(name, members);
        }
        self.is_default_groups = true;
    }

    /// Are only the default groups set (`isDefaultGroups`)?
    pub fn is_default_groups(&self) -> bool {
        self.is_default_groups
    }

    /// The current root action, `None` if none is set or it came out empty (`getCurrent`).
    pub fn get_current(&self) -> Option<&Action> {
        self.actionmap.get(&self.currentactname).and_then(Option::as_ref)
    }

    /// The current root action, mutably: this is the one applied to functions.
    pub fn get_current_mut(&mut self) -> Option<&mut Action> {
        self.actionmap.get_mut(&self.currentactname).and_then(Option::as_mut)
    }

    /// The name of the current root action (`getCurrentName`).
    pub fn get_current_name(&self) -> &str {
        &self.currentactname
    }

    /// Remove a derived root action from the database and return it, `None` if it was not derived or came
    /// out empty. The caller then owns the instance (a root another action runs on partial functions).
    pub fn take_root(&mut self, name: &str) -> Option<Action> {
        self.actionmap.remove(name).flatten()
    }

    /// A derived root action by name, `None` if it was not derived or came out empty.
    pub fn get_root(&self, name: &str) -> Option<&Action> {
        self.actionmap.get(name).and_then(Option::as_ref)
    }

    /// Get a grouplist by name (`getGroup`).
    ///
    /// # Errors
    /// [`ActionDbError::NoSuchGroup`].
    pub fn get_group(&self, grp: &str) -> Result<&ActionGroupList, ActionDbError> {
        self.groupmap.get(grp).ok_or_else(|| ActionDbError::NoSuchGroup(grp.to_string()))
    }

    /// Set the current root action, deriving it from the universal action through its grouplist if
    /// it does not exist yet (`setCurrent`). The name is recorded even if deriving fails.
    ///
    /// # Errors
    /// The grouplist does not exist, or a member's constructor is not registered.
    pub fn set_current(&mut self, actname: &str) -> Result<Option<&Action>, ActionDbError> {
        self.currentactname = actname.to_string();
        self.derive_action(actname)?;
        Ok(self.get_current())
    }

    /// Add or remove a group of a root action's grouplist and rederive the root (`toggleAction`).
    ///
    /// # Errors
    /// As [`derive_action`](Self::derive_action).
    pub fn toggle_action(&mut self, grp: &str, basegrp: &str, val: bool) -> Result<Option<&Action>, ActionDbError> {
        if val {
            self.add_to_group(grp, basegrp);
        } else {
            self.remove_from_group(grp, basegrp);
        }
        let curgrp = self.get_group(grp)?.clone();
        let newact = self.build_node(&self.spec.clone(), Some(&curgrp), grp, false)?;
        self.actionmap.insert(grp.to_string(), newact);
        Ok(self.actionmap.get(grp).and_then(Option::as_ref))
    }

    /// As [`toggle_action`](Self::toggle_action), but members that have no registered constructor are
    /// left out of the rederived root instead of failing it (the counterpart of
    /// [`derive_action_allow_missing`](Self::derive_action_allow_missing), for as long as ports are pending).
    ///
    /// # Errors
    /// [`ActionDbError::NoSuchGroup`], or a constructor reporting the wrong group.
    pub fn toggle_action_allow_missing(&mut self, grp: &str, basegrp: &str, val: bool) -> Result<Option<&Action>, ActionDbError> {
        if val {
            self.add_to_group(grp, basegrp);
        } else {
            self.remove_from_group(grp, basegrp);
        }
        let curgrp = self.get_group(grp)?.clone();
        let newact = self.build_node(&self.spec.clone(), Some(&curgrp), grp, true)?;
        self.actionmap.insert(grp.to_string(), newact);
        Ok(self.actionmap.get(grp).and_then(Option::as_ref))
    }

    /// (Re)set the grouplist for a root action; the members end at the first empty string
    /// (`setGroup`). Do not use to redefine a root action that has been instantiated.
    pub fn set_group(&mut self, grp: &str, members: &[&str]) {
        let curgrp = self.groupmap.entry(grp.to_string()).or_default();
        curgrp.list.clear();
        for m in members {
            if m.is_empty() {
                break;
            }
            curgrp.list.insert((*m).to_string());
        }
        self.is_default_groups = false;
    }

    /// Copy an existing root action's grouplist under a new name (`cloneGroup`).
    ///
    /// # Errors
    /// [`ActionDbError::NoSuchGroup`] for `oldname`.
    pub fn clone_group(&mut self, oldname: &str, newname: &str) -> Result<(), ActionDbError> {
        let curgrp = self.get_group(oldname)?.clone();
        self.groupmap.insert(newname.to_string(), curgrp);
        self.is_default_groups = false;
        Ok(())
    }

    /// Add a group to a root action's grouplist; `true` if it was not already present (`addToGroup`).
    pub fn add_to_group(&mut self, grp: &str, basegroup: &str) -> bool {
        self.is_default_groups = false;
        self.groupmap.entry(grp.to_string()).or_default().list.insert(basegroup.to_string())
    }

    /// Remove a group from a root action's grouplist; `true` if it was present (`removeFromGroup`).
    pub fn remove_from_group(&mut self, grp: &str, basegrp: &str) -> bool {
        self.is_default_groups = false;
        self.groupmap.entry(grp.to_string()).or_default().list.remove(basegrp)
    }

    /// Is a root action already instantiated under this name (`actionmap.find`)?
    pub fn is_registered(&self, nm: &str) -> bool {
        self.actionmap.contains_key(nm)
    }

    /// Derive a root action from the universal action through the grouplist of the same name, unless
    /// it is already derived (`deriveAction`). The name `"universal"` derives the whole tree.
    ///
    /// # Errors
    /// [`ActionDbError::NoSuchGroup`] or [`ActionDbError::MissingMembers`] (nothing is registered then).
    pub fn derive_action(&mut self, grp: &str) -> Result<(), ActionDbError> {
        if self.actionmap.contains_key(grp) {
            return Ok(()); // Already derived this action
        }
        let spec = self.spec.clone();
        let newact = if grp == UNIVERSAL_NAME {
            self.build_node(&spec, None, grp, false)?
        } else {
            let curgrp = self.get_group(grp)?.clone();
            self.build_node(&spec, Some(&curgrp), grp, false)?
        };
        self.actionmap.insert(grp.to_string(), newact);
        Ok(())
    }

    /// Derive a root action from the registered classes only, leaving out every member of the grouplist
    /// that has no constructor, and return the names of the classes left out, in tree order. Unlike
    /// [`derive_action`](Self::derive_action) this succeeds while ports are pending; it exists so that
    /// the partial pipeline can be run and so that it says exactly what it lacks. The root replaces one
    /// already derived under the name (which is how a full derivation is later redone).
    ///
    /// # Errors
    /// [`ActionDbError::NoSuchGroup`], or a constructor reporting the wrong group.
    pub fn derive_action_allow_missing(&mut self, grp: &str) -> Result<Vec<String>, ActionDbError> {
        let spec = self.spec.clone();
        let curgrp = if grp == UNIVERSAL_NAME { None } else { Some(self.get_group(grp)?.clone()) };
        let mut missing = Vec::new();
        collect_missing(&spec, curgrp.as_ref(), &self.actions, &self.rules, &mut missing);
        let newact = self.build_node(&spec, curgrp.as_ref(), grp, true)?;
        self.actionmap.insert(grp.to_string(), newact);
        Ok(missing)
    }

    // ---- building ---------------------------------------------------------------------------

    /// Build the part of `node` selected by `filter` (`None` selects everything).
    fn build_node(
        &self,
        node: &SpecNode,
        filter: Option<&ActionGroupList>,
        root: &str,
        lenient: bool,
    ) -> Result<Option<Action>, ActionDbError> {
        if !lenient {
            let mut missing = Vec::new();
            collect_missing(node, filter, &self.actions, &self.rules, &mut missing);
            if !missing.is_empty() {
                return Err(ActionDbError::MissingMembers { root: root.to_string(), missing });
            }
        }
        self.build(node, filter, lenient)
    }

    fn build(&self, node: &SpecNode, filter: Option<&ActionGroupList>, lenient: bool) -> Result<Option<Action>, ActionDbError> {
        match node {
            SpecNode::Leaf(l) => self.build_leaf(l, filter, lenient),
            SpecNode::Group(g) => self.build_group(g, filter, lenient),
            SpecNode::Pool(p) => self.build_pool(p, filter, lenient),
        }
    }

    fn build_leaf(&self, l: &LeafSpec, filter: Option<&ActionGroupList>, lenient: bool) -> Result<Option<Action>, ActionDbError> {
        if !selected(filter, l.group) || (lenient && !self.actions.contains_key(l.class)) {
            return Ok(None);
        }
        let ctor = &self.actions[l.class];
        let ac = ctor(&BuildCtx { group: l.group, flag: l.flag, facts: &self.facts });
        if ac.group_name() != l.group {
            return Err(ActionDbError::GroupMismatch {
                class: l.class.to_string(),
                expected: l.group.to_string(),
                got: ac.group_name().to_string(),
            });
        }
        Ok(Some(ac))
    }

    fn build_group(&self, g: &GroupSpec, filter: Option<&ActionGroupList>, lenient: bool) -> Result<Option<Action>, ActionDbError> {
        let mut res: Option<Action> = None;
        for m in &g.members {
            if let Some(ac) = self.build(m, filter, lenient)? {
                let group = res.get_or_insert_with(|| match g.restarts {
                    Some(max) => Action::restart_group(g.flags, g.name, max),
                    None => Action::group(g.flags, g.name),
                });
                group.add_action(ac).expect("a group accepts actions");
            }
        }
        Ok(res)
    }

    fn build_pool(&self, p: &PoolSpec, filter: Option<&ActionGroupList>, lenient: bool) -> Result<Option<Action>, ActionDbError> {
        let mut res: Option<Action> = None;
        let mut add = |rl: Box<dyn Rule>| {
            let pool = res.get_or_insert_with(|| Action::pool(p.flags, p.name));
            pool.add_rule(rl).expect("a pool accepts rules");
        };
        for r in &p.rules {
            if !selected(filter, r.group) || (lenient && !self.rules.contains_key(r.class)) {
                continue;
            }
            let ctx = BuildCtx { group: r.group, flag: None, facts: &self.facts };
            let rl = (self.rules[r.class])(&ctx);
            if rl.base().group() != r.group {
                return Err(ActionDbError::GroupMismatch {
                    class: r.class.to_string(),
                    expected: r.group.to_string(),
                    got: rl.base().group().to_string(),
                });
            }
            add(rl);
        }
        if p.extra_rules {
            for x in &self.extra_rules {
                if selected(filter, x.group) {
                    add((x.ctor)(&BuildCtx { group: x.group, flag: None, facts: &self.facts }));
                }
            }
        }
        Ok(res)
    }
}

fn selected(filter: Option<&ActionGroupList>, group: &str) -> bool {
    filter.map_or(true, |f| f.contains(group))
}

/// Collect, in tree order and once each, the included classes that have no constructor.
fn collect_missing(
    node: &SpecNode,
    filter: Option<&ActionGroupList>,
    actions: &HashMap<String, ActionCtor>,
    rules: &HashMap<String, RuleCtor>,
    out: &mut Vec<String>,
) {
    let mut note = |c: &str| {
        if !out.iter().any(|x| x == c) {
            out.push(c.to_string());
        }
    };
    match node {
        SpecNode::Leaf(l) => {
            if selected(filter, l.group) && !actions.contains_key(l.class) {
                note(l.class);
            }
        }
        SpecNode::Pool(p) => {
            for r in &p.rules {
                if selected(filter, r.group) && !rules.contains_key(r.class) {
                    note(r.class);
                }
            }
        }
        SpecNode::Group(g) => {
            for m in &g.members {
                collect_missing(m, filter, actions, rules, out);
            }
        }
    }
}
