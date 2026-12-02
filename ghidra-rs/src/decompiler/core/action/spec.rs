//! The structure of an action tree as data.
//!
//! C++ builds the *universal* action by running constructors (`ActionDatabase::universalAction`)
//! and derives root actions from it by cloning the members of chosen groups. The Rust port keeps
//! the same information as a [`SpecNode`] tree: names, flags, nesting, order and group tags are
//! data ported now; the constructors that turn a class name into an object arrive with the tasks
//! that port those classes and are bound to the names in the registry of
//! [`ActionDatabase`](super::ActionDatabase).

use std::collections::BTreeSet;

/// A leaf action in the spec: the C++ class, its group tag and an optional boolean argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafSpec {
    /// The C++ class name (`"ActionDeadCode"`), the key of the constructor registry.
    pub class: &'static str,
    /// The group tag passed to the constructor (`getGroup()`).
    pub group: &'static str,
    /// The extra `bool` constructor argument, e.g. `ActionDirectWrite("protorecovery_a", true)`.
    pub flag: Option<bool>,
}

/// A rule in a pool: the C++ class and its group tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    /// The C++ class name (`"RuleCollectTerms"`).
    pub class: &'static str,
    /// The group tag passed to the constructor.
    pub group: &'static str,
}

/// A pool of rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSpec {
    /// The pool's name.
    pub name: &'static str,
    /// The pool's behaviour flags ([`flags`](super::flags)).
    pub flags: u32,
    /// The rules in registration order.
    pub rules: Vec<RuleSpec>,
    /// Whether the architecture's extra (CPU specific) rules are appended to this pool.
    pub extra_rules: bool,
}

/// A group of actions, optionally a restart group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSpec {
    /// The group's name.
    pub name: &'static str,
    /// The group's behaviour flags ([`flags`](super::flags)).
    pub flags: u32,
    /// `Some(max)` for an `ActionRestartGroup` allowing `max` restarts.
    pub restarts: Option<i32>,
    /// The members in application order.
    pub members: Vec<SpecNode>,
}

/// One node of the universal action tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecNode {
    /// A group or restart group.
    Group(GroupSpec),
    /// A pool of rules.
    Pool(PoolSpec),
    /// A leaf action.
    Leaf(LeafSpec),
}

impl GroupSpec {
    /// A plain group (`ActionGroup`).
    pub fn new(name: &'static str, flags: u32) -> Self {
        GroupSpec { name, flags, restarts: None, members: Vec::new() }
    }

    /// A restart group (`ActionRestartGroup`).
    pub fn restart(name: &'static str, flags: u32, max: i32) -> Self {
        GroupSpec { name, flags, restarts: Some(max), members: Vec::new() }
    }

    /// Append a leaf action.
    pub fn add_leaf(&mut self, class: &'static str, group: &'static str) {
        self.members.push(SpecNode::Leaf(LeafSpec { class, group, flag: None }));
    }

    /// Append a leaf action whose constructor takes a `bool`.
    pub fn add_leaf_flag(&mut self, class: &'static str, group: &'static str, flag: bool) {
        self.members.push(SpecNode::Leaf(LeafSpec { class, group, flag: Some(flag) }));
    }

    /// Append a nested group.
    pub fn add_group(&mut self, g: GroupSpec) {
        self.members.push(SpecNode::Group(g));
    }

    /// Append a pool.
    pub fn add_pool(&mut self, p: PoolSpec) {
        self.members.push(SpecNode::Pool(p));
    }
}

impl PoolSpec {
    /// An empty pool.
    pub fn new(name: &'static str, flags: u32) -> Self {
        PoolSpec { name, flags, rules: Vec::new(), extra_rules: false }
    }

    /// Append a rule.
    pub fn add_rule(&mut self, class: &'static str, group: &'static str) {
        self.rules.push(RuleSpec { class, group });
    }
}

impl SpecNode {
    /// The name of a group or pool, the class of a leaf.
    pub fn name(&self) -> &'static str {
        match self {
            SpecNode::Group(g) => g.name,
            SpecNode::Pool(p) => p.name,
            SpecNode::Leaf(l) => l.class,
        }
    }

    /// Every leaf class used, in tree order, without duplicates.
    pub fn leaf_classes(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        self.walk(&mut |n| {
            if let SpecNode::Leaf(l) = n {
                if !out.contains(&l.class) {
                    out.push(l.class);
                }
            }
        });
        out
    }

    /// Every rule class used, in tree order, without duplicates.
    pub fn rule_classes(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        self.walk(&mut |n| {
            if let SpecNode::Pool(p) = n {
                for r in &p.rules {
                    if !out.contains(&r.class) {
                        out.push(r.class);
                    }
                }
            }
        });
        out
    }

    /// Every group tag used by a leaf or rule.
    pub fn group_tags(&self) -> BTreeSet<&'static str> {
        let mut out = BTreeSet::new();
        self.walk(&mut |n| match n {
            SpecNode::Leaf(l) => {
                out.insert(l.group);
            }
            SpecNode::Pool(p) => {
                out.extend(p.rules.iter().map(|r| r.group));
            }
            SpecNode::Group(_) => {}
        });
        out
    }

    fn walk(&self, f: &mut dyn FnMut(&SpecNode)) {
        f(self);
        if let SpecNode::Group(g) = self {
            for m in &g.members {
                m.walk(f);
            }
        }
    }
}
