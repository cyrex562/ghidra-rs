//! The Symbol Tree window (Java `SymbolTreePlugin`, `SymbolTreeProvider`, `SymbolTreeRootNode`, the
//! `nodes` package): the symbols of the program as a tree of six categories (`Imports`, `Exports`,
//! `Functions`, `Labels`, `Classes`, `Namespaces`), each loaded on first use, and large categories
//! grouped by name prefix ([`organize`], Java `OrganizationNode.organize`).
//!
//! # Model
//!
//! [`SymbolTree`] reads the program once into a [`Snapshot`] (a flat list of symbol records, built on
//! `new` and on [`SymbolTree::refresh`]) and builds the nodes from it when a parent is first asked for
//! its children, as `GTreeSlowLoadingNode` does. A node's id is interned by (parent, what it stands
//! for), so a refresh keeps the id of every node that is still there and a renderer can keep what it
//! has expanded or selected.
//!
//! # What differs from Java
//!
//! * The root shows `Global` (Java hides it), and `No Symbol Tree` without a program.
//! * This port keeps no variable symbols, so a function node lists its labels and namespaces but not
//!   its parameters and local variables.
//! * External libraries and locations live in the program's external store rather than in the symbol
//!   table; they give the same `Imports` nodes.
//! * An expanded and a collapsed node share one icon (the model has one icon id per node): the closed one.
//! * A node navigates on activation (double click), as the Program Tree does, when `Navigate on
//!   Outgoing` is on; Java navigates as the selection changes.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, MutexGuard};

use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::symbol::{SymbolTable, SymbolType};

use crate::program_import::LiveProgram;
use crate::view_models::{NodeId, TreeModel};

/// The most nodes of one name an organization group shows before `N more...` (Java `OrganizationNode.MAX_SAME_NAME`).
pub const MAX_SAME_NAME: usize = 10;

/// Java's default `Group Threshold` option: the most children a category or group has before it is
/// organized by name prefix.
pub const DEFAULT_GROUP_THRESHOLD: usize = 200;

/// The name of the options category of the window (Java `SymbolTreePlugin.OPTIONS_CATEGORY`).
pub const OPTIONS_CATEGORY: &str = "Symbol Tree";

/// The name of the group threshold option (Java `SymbolTreePlugin.OPTION_NAME_GROUP_THRESHOLD`).
pub const OPTION_GROUP_THRESHOLD: &str = "Group Threshold";

// ---- OrganizationNode.organize ---------------------------------------------------------------

/// An item of an organized list: a name that stands alone or a group of names with a common prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrgGroup {
    /// The name at this index of the list that was organized.
    Item(usize),
    /// An organization node.
    Group(OrgNode),
}

/// One organization node (Java `OrganizationNode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgNode {
    /// The node's name (`baseName`): the prefix all its children share, or the one name they all have.
    pub name: String,
    /// How many names the group holds (`totalCount`), the ones a `more` node stands for included.
    pub total: usize,
    /// The children, in order. A group of one name repeated holds the first [`MAX_SAME_NAME`] of them.
    pub children: Vec<OrgGroup>,
    /// The count of the `N more...` node that follows the children, when the group holds more of the
    /// same name than it shows (`total - MAX_SAME_NAME`).
    pub more: Option<usize>,
}

impl OrgGroup {
    fn name<'a>(&'a self, names: &'a [String]) -> &'a str {
        match self {
            OrgGroup::Item(i) => &names[*i],
            OrgGroup::Group(g) => &g.name,
        }
    }
}

/// Java `OrganizationNode.organize(list, maxGroupSize, monitor)` over `names`, which are in the order
/// the nodes are to appear in (the caller sorts): the names are returned as they are when there are at
/// most `max_group_size` of them or when no common-prefix partition makes them fewer; otherwise they
/// are partitioned by the first character after their common prefix, a prefix shared by more than
/// one name makes a group, and a group is organized again. A group of more than [`MAX_SAME_NAME`]
/// nodes that all have the same name shows the first [`MAX_SAME_NAME`] and a `more` count.
///
/// Prefixes and lengths are counted in characters (Java counts UTF-16 units, which agree for names
/// outside the supplementary planes).
pub fn organize(names: &[String], max_group_size: usize) -> Vec<OrgGroup> {
    organize_indexes(names, (0..names.len()).collect(), max_group_size)
}

fn organize_indexes(names: &[String], list: Vec<usize>, max_group_size: usize) -> Vec<OrgGroup> {
    let Some(partition) = partition(names, &list, max_group_size) else {
        return list.into_iter().map(OrgGroup::Item).collect();
    };
    let mut children = Vec::new();
    for (prefix, same) in partition {
        if prefix.is_empty() || same.len() == 1 {
            children.extend(same.into_iter().map(OrgGroup::Item));
        } else {
            children.push(OrgGroup::Group(organization_node(names, same, max_group_size)));
        }
    }
    children
}

/// The constructor of `OrganizationNode`.
fn organization_node(names: &[String], list: Vec<usize>, max_group_size: usize) -> OrgNode {
    let total = list.len();
    let mut children = organize_indexes(names, list, max_group_size);
    if children.len() > MAX_SAME_NAME && has_same_name(names, &children) {
        let name = children[0].name(names).to_owned();
        children.truncate(MAX_SAME_NAME);
        return OrgNode { name, total, children, more: Some(total - MAX_SAME_NAME) };
    }
    let size = common_prefix_size(children.iter().map(|c| c.name(names)));
    let name = children[0].name(names).chars().take(size).collect();
    OrgNode { name, total, children, more: None }
}

/// `OrganizationNode.partition`: the names grouped (in order of first appearance) by their prefix one
/// longer than the common one, or `None` when they are few enough or the grouping does not reduce them.
fn partition(names: &[String], list: &[usize], max_group_size: usize) -> Option<Vec<(String, Vec<usize>)>> {
    if list.len() <= max_group_size {
        return None;
    }
    let unique = common_prefix_size(list.iter().map(|&i| names[i].as_str())) + 1;
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for &i in list {
        let name = &names[i];
        let prefix: String = if name.chars().count() <= unique { name.clone() } else { name.chars().take(unique).collect() };
        match at.get(&prefix) {
            Some(&g) => groups[g].1.push(i),
            None => {
                at.insert(prefix.clone(), groups.len());
                groups.push((prefix, vec![i]));
            }
        }
    }
    if groups.len() == 1 || groups.len() >= list.len() {
        return None;
    }
    Some(groups)
}

/// `getCommonPrefixSize(List)`: the length of the longest prefix all the names share.
fn common_prefix_size<'a>(mut names: impl Iterator<Item = &'a str>) -> usize {
    let Some(first) = names.next() else { return 0 };
    let first: Vec<char> = first.chars().collect();
    let mut size = first.len();
    for next in names {
        size = size.min(first.iter().zip(next.chars()).take(size).take_while(|(a, b)| *a == b).count());
    }
    size
}

fn has_same_name(names: &[String], list: &[OrgGroup]) -> bool {
    if list.len() < 2 {
        return false;
    }
    let first = list[0].name(names);
    list.iter().all(|c| c.name(names) == first)
}

// ---- ordering ------------------------------------------------------------------------------------

/// Java `String.compareToIgnoreCase`.
fn compare_ignore_case(a: &str, b: &str) -> Ordering {
    // `Character.toLowerCase(Character.toUpperCase(c))`, a character that has no single-character case form as it is
    fn fold(c: char) -> char {
        let mut upper = c.to_uppercase();
        let upper = match (upper.next(), upper.next()) {
            (Some(u), None) => u,
            _ => c,
        };
        let mut lower = upper.to_lowercase();
        match (lower.next(), lower.next()) {
            (Some(l), None) => l,
            _ => upper,
        }
    }
    let (mut a, mut b) = (a.chars(), b.chars());
    loop {
        match (a.next(), b.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x == y => {}
            (Some(x), Some(y)) => match fold(x).cmp(&fold(y)) {
                Ordering::Equal => {}
                other => return other,
            },
        }
    }
}

// ---- the program's symbols --------------------------------------------------------------------

/// What identifies a symbol of the tree across refreshes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SymbolKey {
    /// A symbol of the symbol table, by id.
    Symbol(i64),
    /// An external library, by name.
    Library(String),
    /// An external location, by its external address.
    Location(u32),
}

/// The kinds of symbol the tree shows (`SymbolNode.createNode`; parameters and local variables are not
/// symbols in this port).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    /// A function.
    Function,
    /// A label.
    Label,
    /// An external library.
    Library,
    /// A namespace.
    Namespace,
    /// A class.
    Class,
}

/// One symbol as the tree shows it.
#[derive(Debug, Clone)]
pub struct SymbolRec {
    /// The symbol's identity.
    pub key: SymbolKey,
    /// A number the order of equal names falls back to (Java `Symbol.getID`).
    pub order_id: i64,
    /// What it is.
    pub kind: SymbolKind,
    /// The node's name (`SymbolNode.getName`: an imported name follows `" / "` its original one).
    pub name: String,
    /// The address of a label or function in memory.
    pub address: Option<u64>,
    /// The namespace it is in (`None`: the global namespace).
    pub parent: Option<SymbolKey>,
    /// Whether it is external (a library or something in one).
    pub external: bool,
    /// Whether it is a thunk.
    pub thunk: bool,
    /// Whether it is pinned.
    pub pinned: bool,
    /// Whether it is the primary symbol of its address.
    pub primary: bool,
}

/// The program's symbols, read once.
#[derive(Debug, Default)]
pub struct Snapshot {
    recs: Vec<SymbolRec>,
    by_key: HashMap<SymbolKey, usize>,
    children: HashMap<Option<SymbolKey>, Vec<usize>>,
    primary_at: HashMap<u64, usize>,
    exports: Vec<usize>,
    /// Whether there is a program behind it.
    has_program: bool,
}

impl Snapshot {
    /// A snapshot of these symbols (and `exports`, the symbols of the external entry points).
    pub fn from_recs(recs: Vec<SymbolRec>, exports: &[SymbolKey]) -> Self {
        let mut snapshot = Snapshot { has_program: true, ..Snapshot::default() };
        for rec in recs {
            let index = snapshot.recs.len();
            snapshot.by_key.insert(rec.key.clone(), index);
            snapshot.children.entry(rec.parent.clone()).or_default().push(index);
            if rec.primary && matches!(rec.kind, SymbolKind::Function | SymbolKind::Label) {
                if let (Some(address), false) = (rec.address, rec.external) {
                    snapshot.primary_at.insert(address, index);
                }
            }
            snapshot.recs.push(rec);
        }
        snapshot.exports = exports.iter().filter_map(|k| snapshot.by_key.get(k).copied()).collect();
        snapshot
    }

    /// Reads the symbols of `program`: the symbol table, the function store (a function's name and
    /// whether it is a thunk) and the external store, each under a read lock, in that order.
    pub fn read(program: &ProgramDB) -> Self {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        let externals = program.get_external_store();
        let externals = externals.read().unwrap_or_else(std::sync::PoisonError::into_inner);

        let function_of_symbol: HashMap<i64, _> = functions.functions().filter_map(|f| Some((f.symbol_id()?, f))).collect();
        let library_symbols: HashMap<i64, String> = {
            let mut it = symbols.get_all_symbols(false);
            let mut libraries = HashMap::new();
            while let Some(s) = it.next_symbol() {
                if s.get_symbol_type() == SymbolType::Library {
                    libraries.insert(s.get_id(), s.get_name().to_owned());
                }
            }
            libraries
        };
        // a symbol's parent: a library symbol is the external store's library of that name
        let parent_key = |parent_id: i64| -> Option<SymbolKey> {
            match parent_id {
                0 => None,
                id => Some(match library_symbols.get(&id) {
                    Some(name) => SymbolKey::Library(name.clone()),
                    None => SymbolKey::Symbol(id),
                }),
            }
        };

        let mut recs = Vec::new();
        let mut it = symbols.get_all_symbols(false);
        while let Some(s) = it.next_symbol() {
            let kind = match s.get_symbol_type() {
                SymbolType::Function => SymbolKind::Function,
                SymbolType::Label => SymbolKind::Label,
                SymbolType::Namespace => SymbolKind::Namespace,
                SymbolType::Class => SymbolKind::Class,
                SymbolType::Library => continue, // the external store's libraries stand for them
                _ => continue,
            };
            let function = function_of_symbol.get(&s.get_id());
            let name = match function {
                Some(f) => functions.function_name(f.id(), &symbols, &externals).unwrap_or_else(|| s.get_name().to_owned()),
                None => s.get_name().to_owned(),
            };
            let address = s.get_address();
            recs.push(SymbolRec {
                key: SymbolKey::Symbol(s.get_id()),
                order_id: s.get_id(),
                kind,
                name,
                address: (matches!(kind, SymbolKind::Function | SymbolKind::Label) && address.is_memory_address())
                    .then(|| address.offset() as u64),
                parent: parent_key(s.get_parent_id()),
                external: false,
                thunk: function.is_some_and(|f| f.is_thunk()),
                pinned: s.is_pinned(),
                primary: s.is_primary(),
            });
        }
        for (ordinal, library) in externals.libraries().enumerate() {
            recs.push(SymbolRec {
                key: SymbolKey::Library(library.name().to_owned()),
                order_id: -(ordinal as i64) - 1,
                kind: SymbolKind::Library,
                name: library.name().to_owned(),
                address: None,
                parent: None,
                external: true,
                thunk: false,
                pinned: false,
                primary: true,
            });
            for location in externals.locations_in_library(library.name()) {
                let label = location.label().unwrap_or_default();
                let name = match location.original_imported_name() {
                    Some(original) => format!("{label} / {original}"),
                    None => label.to_owned(),
                };
                recs.push(SymbolRec {
                    key: SymbolKey::Location(location.ext_addr()),
                    order_id: -1_000_000 - i64::from(location.ext_addr()),
                    kind: if location.is_function() { SymbolKind::Function } else { SymbolKind::Label },
                    name,
                    address: None,
                    parent: Some(match location.namespace_id() {
                        Some(namespace) => SymbolKey::Symbol(namespace),
                        None => SymbolKey::Library(library.name().to_owned()),
                    }),
                    external: true,
                    thunk: false,
                    pinned: false,
                    primary: true,
                });
            }
        }
        // the symbols of the external entry points: the primary symbol of each
        let mut exports = Vec::new();
        for address in symbols.get_external_entry_point_iterator() {
            if let Ok(Some(symbol)) = symbols.get_primary_symbol(&address) {
                if !symbol.is_dynamic() {
                    exports.push(SymbolKey::Symbol(symbol.get_id()));
                }
            }
        }
        Snapshot::from_recs(recs, &exports)
    }

    fn rec(&self, key: &SymbolKey) -> Option<&SymbolRec> {
        self.by_key.get(key).map(|&i| &self.recs[i])
    }

    /// The symbols in namespace `parent`.
    fn in_namespace(&self, parent: &Option<SymbolKey>) -> &[usize] {
        self.children.get(parent).map_or(&[], Vec::as_slice)
    }

    /// `Namespace.getName(true)` of the namespace `parent`.
    fn namespace_path(&self, parent: &Option<SymbolKey>) -> String {
        let mut names = Vec::new();
        let mut at = parent.clone();
        while let Some(key) = at {
            let Some(rec) = self.rec(&key) else { break };
            names.push(rec.name.as_str());
            at = rec.parent.clone();
            if names.len() > 64 {
                break;
            }
        }
        if names.is_empty() {
            return "Global".to_owned();
        }
        names.reverse();
        names.join("::")
    }

    /// `SymbolNode.compareTo`: by name ignoring case, then by name with the lower case first, then by
    /// `SymbolTreeNode.SYMBOL_COMPARATOR` (the same symbol, address, namespace path, id).
    fn compare(&self, a: usize, b: usize) -> Ordering {
        let (a, b) = (&self.recs[a], &self.recs[b]);
        compare_ignore_case(&a.name, &b.name)
            .then_with(|| b.name.cmp(&a.name))
            .then_with(|| {
                // `(int) (s1.getID() - s2.getID())`
                let id = (a.order_id.wrapping_sub(b.order_id)) as i32;
                if id == 0 {
                    return Ordering::Equal;
                }
                let rank = |r: &SymbolRec| match (r.address, r.external) {
                    (Some(address), _) => (0u8, address),
                    (None, true) => (1, 0),
                    (None, false) => (2, 0),
                };
                rank(a)
                    .cmp(&rank(b))
                    .then_with(|| self.namespace_path(&a.parent).cmp(&self.namespace_path(&b.parent)))
                    .then_with(|| id.cmp(&0))
            })
    }

    /// `LibrarySymbolNode`'s comparator: external locations named `Ordinal_N` by N, then as symbols.
    fn compare_in_library(&self, a: usize, b: usize) -> Ordering {
        const ORDINAL: &str = "Ordinal_";
        let (ra, rb) = (&self.recs[a], &self.recs[b]);
        let ordinal = |r: &SymbolRec| {
            let location = matches!(r.key, SymbolKey::Location(_));
            r.name.strip_prefix(ORDINAL).filter(|_| location).and_then(|n| n.parse::<i32>().ok())
        };
        match (ordinal(ra), ordinal(rb)) {
            (Some(x), Some(y)) => x.cmp(&y),
            _ => self.compare(a, b),
        }
    }
}

// ---- the tree --------------------------------------------------------------------------------------

/// The six categories of the root, in order (`SymbolTreeRootNode.generateChildren`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Category {
    Imports,
    Exports,
    Functions,
    Labels,
    Classes,
    Namespaces,
}

const CATEGORIES: [Category; 6] =
    [Category::Imports, Category::Exports, Category::Functions, Category::Labels, Category::Classes, Category::Namespaces];

impl Category {
    fn name(self) -> &'static str {
        match self {
            Category::Imports => "Imports",
            Category::Exports => "Exports",
            Category::Functions => "Functions",
            Category::Labels => "Labels",
            Category::Classes => "Classes",
            Category::Namespaces => "Namespaces",
        }
    }

    /// The closed-folder icon of the category node.
    fn icon(self) -> &'static str {
        match self {
            Category::Imports => "icon.plugin.symboltree.node.category.imports.closed",
            Category::Exports => "icon.plugin.symboltree.node.category.exports.closed",
            Category::Functions => "icon.plugin.symboltree.node.category.function.closed",
            Category::Labels => "icon.plugin.symboltree.node.category.label.closed",
            Category::Classes => "icon.plugin.symboltree.node.category.classes.closed",
            Category::Namespaces => "icon.plugin.symboltree.node.category.namespace.closed",
        }
    }
}

/// What a node stands for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum NodeKind {
    Root,
    Category(Category),
    Symbol(SymbolKey),
    /// An organization node, by its name.
    Group(String),
    /// The `N more...` node of a group.
    More,
}

#[derive(Debug)]
struct Node {
    kind: NodeKind,
    /// The text of a group or `more` node (the count is not part of what makes it the same node).
    text: String,
    parent: Option<NodeId>,
    /// `None` until the children are first asked for.
    children: Option<Vec<NodeId>>,
}

#[derive(Debug, Default)]
struct Arena {
    nodes: Vec<Node>,
    /// The node of (parent, kind): ids survive a refresh.
    interned: HashMap<(Option<NodeId>, NodeKind), NodeId>,
}

impl Arena {
    fn intern(&mut self, parent: Option<NodeId>, kind: NodeKind, text: String) -> NodeId {
        if let Some(&id) = self.interned.get(&(parent, kind.clone())) {
            self.nodes[id.0 as usize].text = text;
            return id;
        }
        let id = NodeId(self.nodes.len() as u64);
        self.nodes.push(Node { kind: kind.clone(), text, parent, children: None });
        self.interned.insert((parent, kind), id);
        id
    }
}

/// The navigation toggles of the window (Java `NavigateOnIncomingAction`, `NavigateOnOutgoingActon`),
/// shared with their actions.
#[derive(Debug, Clone)]
pub struct Navigation {
    /// Select the symbol of the current location.
    pub incoming: Arc<AtomicBool>,
    /// Go to the location of the activated symbol.
    pub outgoing: Arc<AtomicBool>,
}

impl Navigation {
    /// Java's defaults: incoming off, outgoing on.
    pub fn new() -> Self {
        Self { incoming: Arc::new(AtomicBool::new(false)), outgoing: Arc::new(AtomicBool::new(true)) }
    }
}

impl Default for Navigation {
    fn default() -> Self {
        Self::new()
    }
}

/// The Symbol Tree model: see the module docs.
pub struct SymbolTree {
    snapshot: Arc<Snapshot>,
    threshold: usize,
    arena: RefCell<Arena>,
    navigation: Navigation,
}

impl SymbolTree {
    /// The tree of `live`'s symbols, or the empty tree without a program (`No Symbol Tree`).
    pub fn new(live: Option<&LiveProgram>) -> Self {
        let snapshot = live.map_or_else(Snapshot::default, |live| Snapshot::read(live.program()));
        Self::from_snapshot(snapshot)
    }

    /// The tree of `snapshot`.
    pub fn from_snapshot(snapshot: Snapshot) -> Self {
        let tree = Self {
            snapshot: Arc::new(snapshot),
            threshold: DEFAULT_GROUP_THRESHOLD,
            arena: RefCell::new(Arena::default()),
            navigation: Navigation::new(),
        };
        tree.root_node();
        tree
    }

    /// Reads the program again: every node loaded builds its children again the next time they are
    /// asked for, and a node that is still there keeps its id (Java `reloadTree`).
    pub fn refresh(&mut self, live: &LiveProgram) {
        let snapshot = Snapshot::read(live.program());
        self.set_snapshot(snapshot);
    }

    /// Shows `snapshot` in place of the symbols it has: the nodes build their children again.
    pub fn set_snapshot(&mut self, snapshot: Snapshot) {
        self.snapshot = Arc::new(snapshot);
        self.reload();
    }

    /// Sets the group threshold (Java `Group Threshold`) and rebuilds the groups.
    pub fn set_group_threshold(&mut self, threshold: usize) {
        self.threshold = threshold;
        self.reload();
    }

    /// The navigation toggles.
    pub fn navigation(&self) -> &Navigation {
        &self.navigation
    }

    fn reload(&mut self) {
        for node in &mut self.arena.get_mut().nodes {
            node.children = None;
        }
        self.root_node();
    }

    fn root_node(&self) -> NodeId {
        let text = if self.snapshot.has_program { "Global" } else { "No Symbol Tree" };
        self.arena.borrow_mut().intern(None, NodeKind::Root, text.to_owned())
    }

    fn kind_of(&self, node: NodeId) -> Option<NodeKind> {
        self.arena.borrow().nodes.get(node.0 as usize).map(|n| n.kind.clone())
    }

    /// Builds the children of `node` when they have not been asked for yet.
    fn load(&self, node: NodeId) {
        let Some(kind) = self.kind_of(node) else { return };
        if self.arena.borrow().nodes[node.0 as usize].children.is_some() {
            return;
        }
        let children = match &kind {
            NodeKind::Root if self.snapshot.has_program => {
                let mut arena = self.arena.borrow_mut();
                CATEGORIES.iter().map(|&c| arena.intern(Some(node), NodeKind::Category(c), c.name().to_owned())).collect()
            }
            NodeKind::Category(category) => self.category_children(node, *category),
            NodeKind::Symbol(key) => self.symbol_children(node, key),
            _ => Vec::new(),
        };
        self.arena.borrow_mut().nodes[node.0 as usize].children = Some(children);
    }

    /// `SymbolCategoryNode.generateChildren`: the category's symbols sorted, then organized
    /// (`Exports` is only sorted).
    fn category_children(&self, node: NodeId, category: Category) -> Vec<NodeId> {
        let snap = &self.snapshot;
        let global = snap.in_namespace(&None);
        let mut list: Vec<usize> = match category {
            Category::Imports => global.iter().copied().filter(|&i| snap.recs[i].kind == SymbolKind::Library).collect(),
            Category::Exports => snap.exports.clone(),
            Category::Functions => global.iter().copied().filter(|&i| snap.recs[i].kind == SymbolKind::Function && !snap.recs[i].external).collect(),
            Category::Labels => global.iter().copied().filter(|&i| snap.recs[i].kind == SymbolKind::Label && !snap.recs[i].external).collect(),
            Category::Classes => (0..snap.recs.len()).filter(|&i| snap.recs[i].kind == SymbolKind::Class).collect(),
            Category::Namespaces => global.iter().copied().filter(|&i| snap.recs[i].kind == SymbolKind::Namespace).collect(),
        };
        list.sort_by(|&a, &b| snap.compare(a, b));
        if category == Category::Exports {
            return self.symbol_nodes(node, &list);
        }
        let names: Vec<String> = list.iter().map(|&i| snap.recs[i].name.clone()).collect();
        self.org_nodes(node, &list, &organize(&names, self.threshold))
    }

    /// `SymbolNode.generateChildren`: the symbols in the node's namespace, in the order of its
    /// children comparator.
    fn symbol_children(&self, node: NodeId, key: &SymbolKey) -> Vec<NodeId> {
        let snap = &self.snapshot;
        let Some(rec) = snap.rec(key) else { return Vec::new() };
        if rec.kind == SymbolKind::Label {
            return Vec::new();
        }
        let mut list: Vec<usize> = snap.in_namespace(&Some(key.clone())).to_vec();
        if rec.kind == SymbolKind::Library {
            list.sort_by(|&a, &b| snap.compare_in_library(a, b));
        } else {
            list.sort_by(|&a, &b| snap.compare(a, b));
        }
        self.symbol_nodes(node, &list)
    }

    fn symbol_nodes(&self, parent: NodeId, list: &[usize]) -> Vec<NodeId> {
        let mut arena = self.arena.borrow_mut();
        list.iter().map(|&i| arena.intern(Some(parent), NodeKind::Symbol(self.snapshot.recs[i].key.clone()), String::new())).collect()
    }

    /// The nodes of an organized list (`list[i]` is the symbol of `OrgGroup::Item(i)`); the children of
    /// a group are built at once, as Java's constructor builds them.
    fn org_nodes(&self, parent: NodeId, list: &[usize], groups: &[OrgGroup]) -> Vec<NodeId> {
        let mut out = Vec::with_capacity(groups.len());
        for group in groups {
            match group {
                OrgGroup::Item(i) => {
                    let key = self.snapshot.recs[list[*i]].key.clone();
                    out.push(self.arena.borrow_mut().intern(Some(parent), NodeKind::Symbol(key), String::new()));
                }
                OrgGroup::Group(g) => {
                    let id = self.arena.borrow_mut().intern(Some(parent), NodeKind::Group(g.name.clone()), g.name.clone());
                    let mut children = self.org_nodes(id, list, &g.children);
                    if let Some(count) = g.more {
                        children.push(self.arena.borrow_mut().intern(Some(id), NodeKind::More, format!("{count} more...")));
                    }
                    self.arena.borrow_mut().nodes[id.0 as usize].children = Some(children);
                    out.push(id);
                }
            }
        }
        out
    }

    fn rec_of(&self, node: NodeId) -> Option<&SymbolRec> {
        match self.kind_of(node)? {
            NodeKind::Symbol(key) => self.snapshot.rec(&key),
            _ => None,
        }
    }

    // ---- finding a symbol (SymbolTreeRootNode.findSymbolTreeNode) -----------------------------

    /// The node of the primary symbol at `address` (what `Navigate on Incoming` selects), searched
    /// where Java searches for it. `None` when no symbol of the tree is there.
    pub fn node_for_address(&self, address: u64) -> Option<NodeId> {
        let index = *self.snapshot.primary_at.get(&address)?;
        self.node_for_symbol(index)
    }

    /// The node of the symbol `index` of the snapshot.
    fn node_for_symbol(&self, index: usize) -> Option<NodeId> {
        let snap = &self.snapshot;
        let rec = &snap.recs[index];
        let root = self.root_node();
        self.load(root);
        let category = |c: Category| {
            let arena = self.arena.borrow();
            arena.nodes[root.0 as usize].children.as_ref()?.iter().copied().find(|&n| arena.nodes[n.0 as usize].kind == NodeKind::Category(c))
        };
        let order: &[Category] = match rec.kind {
            _ if rec.external => &[Category::Imports],
            SymbolKind::Function => &[Category::Functions, Category::Classes, Category::Namespaces],
            SymbolKind::Label => &[Category::Labels, Category::Namespaces, Category::Classes, Category::Functions],
            SymbolKind::Class => &[Category::Classes],
            SymbolKind::Namespace | SymbolKind::Library => &[Category::Namespaces],
        };
        order.iter().find_map(|&c| self.find_in_category(category(c)?, c, index))
    }

    /// The chain of namespaces `rec` is in, outermost first.
    fn ancestors(&self, rec: &SymbolRec) -> Vec<usize> {
        let mut chain = Vec::new();
        let mut at = rec.parent.clone();
        while let Some(key) = at {
            let Some(&i) = self.snapshot.by_key.get(&key) else { break };
            chain.push(i);
            at = self.snapshot.recs[i].parent.clone();
            if chain.len() > 64 {
                break;
            }
        }
        chain.reverse();
        chain
    }

    fn find_in_category(&self, category: NodeId, which: Category, index: usize) -> Option<NodeId> {
        let snap = &self.snapshot;
        let rec = &snap.recs[index];
        let chain = self.ancestors(rec);
        match which {
            Category::Imports => {
                // the library, the namespaces inside it, then the symbol
                if rec.kind != SymbolKind::Library && chain.first().map(|&i| snap.recs[i].kind) != Some(SymbolKind::Library) {
                    return None;
                }
                let mut at = category;
                for &namespace in &chain {
                    at = self.find_child(at, namespace)?;
                }
                self.find_child(at, index)
            }
            Category::Functions => {
                if rec.kind == SymbolKind::Function && rec.parent.is_none() {
                    return self.find_child(category, index);
                }
                // a symbol in a function: find the function, then the symbol among its children
                let &function = chain.first().filter(|&&i| snap.recs[i].kind == SymbolKind::Function)?;
                let mut at = self.find_child(category, function)?;
                for &namespace in &chain[1..] {
                    at = self.find_child(at, namespace)?;
                }
                self.find_child(at, index)
            }
            Category::Namespaces => {
                // the namespaces (and classes) down to the symbol's own, from the global namespace
                let mut at = category;
                for &namespace in &chain {
                    at = self.find_child(at, namespace)?;
                }
                self.find_child(at, index)
            }
            Category::Classes => {
                if rec.kind == SymbolKind::Class || rec.parent.is_none() {
                    // a class lives flat at the top
                    if rec.kind == SymbolKind::Class {
                        return self.find_child(category, index);
                    }
                    return None;
                }
                // every class the symbol is in is a candidate; the first by name is the one
                let mut candidates: Vec<(usize, NodeId, usize)> = Vec::new();
                for (at, &i) in chain.iter().enumerate() {
                    if snap.recs[i].kind != SymbolKind::Class {
                        continue;
                    }
                    if let Some(top) = self.find_child(category, i) {
                        candidates.push((i, top, at));
                    }
                }
                candidates.sort_by(|a, b| snap.compare(a.0, b.0));
                let (_, top, at) = *candidates.first()?;
                let mut node = top;
                for &namespace in &chain[at + 1..] {
                    node = self.find_child(node, namespace)?;
                }
                self.find_child(node, index)
            }
            Category::Exports | Category::Labels => {
                if rec.kind == SymbolKind::Label && rec.parent.is_none() {
                    self.find_child(category, index)
                } else {
                    None
                }
            }
        }
    }

    /// The child of `parent` that stands for symbol `index`, looked for inside organization groups whose
    /// name starts the symbol's name (`SymbolTreeNode.findSymbolTreeNode`, `OrganizationNode`'s `more` case).
    fn find_child(&self, parent: NodeId, index: usize) -> Option<NodeId> {
        let rec = &self.snapshot.recs[index];
        self.load(parent);
        let children = self.arena.borrow().nodes[parent.0 as usize].children.clone()?;
        for child in children {
            let kind = self.kind_of(child)?;
            match kind {
                NodeKind::Symbol(key) if key == rec.key => return Some(child),
                NodeKind::Group(base) if rec.name.starts_with(&base) => {
                    if let Some(found) = self.find_child(child, index) {
                        return Some(found);
                    }
                    // all the group's symbols have one name: the ones not shown are its `more` node
                    let more = self.arena.borrow().nodes[child.0 as usize]
                        .children
                        .as_ref()
                        .and_then(|c| c.last().copied())
                        .filter(|&m| self.kind_of(m) == Some(NodeKind::More));
                    if let (Some(more), true) = (more, rec.name == base) {
                        return Some(more);
                    }
                }
                _ => {}
            }
        }
        None
    }
}

impl TreeModel for SymbolTree {
    fn root(&self) -> NodeId {
        self.root_node()
    }

    fn child_count(&self, node: NodeId) -> usize {
        self.load(node);
        self.arena.borrow().nodes.get(node.0 as usize).and_then(|n| n.children.as_ref()).map_or(0, Vec::len)
    }

    fn child(&self, node: NodeId, index: usize) -> NodeId {
        self.load(node);
        self.arena.borrow().nodes.get(node.0 as usize).and_then(|n| n.children.as_ref()).and_then(|c| c.get(index)).copied().unwrap_or(node)
    }

    fn parent(&self, node: NodeId) -> Option<NodeId> {
        self.arena.borrow().nodes.get(node.0 as usize).and_then(|n| n.parent)
    }

    fn label(&self, node: NodeId) -> String {
        let arena = self.arena.borrow();
        let Some(n) = arena.nodes.get(node.0 as usize) else { return String::new() };
        match &n.kind {
            NodeKind::Symbol(key) => self.snapshot.rec(key).map(|r| r.name.clone()).unwrap_or_default(),
            _ => n.text.clone(),
        }
    }

    fn icon(&self, node: NodeId) -> Option<String> {
        let kind = self.kind_of(node)?;
        let id = match kind {
            NodeKind::Root => "icon.plugin.symboltree.node.root",
            NodeKind::Category(c) => c.icon(),
            NodeKind::Group(_) => "icon.plugin.symboltree.node.organization.closed",
            NodeKind::More => "icon.make.selection",
            NodeKind::Symbol(key) => {
                let rec = self.snapshot.rec(&key)?;
                match rec.kind {
                    SymbolKind::Function if rec.external => "icon.plugin.symboltree.node.function.external",
                    SymbolKind::Function if rec.thunk => "icon.plugin.symboltree.node.function.thunk",
                    SymbolKind::Function => "icon.plugin.symboltree.node.function",
                    SymbolKind::Label if rec.external => "icon.plugin.symboltree.node.code.external",
                    SymbolKind::Label if rec.pinned => "icon.plugin.symboltree.node.code.pinned",
                    SymbolKind::Label => "icon.plugin.symboltree.node.code",
                    SymbolKind::Library => "icon.plugin.symboltree.node.library",
                    SymbolKind::Namespace => "icon.plugin.symboltree.node.namespace",
                    SymbolKind::Class => "icon.plugin.symboltree.node.class",
                }
            }
        };
        Some(id.to_owned())
    }

    /// A label or function in memory goes to its address (`SymbolTreeProvider.maybeGoToSymbol`: not
    /// a namespace, class or library), when `Navigate on Outgoing` is on.
    fn location(&self, node: NodeId) -> Option<u64> {
        if !self.navigation.outgoing.load(AtomicOrdering::Relaxed) {
            return None;
        }
        self.rec_of(node).filter(|r| !r.external).and_then(|r| r.address)
    }

    fn is_leaf(&self, node: NodeId) -> bool {
        match self.kind_of(node) {
            Some(NodeKind::Symbol(key)) if self.snapshot.rec(&key).is_some_and(|r| r.kind == SymbolKind::Label) => true,
            Some(NodeKind::More) => true,
            // the root of a program and its categories are folders, loaded when opened
            Some(NodeKind::Category(_)) => false,
            Some(NodeKind::Root) => !self.snapshot.has_program,
            _ => self.child_count(node) == 0,
        }
    }
}

// ---- sharing ---------------------------------------------------------------------------------------

/// A [`SymbolTree`] shared between its window and the code that refreshes it.
#[derive(Clone)]
pub struct SymbolTreeHandle(Arc<Mutex<SymbolTree>>);

impl SymbolTreeHandle {
    /// Shares `tree`.
    pub fn new(tree: SymbolTree) -> Self {
        Self(Arc::new(Mutex::new(tree)))
    }

    fn lock(&self) -> MutexGuard<'_, SymbolTree> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// [`SymbolTree::refresh`], reading the program before taking hold of the tree.
    pub fn refresh(&self, live: &LiveProgram) {
        let snapshot = Snapshot::read(live.program());
        self.lock().set_snapshot(snapshot);
    }

    /// [`SymbolTree::set_group_threshold`].
    pub fn set_group_threshold(&self, threshold: usize) {
        self.lock().set_group_threshold(threshold);
    }

    /// [`SymbolTree::node_for_address`].
    pub fn node_for_address(&self, address: u64) -> Option<NodeId> {
        self.lock().node_for_address(address)
    }

    /// [`SymbolTree::navigation`].
    pub fn navigation(&self) -> Navigation {
        self.lock().navigation().clone()
    }
}

impl TreeModel for SymbolTreeHandle {
    fn root(&self) -> NodeId {
        self.lock().root()
    }
    fn child_count(&self, node: NodeId) -> usize {
        self.lock().child_count(node)
    }
    fn child(&self, node: NodeId, index: usize) -> NodeId {
        self.lock().child(node, index)
    }
    fn parent(&self, node: NodeId) -> Option<NodeId> {
        self.lock().parent(node)
    }
    fn label(&self, node: NodeId) -> String {
        self.lock().label(node)
    }
    fn icon(&self, node: NodeId) -> Option<String> {
        self.lock().icon(node)
    }
    fn location(&self, node: NodeId) -> Option<u64> {
        self.lock().location(node)
    }
    fn is_leaf(&self, node: NodeId) -> bool {
        self.lock().is_leaf(node)
    }
}

/// A tree of `count` labels `a000`, `a001`, ... at global addresses, for tests of the window's wiring.
#[cfg(test)]
pub(crate) fn labels_tree(count: i64) -> SymbolTree {
    let recs = (0..count)
        .map(|i| SymbolRec {
            key: SymbolKey::Symbol(1 + i),
            order_id: 1 + i,
            kind: SymbolKind::Label,
            name: format!("a{i:03}"),
            address: Some(0x1000 + i as u64),
            parent: None,
            external: false,
            thunk: false,
            pinned: false,
            primary: true,
        })
        .collect();
    SymbolTree::from_snapshot(Snapshot::from_recs(recs, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    /// The name of every top-level result of `organize` (an item is its own name).
    fn top(list: &[String], result: &[OrgGroup]) -> Vec<String> {
        result.iter().map(|g| g.name(list).to_owned()).collect()
    }

    fn group(g: &OrgGroup) -> &OrgNode {
        match g {
            OrgGroup::Group(g) => g,
            OrgGroup::Item(i) => panic!("item {i}, not a group"),
        }
    }

    // ---- organize: the cases of Java's OrganizationNodeTest -------------------------------

    #[test]
    fn organize_does_nothing_at_or_below_the_max_group_size() {
        let list = names(&["AAA", "AAB", "AAB", "AABA", "BBA", "BBB", "BBC", "CCC", "DDD"]);
        let all_items: Vec<OrgGroup> = (0..list.len()).map(OrgGroup::Item).collect();
        assert_eq!(organize(&list, 10), all_items);
        assert_ne!(organize(&list, 5), all_items);
    }

    #[test]
    fn organize_partitions_by_the_first_character_after_the_common_prefix() {
        let list = names(&["AAA", "AAB", "AAC", "BBA", "BBB", "BBC", "CCC", "DDD"]);
        let result = organize(&list, 5);
        assert_eq!(top(&list, &result), ["AA", "BB", "CCC", "DDD"]);
        let aa = group(&result[0]);
        assert_eq!((aa.total, aa.children.len(), aa.more), (3, 3, None));
        assert_eq!(top(&list, &aa.children), ["AAA", "AAB", "AAC"]);
        assert_eq!(group(&result[1]).children.len(), 3);
        // names that are alone in their prefix stay items
        assert_eq!(result[2], OrgGroup::Item(6));
    }

    #[test]
    fn organize_nests_groups() {
        let list = names(&["A", "B", "CAA", "CAB", "CAC", "CAD", "CAE", "CAF", "CBA"]);
        let result = organize(&list, 5);
        assert_eq!(top(&list, &result), ["A", "B", "C"]);
        let c = group(&result[2]);
        assert_eq!(top(&list, &c.children), ["CA", "CBA"]);
        let ca = group(&c.children[0]);
        assert_eq!((ca.children.len(), ca.total), (6, 6));
        assert_eq!(ca.children[0], OrgGroup::Item(2));
        assert_eq!(ca.children[5], OrgGroup::Item(7));
    }

    #[test]
    fn organize_keeps_the_order_it_is_given_and_tells_cases_apart() {
        // Java's testInsertNodeMixedCase: the case-insensitive and the case-sensitive prefixes are different groups
        let list = names(&["Aaa", "AAa", "Aab", "AAb", "AAc", "Aac", "AAd", "Aad", "AAe", "Aae", "AAf", "Aaf", "Z"]);
        let result = organize(&list, 3);
        assert_eq!(top(&list, &result), ["A", "Z"]);
        let a = group(&result[0]);
        assert_eq!(top(&list, &a.children), ["Aa", "AA"], "first seen first");
        assert_eq!((group(&a.children[0]).children.len(), group(&a.children[1]).children.len()), (6, 6));
    }

    #[test]
    fn many_nodes_of_one_name_show_ten_and_a_more_node() {
        let mut list = vec!["A".to_owned()];
        list.extend(std::iter::repeat("DUP".to_owned()).take(21));
        let result = organize(&list, 5);
        assert_eq!(top(&list, &result), ["A", "DUP"]);
        let dup = group(&result[1]);
        assert_eq!((dup.children.len(), dup.total, dup.more), (MAX_SAME_NAME, 21, Some(11)));
    }

    #[test]
    fn a_group_inside_a_group_with_a_more_node() {
        // Java's testRemoveNotShownNode: the "D" group holds D1, D2 and the DUPs
        let mut list = names(&["A", "D1", "D2"]);
        list.extend(std::iter::repeat("DUP".to_owned()).take(21));
        let result = organize(&list, 5);
        assert_eq!(top(&list, &result), ["A", "D"]);
        let d = group(&result[1]);
        assert_eq!(top(&list, &d.children), ["D1", "D2", "DUP"]);
        let dup = group(&d.children[2]);
        assert_eq!((dup.children.len(), dup.more), (MAX_SAME_NAME, Some(11)));
    }

    #[test]
    fn a_group_that_holds_one_prefix_is_not_made() {
        // every name starts the same way and there is one name per next character: nothing to partition
        let list = names(&["xa", "xb", "xc", "xd", "xe", "xf"]);
        // the partition has as many groups as names (no reduction), so the names stay as they are
        assert_eq!(organize(&list, 3), (0..6).map(OrgGroup::Item).collect::<Vec<_>>());
    }

    #[test]
    fn organize_three_hundred_names_with_the_default_threshold() {
        // a000..a299: the common prefix is "a" and the next character takes three prefixes, a0, a1, a2,
        // of a hundred names each; a hundred is below the threshold, so each group is flat.
        let list: Vec<String> = (0..300).map(|i| format!("a{i:03}")).collect();
        let result = organize(&list, DEFAULT_GROUP_THRESHOLD);
        assert_eq!(top(&list, &result), ["a0", "a1", "a2"]);
        for g in &result {
            let g = group(g);
            assert_eq!((g.total, g.children.len(), g.more), (100, 100, None));
            assert!(g.children.iter().all(|c| matches!(c, OrgGroup::Item(_))));
        }
        // with a threshold of 50 each hundred splits again, by the third character: ten groups of ten
        let result = organize(&list, 50);
        assert_eq!(top(&list, &result), ["a0", "a1", "a2"]);
        let a0 = group(&result[0]);
        assert_eq!(top(&list, &a0.children), ["a00", "a01", "a02", "a03", "a04", "a05", "a06", "a07", "a08", "a09"]);
        assert!(a0.children.iter().all(|c| group(c).total == 10));
    }

    #[test]
    fn names_are_compared_ignoring_case_first() {
        assert_eq!(compare_ignore_case("abc", "ABD"), Ordering::Less);
        assert_eq!(compare_ignore_case("ABC", "abc"), Ordering::Equal);
        assert_eq!(compare_ignore_case("ab", "abc"), Ordering::Less);
        assert_eq!(compare_ignore_case("Z", "a"), Ordering::Greater);
    }

    // ---- a tree over hand-made symbols --------------------------------------------------------

    fn symbol(id: i64, kind: SymbolKind, name: &str, address: Option<u64>, parent: Option<i64>) -> SymbolRec {
        SymbolRec {
            key: SymbolKey::Symbol(id),
            order_id: id,
            kind,
            name: name.to_owned(),
            address,
            parent: parent.map(SymbolKey::Symbol),
            external: false,
            thunk: false,
            pinned: false,
            primary: true,
        }
    }

    fn labels(tree: &dyn TreeModel, node: NodeId) -> Vec<String> {
        (0..tree.child_count(node)).map(|i| tree.label(tree.child(node, i))).collect()
    }

    fn child_named(tree: &dyn TreeModel, node: NodeId, name: &str) -> NodeId {
        (0..tree.child_count(node)).map(|i| tree.child(node, i)).find(|&c| tree.label(c) == name).unwrap_or_else(|| panic!("no {name}"))
    }

    fn path_of(tree: &dyn TreeModel, mut node: NodeId) -> Vec<String> {
        let mut path = vec![tree.label(node)];
        while let Some(parent) = tree.parent(node) {
            path.push(tree.label(parent));
            node = parent;
        }
        path.reverse();
        path
    }

    #[test]
    fn the_tree_has_the_six_categories_in_order() {
        let tree = SymbolTree::from_snapshot(Snapshot::from_recs(Vec::new(), &[]));
        let root = tree.root();
        assert_eq!(tree.label(root), "Global");
        assert_eq!(labels(&tree, root), ["Imports", "Exports", "Functions", "Labels", "Classes", "Namespaces"]);
        for i in 0..6 {
            let category = tree.child(root, i);
            assert_eq!(tree.child_count(category), 0);
            assert!(!tree.is_leaf(category), "a category is a folder even when it is empty");
            assert_eq!(tree.parent(category), Some(root));
        }
        assert_eq!(tree.icon(tree.child(root, 2)).as_deref(), Some("icon.plugin.symboltree.node.category.function.closed"));
    }

    #[test]
    fn without_a_program_the_tree_is_one_node_that_says_so() {
        let tree = SymbolTree::new(None);
        let root = tree.root();
        assert_eq!(tree.label(root), "No Symbol Tree");
        assert_eq!(tree.child_count(root), 0);
        assert!(tree.is_leaf(root));
        assert_eq!(tree.parent(root), None);
        assert_eq!(tree.node_for_address(0x1000), None);
    }

    /// geo (namespace) holds the class Rect, whose method scale is at 0x402110; main is global.
    fn cpp_tree() -> SymbolTree {
        use SymbolKind::*;
        SymbolTree::from_snapshot(Snapshot::from_recs(
            vec![
                symbol(1, Function, "main", Some(0x4014a0), None),
                symbol(2, Namespace, "geo", None, None),
                symbol(3, Class, "Rect", None, Some(2)),
                symbol(4, Function, "scale", Some(0x402110), Some(3)),
                symbol(5, Label, "table", Some(0x403000), None),
                symbol(6, Label, "inner", Some(0x4014b0), Some(1)),
                symbol(7, Class, "Widget", None, None),
                symbol(8, Function, "draw", Some(0x402200), Some(7)),
                symbol(9, Label, "vtable", Some(0x402300), Some(3)),
            ],
            &[SymbolKey::Symbol(1)],
        ))
    }

    #[test]
    fn symbols_are_children_of_their_namespace() {
        let tree = cpp_tree();
        let root = tree.root();
        let category = |name: &str| child_named(&tree, root, name);
        assert_eq!(labels(&tree, category("Functions")), ["main"], "only global functions");
        assert_eq!(labels(&tree, category("Labels")), ["table"], "only global labels");
        assert_eq!(labels(&tree, category("Exports")), ["main"]);
        assert_eq!(labels(&tree, category("Classes")), ["Rect", "Widget"], "every class, flat");
        let rect = child_named(&tree, category("Classes"), "Rect");
        assert_eq!(labels(&tree, rect), ["scale", "vtable"]);
        assert_eq!(labels(&tree, category("Namespaces")), ["geo"]);
        let geo = child_named(&tree, category("Namespaces"), "geo");
        assert_eq!(labels(&tree, geo), ["Rect"], "a class is inside its namespace as well");
        // a label inside a function is under the function
        assert_eq!(labels(&tree, child_named(&tree, category("Functions"), "main")), ["inner"]);
        // the nodes' icons
        assert_eq!(tree.icon(rect).as_deref(), Some("icon.plugin.symboltree.node.class"));
        assert_eq!(tree.icon(geo).as_deref(), Some("icon.plugin.symboltree.node.namespace"));
        assert_eq!(tree.icon(child_named(&tree, category("Labels"), "table")).as_deref(), Some("icon.plugin.symboltree.node.code"));
        assert_eq!(tree.icon(child_named(&tree, category("Functions"), "main")).as_deref(), Some("icon.plugin.symboltree.node.function"));
    }

    #[test]
    fn labels_are_leaves_and_folders_are_not() {
        let tree = cpp_tree();
        let root = tree.root();
        let labels_node = child_named(&tree, root, "Labels");
        assert!(tree.is_leaf(child_named(&tree, labels_node, "table")));
        let rect = child_named(&tree, child_named(&tree, root, "Classes"), "Rect");
        assert!(!tree.is_leaf(rect));
        assert!(tree.is_leaf(child_named(&tree, rect, "scale")), "no children");
        assert!(!tree.is_leaf(rect));
    }

    #[test]
    fn activating_a_function_node_navigates_to_its_entry() {
        let tree = cpp_tree();
        let root = tree.root();
        let main = child_named(&tree, child_named(&tree, root, "Functions"), "main");
        assert_eq!(tree.location(main), Some(0x4014a0));
        let rect = child_named(&tree, child_named(&tree, root, "Classes"), "Rect");
        assert_eq!(tree.location(rect), None, "a class is not a place");
        assert_eq!(tree.location(child_named(&tree, root, "Functions")), None);
        assert_eq!(tree.location(root), None);
        assert_eq!(tree.location(child_named(&tree, rect, "scale")), Some(0x402110));
        // Navigate on Outgoing off: nothing navigates
        tree.navigation().outgoing.store(false, AtomicOrdering::Relaxed);
        assert_eq!(tree.location(main), None);
    }

    #[test]
    fn the_node_of_an_address_is_found_where_java_looks_for_it() {
        let tree = cpp_tree();
        let path = |a: u64| tree.node_for_address(a).map(|n| path_of(&tree, n));
        assert_eq!(path(0x4014a0).unwrap(), ["Global", "Functions", "main"]);
        assert_eq!(path(0x403000).unwrap(), ["Global", "Labels", "table"]);
        // a function is looked for in Functions, then Classes, then Namespaces (findFunctionSymbolNode)
        assert_eq!(path(0x402110).unwrap(), ["Global", "Classes", "Rect", "scale"]);
        // a label is looked for in Labels, Namespaces, Classes, Functions (findCodeSymbol): the namespace path first
        assert_eq!(path(0x402300).unwrap(), ["Global", "Namespaces", "geo", "Rect", "vtable"]);
        assert_eq!(path(0x402200).unwrap(), ["Global", "Classes", "Widget", "draw"]);
        // a label in a function is found through the function
        assert_eq!(path(0x4014b0).unwrap(), ["Global", "Functions", "main", "inner"]);
        assert_eq!(path(0x999999), None, "no symbol there");
    }

    #[test]
    fn more_than_ten_labels_of_one_name_end_in_a_more_node() {
        let mut recs: Vec<SymbolRec> = (0..25).map(|i| symbol(100 + i, SymbolKind::Label, "caseD_0", Some(0x1000 + i as u64 * 4), None)).collect();
        recs.push(symbol(1, SymbolKind::Label, "start", Some(0x900), None));
        let mut tree = SymbolTree::from_snapshot(Snapshot::from_recs(recs, &[]));
        tree.set_group_threshold(5);
        let root = tree.root();
        let category = child_named(&tree, root, "Labels");
        assert_eq!(labels(&tree, category), ["caseD_0", "start"]);
        let group = child_named(&tree, category, "caseD_0");
        assert_eq!(tree.child_count(group), MAX_SAME_NAME + 1);
        let more = tree.child(group, MAX_SAME_NAME);
        assert_eq!(tree.label(more), "15 more...");
        assert!(tree.is_leaf(more));
        assert_eq!(tree.location(more), None);
        assert_eq!(tree.icon(group).as_deref(), Some("icon.plugin.symboltree.node.organization.closed"));
        // activating a node of the group navigates to that symbol
        assert_eq!(tree.location(tree.child(group, 3)), Some(0x1000 + 3 * 4));
        // the symbol of a shown node is found in the group; one that is not shown is the more node
        assert_eq!(tree.node_for_address(0x1000 + 3 * 4), Some(tree.child(group, 3)));
        assert_eq!(tree.node_for_address(0x1000 + 20 * 4), Some(more));
        assert_eq!(path_of(&tree, tree.child(group, 3)), ["Global", "Labels", "caseD_0", "caseD_0"]);
    }

    #[test]
    fn a_big_category_is_grouped_by_prefix_and_a_symbol_is_found_in_its_group() {
        let recs: Vec<SymbolRec> = (0..300).map(|i| symbol(1 + i, SymbolKind::Label, &format!("a{i:03}"), Some(0x1000 + i as u64), None)).collect();
        let tree = SymbolTree::from_snapshot(Snapshot::from_recs(recs, &[]));
        let category = child_named(&tree, tree.root(), "Labels");
        assert_eq!(labels(&tree, category), ["a0", "a1", "a2"]);
        let node = tree.node_for_address(0x1000 + 150).unwrap();
        assert_eq!(path_of(&tree, node), ["Global", "Labels", "a1", "a150"]);
        assert_eq!(tree.location(node), Some(0x1000 + 150));
    }

    #[test]
    fn symbols_sort_by_name_ignoring_case_with_lower_case_first() {
        let recs = ["b", "A", "a", "B", "_x", "Ab"].iter().enumerate().map(|(i, n)| symbol(1 + i as i64, SymbolKind::Label, n, Some(0x10 * (1 + i as u64)), None)).collect();
        let tree = SymbolTree::from_snapshot(Snapshot::from_recs(recs, &[]));
        let category = child_named(&tree, tree.root(), "Labels");
        assert_eq!(labels(&tree, category), ["_x", "a", "A", "Ab", "b", "B"]);
    }

    #[test]
    fn library_nodes_list_their_locations_with_ordinals_in_numeric_order() {
        let library = |name: &str| SymbolRec {
            key: SymbolKey::Library(name.to_owned()),
            order_id: -1,
            kind: SymbolKind::Library,
            name: name.to_owned(),
            address: None,
            parent: None,
            external: true,
            thunk: false,
            pinned: false,
            primary: true,
        };
        let location = |ext: u32, name: &str, function: bool| SymbolRec {
            key: SymbolKey::Location(ext),
            order_id: -1_000_000 - i64::from(ext),
            kind: if function { SymbolKind::Function } else { SymbolKind::Label },
            name: name.to_owned(),
            address: None,
            parent: Some(SymbolKey::Library("KERNEL32.DLL".into())),
            external: true,
            thunk: false,
            pinned: false,
            primary: true,
        };
        let tree = SymbolTree::from_snapshot(Snapshot::from_recs(
            vec![
                library("KERNEL32.DLL"),
                library("EMPTY.DLL"),
                location(1, "Ordinal_10", true),
                location(2, "Ordinal_9", true),
                location(3, "ExitProcess", true),
                location(4, "errno / _errno", false),
            ],
            &[],
        ));
        let imports = child_named(&tree, tree.root(), "Imports");
        assert_eq!(labels(&tree, imports), ["EMPTY.DLL", "KERNEL32.DLL"]);
        let kernel = child_named(&tree, imports, "KERNEL32.DLL");
        assert_eq!(labels(&tree, kernel), ["errno / _errno", "ExitProcess", "Ordinal_9", "Ordinal_10"]);
        assert_eq!(tree.icon(child_named(&tree, kernel, "ExitProcess")).as_deref(), Some("icon.plugin.symboltree.node.function.external"));
        assert_eq!(tree.icon(child_named(&tree, kernel, "errno / _errno")).as_deref(), Some("icon.plugin.symboltree.node.code.external"));
        assert_eq!(tree.icon(kernel).as_deref(), Some("icon.plugin.symboltree.node.library"));
        assert_eq!(tree.location(child_named(&tree, kernel, "ExitProcess")), None, "an external has no address of the listing");
    }

    #[test]
    fn a_rebuild_keeps_the_ids_of_the_nodes_that_remain() {
        let mut tree = cpp_tree();
        let before: Vec<NodeId> = {
            let functions = child_named(&tree, tree.root(), "Functions");
            vec![functions, child_named(&tree, functions, "main")]
        };
        tree.set_group_threshold(7);
        let functions = child_named(&tree, tree.root(), "Functions");
        assert_eq!(vec![functions, child_named(&tree, functions, "main")], before);
    }

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures").join(name)
    }

    #[test]
    fn imports_list_the_libraries_and_their_functions_of_a_pe() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("symbol_tree_imports") else { return };
        let program = crate::program_import::import_pe(&fixture("pe/sqlite-O2.exe"), &dist, crate::program_import::AnalysisMode::None).unwrap();
        let tree = SymbolTree::new(program.live.as_ref());
        let imports = child_named(&tree, tree.root(), "Imports");
        let kernel = child_named(&tree, imports, "KERNEL32.DLL");
        assert_eq!(tree.child_count(kernel), 65);
        let heap = child_named(&tree, imports, "API-MS-WIN-CRT-HEAP-L1-1-0.DLL");
        assert_eq!(labels(&tree, heap), ["_set_new_mode", "calloc", "free", "malloc", "realloc"]);
        assert_eq!(labels(&tree, child_named(&tree, tree.root(), "Exports")), ["entry", "tls_callback_0", "tls_callback_1"]);
        assert_eq!(labels(&tree, child_named(&tree, tree.root(), "Labels")), ["_tls_index"]);
    }

    #[test]
    fn a_cpp_method_is_under_its_class_and_a_global_function_under_functions() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("symbol_tree_classes") else { return };
        let program = crate::program_import::import_elf(&fixture("elf/classes-O2"), &dist, crate::program_import::AnalysisMode::Default).unwrap();
        let tree = SymbolTree::new(program.live.as_ref());
        let root = tree.root();
        let classes = child_named(&tree, root, "Classes");
        assert_eq!(labels(&tree, classes), ["_Vector_base<int,std::allocator<int>>", "Circle", "Rect", "Square", "Widget"]);
        let rect = child_named(&tree, classes, "Rect");
        assert_eq!(tree.label(child_named(&tree, rect, "area")), "area");
        assert_eq!(tree.location(child_named(&tree, rect, "area")), Some(4202816));
        assert_eq!(tree.location(child_named(&tree, rect, "~Rect")), Some(4202864));
        let main = child_named(&tree, child_named(&tree, root, "Functions"), "main");
        assert_eq!(tree.location(main), tree.location(tree.node_for_address(tree.location(main).unwrap()).unwrap()));
        // the same class inside its namespace
        let geo = child_named(&tree, child_named(&tree, root, "Namespaces"), "geo");
        assert!(labels(&tree, geo).contains(&"Rect".to_owned()));
        // the external functions of the shared libraries
        let external = child_named(&tree, child_named(&tree, root, "Imports"), "<EXTERNAL>");
        assert!(labels(&tree, external).contains(&"__cxa_throw".to_owned()));
        assert_eq!(path_of(&tree, tree.node_for_address(4202816).unwrap()), ["Global", "Classes", "Rect", "area"]);
    }
}
