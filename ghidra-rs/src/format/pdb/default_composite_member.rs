//! Reconstruction of a structure or union from a flattened, offset based list of PDB members.
//!
//! Port of `ghidra.app.util.bin.format.pdb.DefaultCompositeMember`, `CompositeMember` and
//! `BitFieldGroupCompositeMember`.
//!
//! A PDB lists the members of a composite with their offsets, and members of a union, of a structure with an
//! empty base class, or of the C++ layouts of libc++ overlap. The reconstruction builds the composite
//! incrementally: a member that lands on an existing one turns that one into an anonymous nested union (the
//! offsets are the same) or structure (they differ), padding keeps members at the offsets the PDB gives, and
//! when the members are all in, the composites are renamed (`<parent>_s_<offset>`, `<parent>_u_<ordinal>`) and
//! packed where the default packing reproduces the PDB's layout.
//!
//! # Rust shape
//!
//! `CompositeMember` has two subclasses, a member (`DefaultCompositeMember`) and a group of bit-fields in one
//! storage unit (`BitFieldGroupCompositeMember`), and members refer to their parent and children both ways: the
//! members are an arena ([`Builder`]) addressed by index, and a child entry is an [`Entry`] that is either kind.
//!
//! Java shares one object between a container member and the component of its parent, so a change to the
//! container is seen in the parent. The composites here hold their components' data types as snapshots (see
//! [`StructureDataType`]), so each change to a container is followed by [`Builder::sync_up`], which gives the
//! parents the container's present state and the size change `dataTypeSizeChanged` would have notified.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::format::pdb::pdb_bit_field::PdbBitField;
use crate::program::model::data::abstract_integer_data_type::get_signed_data_type;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::bit_field_data_type::BitFieldDataType;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::data::char_data_type::CharDataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_organization_impl::{get_aligned_offset, DataOrganizationImpl};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_component::DataTypeComponent;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::data::structure::Structure;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::data::union_data_type::UnionDataType;
use crate::program::seam_stubs::share_data_type;

/// The depth of anonymous composites a reconstruction goes to before it gives up (`MAX_CONSTRUCTION_DEPTH`).
const MAX_CONSTRUCTION_DEPTH: usize = 20;

/// The name of the padding components (`PADDING_COMPONENT_NAME`).
pub const PADDING_COMPONENT_NAME: &str = "_padding_";

/// A data type manager that is only a data organization (what the built-ins whose size is the program's take it from).
struct OrganizationManager(Arc<DataOrganizationImpl>);

impl DataTypeManager for OrganizationManager {
    fn get_data_organization(&self) -> Arc<DataOrganizationImpl> {
        Arc::clone(&self.0)
    }
}

/// A structure or union under reconstruction.
#[derive(Debug, Clone)]
pub enum Composite_ {
    /// A structure.
    Structure(StructureDataType),
    /// A union.
    Union(UnionDataType),
}

impl Composite_ {
    fn data_type(&self) -> &dyn DataType {
        match self {
            Composite_::Structure(s) => s,
            Composite_::Union(u) => u,
        }
    }

    fn data_type_mut(&mut self) -> &mut dyn DataType {
        match self {
            Composite_::Structure(s) => s,
            Composite_::Union(u) => u,
        }
    }

    fn composite(&self) -> &dyn Composite {
        match self {
            Composite_::Structure(s) => s,
            Composite_::Union(u) => u,
        }
    }

    fn composite_mut(&mut self) -> &mut dyn Composite {
        match self {
            Composite_::Structure(s) => s,
            Composite_::Union(u) => u,
        }
    }

    /// The composite as a data type handle.
    pub fn snapshot(&self) -> Arc<dyn DataType> {
        match self {
            Composite_::Structure(s) => Arc::new(s.clone()),
            Composite_::Union(u) => Arc::new(u.clone()),
        }
    }

    /// The structure, when it is one.
    pub fn as_structure(&self) -> Option<&StructureDataType> {
        match self {
            Composite_::Structure(s) => Some(s),
            Composite_::Union(_) => None,
        }
    }

    /// The union, when it is one.
    pub fn as_union(&self) -> Option<&UnionDataType> {
        match self {
            Composite_::Union(u) => Some(u),
            Composite_::Structure(_) => None,
        }
    }

    /// The data type (`DataType`) view.
    pub fn as_data_type(&self) -> &dyn DataType {
        self.data_type()
    }

    /// The components view.
    pub fn as_composite(&self) -> &dyn Composite {
        self.composite()
    }

    fn set_field_name(&mut self, ordinal: i32, name: &str) {
        match self {
            Composite_::Structure(s) => {
                s.set_defined_component_field_name(ordinal, Some(name.to_string()));
            }
            Composite_::Union(u) => {
                u.set_defined_component_field_name(ordinal, Some(name.to_string()));
            }
        }
    }

    fn structure_mut(&mut self) -> &mut StructureDataType {
        match self {
            Composite_::Structure(s) => s,
            Composite_::Union(_) => unreachable!("a structure container holds a structure"),
        }
    }

    fn structure(&self) -> &StructureDataType {
        match self {
            Composite_::Structure(s) => s,
            Composite_::Union(_) => unreachable!("a structure container holds a structure"),
        }
    }

    /// `replaceDataType` of the composite: components of the type `old` take `new`.
    fn replace_component_type(&mut self, old: &dyn DataType, new: Arc<dyn DataType>) {
        let result = match self {
            Composite_::Structure(s) => s.replace_data_type(old, new),
            Composite_::Union(u) => u.replace_data_type(old, new),
        };
        debug_assert!(result.is_ok(), "replacing a component type of an anonymous composite: {result:?}");
    }

    fn size_changed(&mut self, dt: &dyn DataType) {
        match self {
            Composite_::Structure(s) => DataType::data_type_size_changed(s, dt),
            Composite_::Union(u) => DataType::data_type_size_changed(u, dt),
        }
    }
}

/// The data type of a member: a data type of the PDB, a PDB bit-field, or the structure or union a container
/// has become.
#[derive(Clone)]
enum MemberDataType {
    Plain(Arc<dyn DataType>),
    BitField(PdbBitField),
    Composite(Composite_),
}

impl MemberDataType {
    fn length(&self) -> i32 {
        match self {
            MemberDataType::Plain(dt) => dt.get_length(),
            // `BitFieldDataType.getBaseTypeSize`: the length of a bit-field member is its base type's
            MemberDataType::BitField(bf) => bf.get_base_type_size(),
            MemberDataType::Composite(c) => c.data_type().get_length(),
        }
    }

    fn name(&self) -> String {
        match self {
            MemberDataType::Plain(dt) => dt.get_name(),
            MemberDataType::BitField(bf) => bf.bit_field_data_type().get_name(),
            MemberDataType::Composite(c) => c.data_type().get_name(),
        }
    }

    /// The data type as a component of a composite.
    fn as_component_type(&self) -> Box<dyn DataType> {
        match self {
            MemberDataType::Plain(dt) => share_data_type(dt),
            MemberDataType::BitField(bf) => Box::new(
                BitFieldDataType::new(share_data_type(bf.get_base_data_type()), bf.get_declared_bit_size(), bf.get_bit_offset())
                    .expect("the bit-field was valid when it was made"),
            ),
            MemberDataType::Composite(c) => share_data_type(&c.snapshot()),
        }
    }
}

/// What a PDB member is, and the member's data type.
#[derive(Clone)]
pub enum PdbMemberDataType {
    /// A data type.
    Plain(Arc<dyn DataType>),
    /// A bit-field (`PdbBitField`).
    BitField(PdbBitField),
}

/// A member of a PDB composite: what `PdbMember` and `DefaultPdbUniversalMember` convey.
#[derive(Clone)]
pub struct PdbMemberSpec {
    /// The field name.
    pub name: String,
    /// The member's data type.
    pub data_type: PdbMemberDataType,
    /// The member's byte offset in the root composite.
    pub offset: i32,
    /// The comment, when there is one.
    pub comment: Option<String>,
    /// Whether the member is a zero length (flexible) array, given one element.
    pub is_zero_length_array: bool,
}

/// What `RangeMap` stores: an int value for every index, painted over ranges; `-1` is the default of a structure
/// container's map of the offsets the members occupy.
#[derive(Debug, Clone)]
struct RangeMap {
    points: BTreeMap<i64, i32>,
}

impl RangeMap {
    fn new(default_value: i32) -> Self {
        RangeMap { points: BTreeMap::from([(0, default_value)]) }
    }

    fn get_value(&self, index: i64) -> i32 {
        match self.points.range(..=index).next_back() {
            Some((_, value)) => *value,
            None => 0,
        }
    }

    fn paint_range(&mut self, start: i64, end: i64, value: i32) {
        // fix up the end of the range
        if end != i64::MAX {
            let end_value = self.get_value(end + 1);
            if end_value != value {
                self.points.insert(end + 1, end_value);
            } else {
                self.points.remove(&(end + 1));
            }
        }
        // remove the values stored from start to end
        let doomed: Vec<i64> = self.points.range(start..).map(|(k, _)| *k).take_while(|k| *k <= end).collect();
        for key in doomed {
            self.points.remove(&key);
        }
        if start == 0 {
            self.points.insert(0, value);
        } else {
            let start_value = self.get_value(start);
            if start_value != value {
                self.points.insert(start, value);
            }
        }
    }
}

/// A child of a container: a member, or a group of bit-fields (`CompositeMember`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Member(usize),
    Group(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemberType {
    Structure,
    Union,
    Member,
}

/// `DefaultCompositeMember`.
#[derive(Clone)]
struct Node {
    parent: Option<usize>,
    is_class: bool,
    member_name: Option<String>,
    member_data_type_name: Option<String>,
    member_offset: i32,
    member_comment: Option<String>,
    member_type: MemberType,
    member_length: i32,
    data_type: Option<MemberDataType>,
    member_is_zero_length_array: bool,
    bit_field_group: Option<usize>,
    structure_member_offset_map: Option<BTreeMap<i32, Entry>>,
    structure_member_range_map: Option<RangeMap>,
    largest_primitive_size: i32,
    has_structure_padding: bool,
    union_member_list: Option<Vec<Entry>>,
}

impl Node {
    fn blank() -> Self {
        Node {
            parent: None,
            is_class: false,
            member_name: None,
            member_data_type_name: None,
            member_offset: 0,
            member_comment: None,
            member_type: MemberType::Member,
            member_length: 0,
            data_type: None,
            member_is_zero_length_array: false,
            bit_field_group: None,
            structure_member_offset_map: None,
            structure_member_range_map: None,
            largest_primitive_size: 0,
            has_structure_padding: false,
            union_member_list: None,
        }
    }

    fn composite(&self) -> &Composite_ {
        match &self.data_type {
            Some(MemberDataType::Composite(c)) => c,
            _ => unreachable!("a container holds a composite"),
        }
    }

    fn composite_mut(&mut self) -> &mut Composite_ {
        match &mut self.data_type {
            Some(MemberDataType::Composite(c)) => c,
            _ => unreachable!("a container holds a composite"),
        }
    }

    fn is_container(&self) -> bool {
        self.member_type != MemberType::Member
    }

    fn is_union_container(&self) -> bool {
        self.union_member_list.is_some()
    }

    fn is_structure_container(&self) -> bool {
        self.structure_member_offset_map.is_some()
    }

    fn is_bit_field_member(&self) -> bool {
        matches!(self.data_type, Some(MemberDataType::BitField(_)))
    }

    fn is_single_bit_field_member(&self) -> bool {
        self.is_bit_field_member() && self.bit_field_group.is_none()
    }

    fn length(&self) -> i32 {
        match &self.data_type {
            Some(dt) => dt.length(),
            None => self.member_length,
        }
    }

    fn data_type_name(&self) -> String {
        match &self.data_type {
            Some(dt) => dt.name(),
            None => self.member_data_type_name.clone().unwrap_or_default(),
        }
    }

    /// `getMemberComment`: the comment, and the warning for a zero length array forced to one element.
    fn comment(&self) -> Option<String> {
        if self.member_comment.is_none() && !self.member_is_zero_length_array {
            return None;
        }
        let mut buf = String::new();
        if let Some(comment) = &self.member_comment {
            buf.push_str(comment);
        }
        if self.member_is_zero_length_array {
            if !buf.is_empty() {
                buf.push_str("; ");
            }
            buf.push_str("warning: zero length array forced to have one element");
        }
        Some(buf)
    }
}

/// A group of bit-fields in one storage unit (`BitFieldGroupCompositeMember`).
#[derive(Debug, Clone, Default)]
struct Group {
    list: Vec<usize>,
}

/// The result of a reconstruction: the root and every anonymous composite within it, named and categorised.
#[derive(Debug, Clone)]
pub struct ReconstructedComposite {
    /// The reconstructed structure or union.
    pub root: Composite_,
    /// The anonymous structures and unions within it, outermost first.
    pub nested: Vec<Composite_>,
}

/// The reconstruction of one composite.
struct Builder<'e> {
    nodes: Vec<Node>,
    groups: Vec<Group>,
    organization: Arc<DataOrganizationImpl>,
    manager: OrganizationManager,
    error_consumer: &'e mut dyn FnMut(&str),
    next_temporary_value: u64,
}

impl<'e> Builder<'e> {
    fn dtm(&self) -> &dyn DataTypeManager {
        &self.manager
    }

    fn allocate_temporary_container_name(&mut self, kind: &str) -> String {
        let name = format!("_tmp_{kind}{}", self.next_temporary_value);
        self.next_temporary_value += 1;
        name
    }

    fn error(&mut self, message: &str) {
        (self.error_consumer)(message);
    }

    // ---- the common interface of the two kinds of child (`CompositeMember`) ----

    fn entry_offset(&self, entry: Entry) -> i32 {
        match entry {
            Entry::Member(id) => self.nodes[id].member_offset,
            Entry::Group(group) => self.groups[group].list.first().map_or(0, |id| self.nodes[*id].member_offset),
        }
    }

    fn entry_set_offset(&mut self, entry: Entry, offset: i32) {
        match entry {
            Entry::Member(id) => self.nodes[id].member_offset = offset,
            Entry::Group(group) => {
                for id in self.groups[group].list.clone() {
                    self.nodes[id].member_offset = offset;
                }
            }
        }
    }

    fn entry_length(&self, entry: Entry) -> i32 {
        match entry {
            Entry::Member(id) => self.nodes[id].length(),
            Entry::Group(group) => self.groups[group].list.first().map_or(0, |id| self.nodes[*id].length()),
        }
    }

    fn entry_set_parent(&mut self, entry: Entry, parent: Option<usize>) {
        match entry {
            Entry::Member(id) => self.nodes[id].parent = parent,
            Entry::Group(group) => {
                for id in self.groups[group].list.clone() {
                    self.nodes[id].parent = parent;
                }
            }
        }
    }

    fn entry_is_structure_container(&self, entry: Entry) -> bool {
        matches!(entry, Entry::Member(id) if self.nodes[id].is_structure_container())
    }

    fn entry_is_bit_field_member(&self, entry: Entry) -> bool {
        match entry {
            Entry::Member(id) => self.nodes[id].is_bit_field_member(),
            Entry::Group(_) => true,
        }
    }

    fn entry_is_single_bit_field_member(&self, entry: Entry) -> bool {
        matches!(entry, Entry::Member(id) if self.nodes[id].is_single_bit_field_member())
    }

    fn entry_add_member(&mut self, entry: Entry, member: usize) -> bool {
        match entry {
            Entry::Member(id) => self.add_member(id, member),
            Entry::Group(group) => {
                // `BitFieldGroupCompositeMember.addMember`
                let length_ok = self.nodes[member].data_type.as_ref().is_some_and(|dt| dt.length() > 0);
                if !length_ok {
                    return false;
                }
                // trigger the structure/union transformation
                let first = self.groups[group].list.remove(0);
                self.add_member(first, member)
            }
        }
    }

    fn entry_add_to_structure(&mut self, entry: Entry, structure: usize) -> bool {
        match entry {
            Entry::Member(id) => self.add_structure_member(structure, id),
            Entry::Group(group) => {
                // add all bit-fields to the structure and let them regroup
                let mut success = true;
                for id in self.groups[group].list.clone() {
                    self.nodes[id].bit_field_group = None;
                    success &= self.add_structure_member(structure, id);
                }
                success
            }
        }
    }

    fn entry_finalize(&mut self, entry: Entry, preferred_size: i32, packing_disabled: bool) {
        if let Entry::Member(id) = entry {
            self.finalize_data_type(id, preferred_size, packing_disabled);
        }
    }

    fn group_consumed_bits(&self, group: usize) -> i32 {
        let mut consumed = 0;
        for id in &self.groups[group].list {
            if let Some(MemberDataType::BitField(bf)) = &self.nodes[*id].data_type {
                consumed += bf.bit_field_data_type().get_bit_size();
            }
        }
        consumed
    }

    // ---- the parent's view of a changed container ----

    /// The container `id` changed: gives its parents its present state, and the size change `dataTypeSizeChanged`
    /// notifies (which grows a parent's component over the undefined bytes after it, or opens a gap).
    fn sync_up(&mut self, id: usize) {
        let mut current = id;
        while let Some(parent) = self.nodes[current].parent {
            if !self.nodes[current].is_container() || !self.nodes[parent].is_container() {
                return;
            }
            let snapshot = self.nodes[current].composite().snapshot();
            let parent_composite = self.nodes[parent].composite_mut();
            parent_composite.size_changed(&*snapshot);
            parent_composite.replace_component_type(&*snapshot, snapshot.clone());
            current = parent;
        }
    }

    // ---- DefaultCompositeMember ----

    fn new_root(&mut self, is_class: bool, composite: Composite_) -> usize {
        let mut node = Node::blank();
        node.is_class = is_class;
        node.data_type = Some(MemberDataType::Composite(composite));
        node.member_offset = -1;
        let id = self.nodes.len();
        self.nodes.push(node);
        self.initialize_container(id);
        id
    }

    fn new_member(&mut self, member: &PdbMemberSpec) -> usize {
        let mut node = Node::blank();
        node.member_name = Some(member.name.clone());
        node.member_data_type_name = Some(match &member.data_type {
            PdbMemberDataType::Plain(dt) => dt.get_name(),
            PdbMemberDataType::BitField(bf) => bf.get_base_data_type().get_name(),
        });
        node.member_offset = member.offset;
        node.member_comment = member.comment.clone();
        node.member_type = MemberType::Member;
        node.member_length = 0;
        node.data_type = Some(match &member.data_type {
            PdbMemberDataType::Plain(dt) => MemberDataType::Plain(dt.clone()),
            PdbMemberDataType::BitField(bf) => MemberDataType::BitField(bf.clone()),
        });
        node.member_is_zero_length_array = member.is_zero_length_array;
        let id = self.nodes.len();
        self.nodes.push(node);
        id
    }

    /// `DefaultCompositeMember(DefaultCompositeMember)`: a copy that takes over what a container held.
    fn copy_member(&mut self, id: usize) -> usize {
        let source = &mut self.nodes[id];
        let mut node = Node::blank();
        node.member_name = source.member_name.clone();
        node.member_data_type_name = source.member_data_type_name.clone();
        node.data_type = source.data_type.clone();
        node.member_is_zero_length_array = source.member_is_zero_length_array;
        node.member_offset = source.member_offset;
        node.member_comment = source.member_comment.clone();
        node.member_type = source.member_type;
        node.member_length = source.member_length;
        node.structure_member_offset_map = source.structure_member_offset_map.take();
        node.structure_member_range_map = source.structure_member_range_map.take();
        node.union_member_list = source.union_member_list.take();
        // allow the padding size to use the pointer size and smaller by default
        node.largest_primitive_size = self.organization.get_pointer_size();
        let copy = self.nodes.len();
        self.nodes.push(node);
        // the members the container held are now the copy's
        let children: Vec<Entry> = {
            let node = &self.nodes[copy];
            node.structure_member_offset_map.as_ref().map(|m| m.values().copied().collect()).or_else(|| node.union_member_list.clone()).unwrap_or_default()
        };
        for child in children {
            self.entry_set_parent(child, Some(copy));
        }
        copy
    }

    /// A filler/padding bit-field member (`DefaultCompositeMember(int, DataType, int, int)`).
    fn new_padding_bit_field(&mut self, offset: i32, base: Arc<dyn DataType>, bit_size: i32, bit_offset: i32) -> Option<usize> {
        let bit_field = PdbBitField::new(base.clone(), bit_size, bit_offset).ok()?;
        let mut node = Node::blank();
        node.member_name = Some(PADDING_COMPONENT_NAME.to_string());
        node.data_type = Some(MemberDataType::BitField(bit_field));
        node.member_offset = offset;
        node.member_type = MemberType::Member;
        node.member_length = base.get_length();
        let id = self.nodes.len();
        self.nodes.push(node);
        Some(id)
    }

    fn initialize_container(&mut self, id: usize) {
        let pointer_size = self.organization.get_pointer_size();
        let node = &mut self.nodes[id];
        let is_structure = matches!(node.data_type, Some(MemberDataType::Composite(Composite_::Structure(_))));
        match &node.data_type {
            Some(MemberDataType::Composite(_)) => {}
            _ => unreachable!("Root must resolve to a composite type"),
        }
        if is_structure {
            node.member_type = MemberType::Structure;
            node.structure_member_offset_map = Some(BTreeMap::new());
            node.structure_member_range_map = Some(RangeMap::new(-1));
            // allow the padding size to use the pointer size and smaller by default
            node.largest_primitive_size = pointer_size;
            node.has_structure_padding = false;
            node.union_member_list = None;
        } else {
            assert!(!node.is_class, "a union cannot be a class");
            node.member_type = MemberType::Union;
            node.union_member_list = Some(Vec::new());
            node.structure_member_offset_map = None;
            node.structure_member_range_map = None;
        }
        node.member_length = 0;
    }

    fn depth(&self, id: usize) -> usize {
        let mut depth = 0;
        let mut parent = self.nodes[id].parent;
        while let Some(p) = parent {
            parent = self.nodes[p].parent;
            depth += 1;
        }
        depth
    }

    fn outermost_data_type_name(&self, id: usize) -> String {
        match self.nodes[id].parent {
            Some(parent) => self.outermost_data_type_name(parent),
            None => self.nodes[id].data_type_name(),
        }
    }

    fn child_category_path(&self, id: usize) -> CategoryPath {
        let node = &self.nodes[id];
        let path = node.composite().data_type().get_category_path();
        CategoryPath::new(path, &[node.data_type_name().as_str()]).expect("a data type name is a category name")
    }

    /// `updateContainerNameAndCategoryPath`.
    fn update_container_name_and_category_path(&mut self, id: usize, type_mnemonic: &str) {
        let Some(parent) = self.nodes[id].parent else { return };
        if !self.nodes[id].is_container() {
            return; // only a non-root container may be renamed
        }
        let base_name = self.nodes[parent].data_type_name();
        let old_member_name = self.nodes[id].member_name.clone().unwrap_or_default();
        let mut name = format!("_{type_mnemonic}_");
        if self.nodes[parent].is_union_container() {
            match self.get_ordinal(parent, &old_member_name) {
                Some(ordinal) => name.push_str(&ordinal.to_string()),
                None => {
                    let message = format!("Failed to rename anonymous compsite: {}", self.nodes[id].data_type_name());
                    self.error(&message);
                }
            }
        } else {
            name.push_str(&self.nodes[id].member_offset.to_string());
        }
        let category = self.child_category_path(parent);
        let old_snapshot = self.nodes[id].composite().snapshot();
        {
            let composite = self.nodes[id].composite_mut();
            let renamed = composite.data_type_mut().set_name(&format!("{base_name}{name}"));
            assert!(renamed.is_ok(), "a name of an anonymous composite is valid");
            let moved = composite.data_type_mut().set_category_path(category);
            assert!(moved.is_ok(), "the category of an anonymous composite is valid");
        }
        self.nodes[id].member_name = Some(name.clone());
        // the parent's component keeps its type, renamed: it takes the new name too
        let new_snapshot = self.nodes[id].composite().snapshot();
        self.nodes[parent].composite_mut().replace_component_type(&*old_snapshot, new_snapshot);
        self.member_name_changed(parent, &old_member_name, &name);
    }

    /// `transformLastMemberIntoFlexArray`.
    fn transform_last_member_into_flex_array(&mut self, id: usize, last_member: Option<Entry>) {
        let Some(Entry::Member(last)) = last_member else { return };
        if !self.nodes[last].member_is_zero_length_array {
            return;
        }
        // transform the last member into a flexible array
        let Some(MemberDataType::Plain(data_type)) = self.nodes[last].data_type.clone() else { return };
        let Some(element) = data_type.as_array().map(|a| a.get_data_type()) else { return };
        let offset = self.nodes[last].member_offset;
        let name = self.nodes[last].member_name.clone();
        let comment = self.nodes[last].member_comment.clone();
        let Ok(flex) = ArrayDataType::with_element_length(element, 0, 1) else { return };
        let structure = self.nodes[id].composite_mut().structure_mut();
        let count = structure.get_num_components();
        // delete the placeholder component
        let _ = Composite::delete(structure, count - 1);
        let _ = structure.insert_at_offset_with_name(offset, Box::new(flex), 0, name, comment);
    }

    /// `finalizeDataType`: renames the anonymous composites and aligns every composite.
    fn finalize_data_type(&mut self, id: usize, preferred_size: i32, packing_disabled: bool) {
        if !self.nodes[id].is_container() {
            return;
        }
        if self.nodes[id].is_structure_container() {
            self.update_container_name_and_category_path(id, "s");
            let members: Vec<Entry> =
                self.nodes[id].structure_member_offset_map.as_ref().map(|m| m.values().copied().collect()).unwrap_or_default();
            let mut last_member = None;
            for member in members {
                self.entry_finalize(member, 0, packing_disabled);
                last_member = Some(member);
            }
            self.transform_last_member_into_flex_array(id, last_member);
            // remove trailing fat caused by the use of insert operations
            self.adjust_size(id, preferred_size);
        } else if self.nodes[id].is_union_container() {
            self.update_container_name_and_category_path(id, "u");
            let members = self.nodes[id].union_member_list.clone().unwrap_or_default();
            for member in members {
                self.entry_finalize(member, 0, packing_disabled);
            }
        }
        self.align_composite(id, preferred_size, packing_disabled);
    }

    /// `adjustSize`: adjusts a non-packed structure following member reconstruction.
    fn adjust_size(&mut self, id: usize, preferred_size: i32) {
        if !self.nodes[id].is_structure_container() {
            return;
        }
        let structure = self.nodes[id].composite_mut().structure_mut();
        if structure.is_not_yet_defined() && preferred_size > 0 {
            // the special case of an empty structure
            let _ = Structure::grow_structure(structure, preferred_size);
        } else if structure.get_length() < preferred_size {
            let amount = preferred_size - structure.get_length();
            let _ = Structure::grow_structure(structure, amount);
        } else if let Some(component) = Structure::get_component_containing(structure, preferred_size) {
            let mut start_ordinal = component.get_ordinal();
            if component.get_offset() != preferred_size {
                start_ordinal += 1;
            }
            let mut i = structure.get_num_components() - 1;
            while i >= start_ordinal {
                let Ok(component) = Composite::get_component(structure, i) else { break };
                if !component.is_undefined() {
                    break;
                }
                let _ = Composite::delete(structure, i);
                i -= 1;
            }
        }
        self.sync_up(id);
    }

    /// `alignComposite`: aligns a container composite where that is possible.
    fn align_composite(&mut self, id: usize, preferred_size: i32, packing_disabled: bool) {
        // don't attempt to align an empty composite
        if self.nodes[id].is_structure_container() {
            if self.nodes[id].structure_member_offset_map.as_ref().is_some_and(BTreeMap::is_empty) {
                return;
            }
        } else if self.nodes[id].union_member_list.as_ref().is_some_and(Vec::is_empty) {
            return;
        }

        let is_structure = self.nodes[id].is_structure_container();
        // try to get unions to the preferred size by adding a padding member
        if let Composite_::Union(union) = self.nodes[id].composite_mut() {
            if preferred_size > union.get_aligned_length() {
                if let Ok(padding) = ArrayDataType::new(Arc::new(CharDataType::new(None)) as Arc<dyn DataType>, preferred_size) {
                    let _ = Composite::add_with_name(union, Box::new(padding), Some(PADDING_COMPONENT_NAME.to_string()), Some(String::new()));
                }
            }
        }

        if packing_disabled {
            if is_structure {
                Self::remove_all_padding(self.nodes[id].composite_mut());
            }
            Self::set_computed_alignment(self.nodes[id].composite_mut());
            self.sync_up(id);
            return;
        }

        let mut copy = self.nodes[id].composite().clone();
        copy.composite_mut().set_to_default_packing();
        let mut align_ok = self.is_good_alignment(id, &copy, preferred_size);
        if align_ok {
            self.nodes[id].composite_mut().composite_mut().set_to_default_packing();
            if self.nodes[id].has_structure_padding {
                Self::remove_unnecessary_padding(self.nodes[id].composite_mut());
            }
        } else if is_structure {
            if preferred_size > 0 && copy.data_type().get_length() != preferred_size {
                copy.composite_mut().set_to_machine_aligned(); // only impacts the structure's length
                align_ok = self.is_good_alignment(id, &copy, preferred_size);
                if align_ok {
                    let composite = self.nodes[id].composite_mut();
                    composite.composite_mut().set_to_default_packing();
                    composite.composite_mut().set_to_machine_aligned();
                    if self.nodes[id].has_structure_padding {
                        Self::remove_unnecessary_padding(self.nodes[id].composite_mut());
                    }
                } else {
                    copy.composite_mut().set_to_default_aligned(); // restore the default alignment
                }
            }
            if !align_ok {
                Self::remove_all_padding(self.nodes[id].composite_mut());
                if !self.nodes[id].has_structure_padding {
                    let pack = 1;
                    let _ = copy.composite_mut().set_explicit_packing_value(pack);
                    align_ok = self.is_good_alignment(id, &copy, preferred_size);
                    if align_ok {
                        let _ = self.nodes[id].composite_mut().composite_mut().set_explicit_packing_value(pack);
                    }
                }
            }
        }
        // unions fall through to here
        if !align_ok {
            Self::set_computed_alignment(self.nodes[id].composite_mut());
        }
        // don't complain about class structures, which always fail
        if !align_ok && !self.nodes[id].is_class {
            let anonymous = if self.nodes[id].parent.is_some() { " anonymous " } else { "" };
            let kind = if is_structure { "STRUCTURE" } else { "UNION" };
            let message = format!(
                "PDB {anonymous}{kind} reconstruction failed to align {}",
                self.nodes[id].composite().data_type().get_data_type_path()
            );
            self.error(&message);
        }
        self.sync_up(id);
    }

    /// `setComputedAlignment`: sets the alignment of the composite unless it does not make sense.
    fn set_computed_alignment(composite: &mut Composite_) {
        // the alignment of the immediate components only: those saw this method for their own
        let mut composite_alignment = 1;
        for component in composite.composite().get_defined_components() {
            let data_type = component.get_data_type();
            let offset = component.get_offset();
            let alignment = data_type.get_alignment();
            if alignment > 0 && offset % alignment != 0 {
                return;
            }
            composite_alignment = composite_alignment.max(alignment);
        }
        if composite.data_type().get_length() % composite_alignment != 0 {
            return;
        }
        let _ = composite.composite_mut().align(composite_alignment);
    }

    /// `removeUnnecessaryPadding`.
    fn remove_unnecessary_padding(packed: &mut Composite_) {
        let Composite_::Structure(structure) = packed else { return };
        let preferred_length = structure.get_length();
        let original_count = Composite::get_defined_components(structure).len();
        let last_index = original_count as i32 - 1;
        // the components are the same objects throughout in Java: an original index is now `index - removed`
        let mut removed = 0usize;
        for original_index in 0..original_count {
            let index = original_index - removed;
            let current = Composite::get_defined_components(structure);
            let component = &current[index];
            if !Self::is_padding_component(&**component, true) {
                continue; // leave bit-field padding intact
            }
            let next_component_offset = if (original_index as i32) < last_index { current[index + 1].get_offset() } else { -1 };
            let ordinal = component.get_ordinal();
            let data_type = component.get_data_type();
            // experiment with the padding's removal and restore it if the removal impacts the structure
            let _ = Composite::delete(structure, ordinal);
            let moved = next_component_offset > 0
                && Composite::get_defined_components(structure).get(index).map_or(true, |next| next.get_offset() != next_component_offset);
            if structure.get_length() != preferred_length || moved {
                // restore the padding component
                let _ = Composite::insert_with_length_and_name(structure, ordinal, data_type, -1, Some(PADDING_COMPONENT_NAME.to_string()), None);
            } else {
                removed += 1;
            }
        }
    }

    /// `removeAllPadding`.
    fn remove_all_padding(composite: &mut Composite_) {
        let Composite_::Structure(structure) = composite else { return };
        let do_delete = structure.is_packing_enabled();
        let defined = Composite::get_defined_components(structure);
        for component in defined.iter().rev() {
            if Self::is_padding_component(&**component, false) {
                if do_delete {
                    let _ = Composite::delete(structure, component.get_ordinal());
                } else {
                    let _ = Structure::clear_component(structure, component.get_ordinal());
                }
            }
        }
    }

    fn is_padding_component(component: &dyn DataTypeComponent, skip_bit_fields: bool) -> bool {
        if skip_bit_fields && component.is_bit_field_component() {
            return false;
        }
        component.get_field_name().as_deref() == Some(PADDING_COMPONENT_NAME)
    }

    /// `isGoodAlignment`.
    fn is_good_alignment(&self, id: usize, test: &Composite_, preferred_size: i32) -> bool {
        let mut align_ok = true;
        if preferred_size > 0 && test.composite().get_num_components() != 0 {
            align_ok = test.data_type().get_length() == preferred_size;
        }
        if align_ok && self.nodes[id].is_structure_container() {
            // verify that the components did not move
            let non_packed = Composite::get_defined_components(self.nodes[id].composite().structure());
            for (index, component) in test.composite().get_components().iter().enumerate() {
                let Some(non_packed_component) = non_packed.get(index) else { return false };
                if !Self::is_component_unchanged(&**component, &**non_packed_component) {
                    align_ok = false;
                    break;
                }
            }
        }
        align_ok
    }

    fn is_component_unchanged(component: &dyn DataTypeComponent, non_packed: &dyn DataTypeComponent) -> bool {
        if non_packed.get_offset() != component.get_offset()
            || non_packed.get_length() != component.get_length()
            || non_packed.is_bit_field_component() != component.is_bit_field_component()
        {
            return false;
        }
        if component.is_bit_field_component() {
            let (Some(a), Some(b)) = (
                component.get_data_type().as_bit_field_data_type().map(|bf| (bf.get_bit_offset(), bf.get_bit_size())),
                non_packed.get_data_type().as_bit_field_data_type().map(|bf| (bf.get_bit_offset(), bf.get_bit_size())),
            ) else {
                return false;
            };
            if a != b {
                return false;
            }
        }
        true
    }

    /// `getOrdinal`: the ordinal of the component of a field name.
    fn get_ordinal(&self, id: usize, field_name: &str) -> Option<i32> {
        let composite = self.nodes[id].composite().composite();
        let count = composite.get_num_components();
        (0..count).find(|ordinal| {
            composite.get_component(*ordinal).ok().is_some_and(|c| c.get_field_name().as_deref() == Some(field_name))
        })
    }

    /// `memberNameChanged`.
    fn member_name_changed(&mut self, id: usize, old_field_name: &str, new_field_name: &str) {
        if !self.nodes[id].is_container() {
            return;
        }
        if let Some(ordinal) = self.get_ordinal(id, old_field_name) {
            self.nodes[id].composite_mut().set_field_name(ordinal, new_field_name);
        }
    }

    /// `memberChanged`: replaces the existing member with the container that took its place.
    fn member_changed(&mut self, id: usize, field_name: &str, container: usize) {
        assert!(self.nodes[container].is_container());
        let (container_type, container_length, container_name, container_offset) = {
            let c = &self.nodes[container];
            (c.composite().snapshot(), c.length(), c.member_name.clone(), c.member_offset)
        };
        if self.nodes[id].is_union_container() {
            let union = self.nodes[id].composite_mut();
            let count = union.composite().get_num_components();
            for i in 0..count {
                let Ok(component) = union.composite().get_component(i) else { continue };
                if component.get_field_name().as_deref() == Some(field_name) {
                    let _ = Composite::delete(union.composite_mut(), i);
                    let _ = Composite::insert_with_length_and_name(
                        union.composite_mut(),
                        i,
                        share_data_type(&container_type),
                        container_length,
                        container_name.clone(),
                        None,
                    );
                    break;
                }
            }
        } else if self.nodes[id].is_structure_container() {
            let structure = self.nodes[id].composite_mut().structure_mut();
            // complicated by bit-fields, where several components may occupy the same byte
            let _ = Structure::delete_at_offset(structure, container_offset);
            let _ = Structure::insert_at_offset(structure, container_offset, share_data_type(&container_type), container_length);
            self.nodes[id]
                .structure_member_offset_map
                .as_mut()
                .expect("a structure container has an offset map")
                .insert(container_offset, Entry::Member(container));
        }
    }

    /// `kidnapElderSiblingsFromParentStructure`: removes from the parent the members after this one, and returns
    /// them.
    fn kidnap_elder_siblings_from_parent_structure(&mut self, id: usize) -> Vec<Entry> {
        let mut list = Vec::new();
        let Some(parent) = self.nodes[id].parent else { return list };
        if !self.nodes[parent].is_structure_container() {
            return list;
        }
        let member_offset = self.nodes[id].member_offset;
        // the offset map may hold groups, which are several components of the parent structure
        let offsets: Vec<(i32, Entry)> = self.nodes[parent]
            .structure_member_offset_map
            .as_ref()
            .map(|m| m.iter().map(|(k, v)| (*k, *v)).collect())
            .unwrap_or_default();
        for (_, entry) in &offsets {
            if self.entry_offset(*entry) >= member_offset && *entry != Entry::Member(id) {
                list.push(*entry);
            }
        }
        // sibling bit-fields at the same offset must be removed, but the first is left to ease the component swap
        let mut skip_if_equal = true;
        let mut truncate_ordinal = -1;
        let components = Composite::get_components(self.nodes[parent].composite().structure());
        for component in components {
            let offset = component.get_offset();
            if offset >= member_offset {
                if skip_if_equal && offset == member_offset {
                    skip_if_equal = false;
                } else {
                    if truncate_ordinal < 0 {
                        truncate_ordinal = component.get_ordinal();
                    }
                    self.nodes[parent].structure_member_offset_map.as_mut().expect("a structure container").remove(&offset);
                }
            }
        }
        if truncate_ordinal >= 0 {
            let structure = self.nodes[parent].composite_mut().structure_mut();
            while structure.get_num_components() > truncate_ordinal {
                if Composite::delete(structure, truncate_ordinal).is_err() {
                    break;
                }
            }
        }
        let own_length = self.nodes[id].length();
        let parent_length = self.nodes[parent].length();
        self.nodes[parent]
            .structure_member_range_map
            .as_mut()
            .expect("a structure container has a range map")
            .paint_range(i64::from(member_offset + own_length), i64::from(parent_length), -1);
        list
    }

    /// `transformIntoUnionContainer`.
    fn transform_into_union_container(&mut self, id: usize) -> bool {
        let parent = self.nodes[id].parent.expect("only a member of a container becomes a union");
        if self.depth(id) >= MAX_CONSTRUCTION_DEPTH {
            let message = format!("PDB composite reconstruction exceeded maximum allowed depth: {}", self.outermost_data_type_name(id));
            self.error(&message);
            return false;
        }

        // remove the siblings from the parent whose offsets are greater
        let elder_siblings = self.kidnap_elder_siblings_from_parent_structure(id);

        let member_copy = self.copy_member(id);
        self.nodes[member_copy].member_offset = 0;

        let temp_category_path = self.nodes[parent].composite().data_type().get_category_path();
        let temp_name = self.allocate_temporary_container_name("union");
        let mut nested_union = UnionDataType::with_manager(temp_category_path, temp_name.clone(), Some(self.dtm()));

        let member_data_type = self.nodes[id].data_type.clone().expect("a member has a data type");
        let member_name = self.nodes[id].member_name.clone();
        let copy_comment = self.nodes[member_copy].comment();
        let _ = Composite::add_with_name(&mut nested_union, member_data_type.as_component_type(), member_name.clone(), copy_comment);

        let old_name = member_name.unwrap_or_default();
        {
            let node = &mut self.nodes[id];
            node.member_name = Some(temp_name);
            node.data_type = Some(MemberDataType::Composite(Composite_::Union(nested_union)));
            node.member_is_zero_length_array = false;
            node.member_data_type_name = None; // signifies a container
        }
        self.initialize_container(id);

        self.nodes[id].union_member_list.as_mut().expect("a union container").push(Entry::Member(member_copy));
        self.nodes[member_copy].parent = Some(id);

        if !elder_siblings.is_empty() {
            if !self.transform_into_structure_container(member_copy) {
                return false;
            }
            for sibling in elder_siblings {
                let offset = self.entry_offset(sibling) - self.nodes[id].member_offset;
                self.entry_set_offset(sibling, offset);
                if !self.entry_add_to_structure(sibling, member_copy) {
                    return false;
                }
            }
        }

        self.member_changed(parent, &old_name, id);
        self.sync_up(id);
        true
    }

    /// `transformIntoStructureContainer`.
    fn transform_into_structure_container(&mut self, id: usize) -> bool {
        let parent = self.nodes[id].parent.expect("only a member of a container becomes a structure");
        if self.depth(id) >= MAX_CONSTRUCTION_DEPTH {
            let message = format!("PDB composite reconstruction exceeded maximum allowed depth: {}", self.outermost_data_type_name(id));
            self.error(&message);
            return false;
        }

        let member_copy = self.copy_member(id);

        let temp_category_path = self.nodes[parent].composite().data_type().get_category_path();
        let temp_name = self.allocate_temporary_container_name("struct");
        let nested_structure = StructureDataType::with_manager(temp_category_path, temp_name.clone(), 0, Some(self.dtm()));

        {
            let node = &mut self.nodes[id];
            node.member_name = Some(temp_name);
            node.member_offset = 0;
            node.data_type = Some(MemberDataType::Composite(Composite_::Structure(nested_structure)));
            node.member_is_zero_length_array = false;
            node.member_data_type_name = None; // signifies a container
        }
        self.initialize_container(id);

        let copy_name = self.nodes[member_copy].member_name.clone().unwrap_or_default();
        self.member_changed(parent, &copy_name, id);

        self.add_structure_member(id, member_copy)
    }

    /// `getMinimumPackedStructureLength`.
    fn minimum_packed_structure_length(&self, id: usize) -> i32 {
        let map = self.nodes[id].structure_member_offset_map.as_ref().expect("a structure container");
        match map.iter().next_back() {
            None => 0,
            Some((last_offset, last_member)) => *last_offset + self.entry_length(*last_member),
        }
    }

    /// `insertMinimalStructurePadding`: inserts the least padding into the structure before a component is added
    /// so that packing can place the component at its intended offset.
    fn insert_minimal_structure_padding(&mut self, id: usize, next_component_offset: i32, data_type: &dyn DataType) {
        let mut struct_len = self.minimum_packed_structure_length(id);
        if next_component_offset <= struct_len {
            return;
        }
        if data_type.as_abstract_integer().is_some() {
            let size = data_type.get_length();
            let node = &mut self.nodes[id];
            node.largest_primitive_size = node.largest_primitive_size.max(size);
        }
        let mut fill_space = next_component_offset - struct_len;
        while fill_space > 0 {
            let aligned_offset = get_aligned_offset(data_type.get_alignment(), struct_len);
            if aligned_offset == next_component_offset {
                return;
            }
            let Some(padding) = self.padding_data_type(id, next_component_offset, struct_len) else { return };
            let padding_offset = get_aligned_offset(padding.get_alignment(), struct_len);
            let structure = self.nodes[id].composite_mut().structure_mut();
            let _ = Structure::insert_at_offset_with_name(
                structure,
                padding_offset,
                share_data_type(&padding),
                -1,
                Some(PADDING_COMPONENT_NAME.to_string()),
                None,
            );
            self.nodes[id].has_structure_padding = true;
            struct_len = self.nodes[id].composite().structure().get_length();
            fill_space = next_component_offset - struct_len;
        }
    }

    /// `getPaddingDataType`.
    fn padding_data_type(&self, id: usize, next_component_offset: i32, struct_len: i32) -> Option<Arc<dyn DataType>> {
        let largest = self.nodes[id].largest_primitive_size;
        if largest <= 1 {
            return Some(Arc::new(CharDataType::new(Some(self.dtm()))));
        }
        let mut padding_size = largest;
        while padding_size > 1 {
            let padding = get_signed_data_type(padding_size, Some(self.dtm()));
            let aligned_offset = get_aligned_offset(padding.get_alignment(), struct_len);
            if aligned_offset + padding_size <= next_component_offset {
                return Some(padding);
            }
            padding_size -= 1;
        }
        Some(Arc::new(CharDataType::new(Some(self.dtm()))))
    }

    /// `insertMinimalStructureBitfield`: inserts a bit-field without creating additional undefined padding
    /// components (keeping to the minimal storage size).
    fn insert_minimal_structure_bitfield(&mut self, id: usize, member_offset: i32, member_name: Option<String>, bit_field: &PdbBitField, comment: Option<String>) {
        let base_offset_adjustment = bit_field.get_bit_offset_within_base() / 8;
        let structure = self.nodes[id].composite_mut().structure_mut();
        let _ = Structure::insert_bit_field_at(
            structure,
            member_offset + base_offset_adjustment,
            bit_field.get_storage_size(),
            bit_field.get_bit_offset(),
            share_data_type(bit_field.get_base_data_type()),
            bit_field.get_declared_bit_size(),
            member_name,
            comment,
        );
    }

    fn is_related_bit_field_at(&self, id: usize, conflict_offset: i32, new_member: usize) -> bool {
        assert!(self.nodes[id].is_container());
        if conflict_offset < 0 || !self.nodes[new_member].is_bit_field_member() {
            return false;
        }
        let conflict_member = self.nodes[id].structure_member_offset_map.as_ref().and_then(|m| m.get(&conflict_offset)).copied();
        self.is_related_bit_field(id, conflict_member, new_member)
    }

    /// `isRelatedBitField(CompositeMember, DefaultCompositeMember)`.
    fn is_related_bit_field(&self, id: usize, existing: Option<Entry>, new_member: usize) -> bool {
        if !self.nodes[new_member].is_bit_field_member() {
            return false;
        }
        let Some(existing) = existing else { return false };
        if self.nodes[id].is_union_container() && self.entry_is_structure_container(existing) {
            let Entry::Member(structure) = existing else { return false };
            let offset = self.nodes[new_member].member_offset;
            return self.is_related_bit_field_at(structure, offset, new_member);
        }
        if !self.entry_is_bit_field_member(existing)
            || self.entry_offset(existing) != self.nodes[new_member].member_offset
            || self.entry_length(existing) != self.nodes[new_member].length()
        {
            return false;
        }
        // grouped bit-fields are assumed to be added sequentially; unioned bit-fields cannot be told apart
        // from those in a structure
        let composite = self.nodes[id].composite().composite();
        let Ok(last) = composite.get_component(composite.get_num_components() - 1) else { return false };
        let last_type = last.get_data_type();
        if !last_type.is_bit_field_type() && !last.is_undefined() {
            return false;
        }
        let Some(MemberDataType::BitField(new_bit_field)) = &self.nodes[new_member].data_type else { return false };

        // little endian bit-field packing is assumed
        let consumed = match existing {
            Entry::Group(group) => self.group_consumed_bits(group),
            Entry::Member(existing_id) => match &self.nodes[existing_id].data_type {
                Some(MemberDataType::BitField(conflict)) => conflict.get_bit_offset() + conflict.bit_field_data_type().get_bit_size(),
                _ => return false,
            },
        };

        let mut relative_bit_offset = 0;
        let bit_offset_within_base = new_bit_field.get_bit_offset_within_base();
        if bit_offset_within_base >= 0 {
            relative_bit_offset = bit_offset_within_base - consumed;
            if relative_bit_offset < 0 {
                return false; // overlap
            }
        }
        // ensure that the bit-fields can be packed together
        consumed + relative_bit_offset + new_bit_field.get_declared_bit_size() <= 8 * new_bit_field.get_base_type_size()
    }

    /// `getPaddingBitField`: the filler a bit-field needs before it, when its offset says so.
    fn padding_bit_field(&mut self, group: Option<usize>, next: usize) -> Option<usize> {
        let next_bit_offset = group.map_or(0, |g| self.group_consumed_bits(g));
        let Some(MemberDataType::BitField(next_bit_field)) = self.nodes[next].data_type.clone() else {
            panic!("a bit-field member is expected");
        };
        let bit_offset_within_base = next_bit_field.get_bit_offset_within_base();
        if bit_offset_within_base > next_bit_offset {
            // if the bit offset was specified, padding may be required
            let filler_bit_size = bit_offset_within_base - next_bit_offset;
            let offset = self.nodes[next].member_offset;
            return self.new_padding_bit_field(offset, next_bit_field.get_base_data_type().clone(), filler_bit_size, next_bit_offset);
        }
        None
    }

    /// `addStructureMember`.
    fn add_structure_member(&mut self, id: usize, member: usize) -> bool {
        let member_offset = self.nodes[member].member_offset;
        // a conflict within the structure container is deferred
        let conflict_offset = self.nodes[id]
            .structure_member_range_map
            .as_ref()
            .expect("a structure container has a range map")
            .get_value(i64::from(member_offset));
        if conflict_offset < 0 {
            let mut member = member;
            let mut deferred_bit_field_member = None;

            if self.nodes[member].is_bit_field_member() {
                let padding = self.padding_bit_field(None, member);
                if let Some(padding) = padding {
                    deferred_bit_field_member = Some(member);
                    member = padding;
                }
                let Some(MemberDataType::BitField(bit_field)) = self.nodes[member].data_type.clone() else { return false };
                let offset = self.nodes[member].member_offset;
                self.insert_minimal_structure_padding(id, offset, &**bit_field.get_base_data_type());
                let name = self.nodes[member].member_name.clone();
                let comment = self.nodes[member].comment();
                self.insert_minimal_structure_bitfield(id, offset, name, &bit_field, comment);
            } else {
                let offset = self.nodes[member].member_offset;
                let Some(data_type) = self.nodes[member].data_type.clone() else { return false };
                let component_type = data_type.as_component_type();
                self.insert_minimal_structure_padding(id, offset, &*component_type);
                let length = self.nodes[member].length();
                let name = self.nodes[member].member_name.clone();
                let comment = self.nodes[member].comment();
                let structure = self.nodes[id].composite_mut().structure_mut();
                let _ = Structure::insert_at_offset_with_name(structure, offset, component_type, length, name, comment);
            }

            self.nodes[member].parent = Some(id);
            let offset = self.nodes[member].member_offset;
            let length = self.nodes[member].length();
            self.nodes[id].structure_member_offset_map.as_mut().expect("a structure container").insert(offset, Entry::Member(member));
            self.nodes[id]
                .structure_member_range_map
                .as_mut()
                .expect("a structure container has a range map")
                .paint_range(i64::from(offset), i64::from(offset + length - 1), offset);

            if let Some(deferred) = deferred_bit_field_member {
                return self.add_structure_member(id, deferred);
            }

            self.size_changed_of_parent(id);
            self.sync_up(id);
            return true;
        }

        let conflict_member = *self.nodes[id]
            .structure_member_offset_map
            .as_ref()
            .and_then(|m| m.get(&conflict_offset))
            .expect("a painted offset is a member's");

        if self.is_related_bit_field_at(id, conflict_offset, member) {
            let group = match conflict_member {
                Entry::Group(group) => group,
                Entry::Member(conflict) => {
                    let group = self.groups.len();
                    self.groups.push(Group::default());
                    self.add_to_group(group, conflict);
                    let group_offset = self.entry_offset(Entry::Group(group));
                    self.nodes[id]
                        .structure_member_offset_map
                        .as_mut()
                        .expect("a structure container")
                        .insert(group_offset, Entry::Group(group));
                    group
                }
            };

            let mut member = member;
            let mut deferred_bit_field_member = None;
            let padding = self.padding_bit_field(Some(group), member);
            if let Some(padding) = padding {
                deferred_bit_field_member = Some(member);
                member = padding;
            }
            let Some(MemberDataType::BitField(bit_field)) = self.nodes[member].data_type.clone() else { return false };

            // an error if the member and the conflicting member have not the same offset and type length: this
            // assumes bit-field packing does not mix type sizes together as gcc does
            self.add_to_group(group, member);

            let offset = self.nodes[member].member_offset;
            let name = self.nodes[member].member_name.clone();
            let comment = self.nodes[member].comment();
            self.insert_minimal_structure_bitfield(id, offset, name, &bit_field, comment);

            self.nodes[member].parent = Some(id);

            if let Some(deferred) = deferred_bit_field_member {
                return self.add_structure_member(id, deferred);
            }
            self.sync_up(id);
            return true;
        }

        // adjust this member's offset for its addition to the container
        let offset = self.nodes[member].member_offset - self.entry_offset(conflict_member);
        self.nodes[member].member_offset = offset;
        self.entry_add_member(conflict_member, member)
    }

    /// `BitFieldGroupCompositeMember.addToGroup`.
    fn add_to_group(&mut self, group: usize, member: usize) {
        assert!(self.nodes[member].is_single_bit_field_member(), "expected single bit-field member");
        if let Some(first) = self.groups[group].list.first() {
            assert!(
                self.nodes[member].member_offset == self.nodes[*first].member_offset && self.nodes[member].length() == self.nodes[*first].length(),
                "expected bit-field member with same offset and length"
            );
        }
        self.nodes[member].bit_field_group = Some(group);
        self.groups[group].list.push(member);
    }

    /// `parent.sizeChanged(this)`: the parent paints the offsets the grown member covers.
    fn size_changed_of_parent(&mut self, id: usize) {
        if let Some(parent) = self.nodes[id].parent {
            self.size_changed(parent, id);
        }
    }

    /// `sizeChanged`.
    fn size_changed(&mut self, id: usize, member: usize) {
        let offset = self.nodes[member].member_offset;
        let length = self.nodes[member].length();
        if let Some(range_map) = self.nodes[id].structure_member_range_map.as_mut() {
            range_map.paint_range(i64::from(offset), i64::from(offset + length - 1), offset);
        }
        if let Some(parent) = self.nodes[id].parent {
            self.size_changed(parent, id);
        }
    }

    /// `addUnionMember`.
    fn add_union_member(&mut self, id: usize, member: usize) -> bool {
        if self.nodes[member].member_offset == 0 {
            let list = self.nodes[id].union_member_list.clone().unwrap_or_default();
            if !list.is_empty() && self.nodes[member].is_bit_field_member() {
                let last = *list.last().expect("the list is not empty");
                if self.is_related_bit_field(id, Some(last), member) {
                    if self.entry_is_single_bit_field_member(last) {
                        let Entry::Member(last_member) = last else { return false };
                        if !self.transform_into_structure_container(last_member) {
                            return false;
                        }
                    }
                    return self.entry_add_member(last, member);
                }
            }

            self.nodes[id].union_member_list.as_mut().expect("a union container").push(Entry::Member(member));
            self.nodes[member].parent = Some(id);
            let component_type = self.nodes[member].data_type.clone().expect("a member has a data type").as_component_type();
            let name = self.nodes[member].member_name.clone();
            let comment = self.nodes[member].comment();
            let _ = Composite::add_with_name(self.nodes[id].composite_mut().composite_mut(), component_type, name, comment);
            self.size_changed_of_parent(id);
            self.sync_up(id);
            if self.nodes[member].member_is_zero_length_array && !self.transform_into_structure_container(member) {
                return false;
            }
            return true;
        }

        let list = self.nodes[id].union_member_list.clone().unwrap_or_default();
        let last_union_member = list.last().copied();

        // the offsets are assumed to ascend, and never to reach back to a union member before the last one

        let Some(last_union_member) = last_union_member else {
            self.nodes[member].parent = Some(id);
            if !self.transform_into_structure_container(member) {
                return false;
            }
            let data_type = self.nodes[member].composite().snapshot();
            let name = self.nodes[member].member_name.clone();
            let _ = Composite::add_with_name(self.nodes[id].composite_mut().composite_mut(), share_data_type(&data_type), name, None);
            self.nodes[id].union_member_list.as_mut().expect("a union container").push(Entry::Member(member));
            self.size_changed_of_parent(id);
            self.sync_up(id);
            return true;
        };

        let last_offset = self.entry_offset(last_union_member);
        if self.entry_is_structure_container(last_union_member) && self.nodes[member].member_offset >= last_offset {
            let Entry::Member(structure) = last_union_member else { return false };
            let relative = self.nodes[member].member_offset - last_offset;
            if self.is_related_bit_field_at(structure, relative, member) {
                // pack the bit-field into the member structure with the related bit-field(s)
                self.nodes[member].member_offset -= last_offset;
                return self.entry_add_member(last_union_member, member);
            }
        }

        if self.nodes[member].member_offset >= last_offset + self.entry_length(last_union_member) {
            // the placement is rather speculative: a structure is assumed to be required
            self.nodes[member].member_offset -= last_offset;
            return self.entry_add_member(last_union_member, member);
        }

        // the union must be forced into a structure transformation
        if let Entry::Member(last) = last_union_member {
            if self.nodes[last].is_union_container() && !self.transform_into_structure_container(last) {
                return false;
            }
        }
        self.entry_add_member(last_union_member, member)
    }

    /// `addMember(DefaultCompositeMember)`.
    fn add_member(&mut self, id: usize, member: usize) -> bool {
        let usable = self.nodes[member].data_type.as_ref().is_some_and(|dt| dt.length() > 0);
        if !usable {
            let message = format!(
                "Failed to resolve member datatype for '{}': {}",
                self.nodes[id].data_type_name(),
                self.nodes[member].data_type_name()
            );
            let _ = message; // `Msg.debug`
            return false;
        }

        if !self.nodes[id].is_container() {
            if self.nodes[member].member_offset != 0 {
                if !self.transform_into_structure_container(id) {
                    return false;
                }
            } else if !self.transform_into_union_container(id) {
                return false;
            }
        }

        if self.nodes[id].is_union_container() {
            return self.add_union_member(id, member);
        }
        self.add_structure_member(id, member)
    }

    /// Collects the anonymous composites below `id`, outermost first.
    fn collect_nested(&self, id: usize, out: &mut Vec<Composite_>) {
        let children: Vec<Entry> = if let Some(map) = &self.nodes[id].structure_member_offset_map {
            map.values().copied().collect()
        } else {
            self.nodes[id].union_member_list.clone().unwrap_or_default()
        };
        for child in children {
            if let Entry::Member(child_id) = child {
                if self.nodes[child_id].is_container() {
                    out.push(self.nodes[child_id].composite().clone());
                    self.collect_nested(child_id, out);
                }
            }
        }
    }
}

/// `applyDataTypeMembers`: builds up an empty composite by applying the members.
///
/// `preferred_composite_size` is the size the composite should have, or at most 0 when it is not known;
/// `packing_disabled` disables any attempted use of packing on the composite and the composites generated for it;
/// `error_consumer` is told what failed. Returns `None` when the members cannot be added (the composite is then to
/// be cleared), otherwise the composite and the anonymous composites within it.
pub fn apply_data_type_members(
    composite: Composite_,
    packing_disabled: bool,
    is_class: bool,
    preferred_composite_size: i32,
    members: &[PdbMemberSpec],
    organization: Arc<DataOrganizationImpl>,
    error_consumer: &mut dyn FnMut(&str),
) -> Option<ReconstructedComposite> {
    let mut builder = Builder {
        nodes: Vec::new(),
        groups: Vec::new(),
        manager: OrganizationManager(organization.clone()),
        organization,
        error_consumer,
        next_temporary_value: 0,
    };
    let root = builder.new_root(is_class, composite);
    for member in members {
        let node = builder.new_member(member);
        if !builder.add_member(root, node) {
            return None;
        }
    }
    builder.finalize_data_type(root, preferred_composite_size, packing_disabled);
    let mut nested = Vec::new();
    builder.collect_nested(root, &mut nested);
    let root = builder.nodes[root].composite().clone();
    Some(ReconstructedComposite { root, nested })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::data::built_in_data_type_manager::BuiltInDataTypeManager;
    use crate::program::model::data::category_path::ROOT;

    fn organization() -> Arc<DataOrganizationImpl> {
        // the data organization of x86-64.cspec, as `CompositeMemberTest` sets it up
        use crate::program::model::data::bit_field_packing_impl::BitFieldPackingImpl;
        let mut org = DataOrganizationImpl::get_default_organization(None);
        org.set_big_endian(false);
        org.set_absolute_max_alignment(0);
        org.set_machine_alignment(2);
        org.set_default_pointer_alignment(8);
        org.set_pointer_size(8);
        org.set_size_alignment(8, 8);
        let mut packing = BitFieldPackingImpl::new();
        packing.set_use_ms_convention(true);
        org.set_bit_field_packing(packing);
        Arc::new(org)
    }

    /// A built-in by name, or `name[count]` of one (`PdbDataTypeParser`).
    fn data_type(name: &str, org: &Arc<DataOrganizationImpl>) -> Arc<dyn DataType> {
        let manager = OrganizationManager(Arc::clone(org));
        if let Some((base, rest)) = name.split_once('[') {
            let count: i32 = rest.trim_end_matches(']').parse().unwrap();
            return Arc::new(ArrayDataType::new(data_type(base, org), count).unwrap());
        }
        let built_in = BuiltInDataTypeManager::get_data_type_manager().get_built_in(name).unwrap_or_else(|| panic!("no built-in {name}"));
        if built_in.has_language_dependant_length() {
            Arc::from(built_in.clone_data_type(&manager))
        } else {
            built_in
        }
    }

    /// `MyPdbMember`: `name[:bitSize:bitOffset]` (hex) of a data type, at an offset.
    fn member(name: &str, type_name: &str, offset: i32, org: &Arc<DataOrganizationImpl>) -> PdbMemberSpec {
        let base = data_type(type_name, org);
        let is_zero_length_array = base.as_array().is_some_and(|a| a.get_num_elements() == 0);
        let mut parts = name.split(':');
        let field_name = parts.next().unwrap().to_string();
        let hex = |s: &str| i32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
        let data_type = match (parts.next(), parts.next()) {
            (Some(size), Some(bit_offset)) => PdbMemberDataType::BitField(PdbBitField::new(base, hex(size), hex(bit_offset)).unwrap()),
            _ => PdbMemberDataType::Plain(base),
        };
        PdbMemberSpec { name: field_name, data_type, offset, comment: None, is_zero_length_array }
    }

    fn structure(name: &str, org: &Arc<DataOrganizationImpl>) -> Composite_ {
        Composite_::Structure(StructureDataType::with_manager(ROOT.clone(), name, 0, Some(&OrganizationManager(Arc::clone(org)))))
    }

    fn union(name: &str, org: &Arc<DataOrganizationImpl>) -> Composite_ {
        Composite_::Union(UnionDataType::with_manager(ROOT.clone(), name, Some(&OrganizationManager(Arc::clone(org)))))
    }

    fn reconstruct(composite: Composite_, packing_disabled: bool, size: i32, members: &[(&str, &str, i32)]) -> ReconstructedComposite {
        let org = organization();
        let members: Vec<PdbMemberSpec> = members.iter().map(|(n, t, o)| member(n, t, *o, &org)).collect();
        let mut messages = Vec::new();
        let result = apply_data_type_members(composite, packing_disabled, false, size, &members, org, &mut |m: &str| messages.push(m.to_string()));
        result.expect("the members were added")
    }

    fn check(expected: &str, result: &ReconstructedComposite) {
        use crate::program::model::data::composite_internal::to_string;
        let mut dump = to_string(result.root.as_composite());
        let mut nested: Vec<&Composite_> = result.nested.iter().collect();
        nested.sort_by_key(|c| c.as_data_type().get_path_name());
        for child in nested {
            dump.push_str(&to_string(child.as_composite()));
        }
        assert_eq!(dump.trim(), expected.trim());
    }

    #[test]
    fn a_union_of_a_structure_of_bit_fields_with_padding() {
        let org = organization();
        let result = reconstruct(
            union("testUnion", &org),
            false,
            8,
            &[("field1:0x1:0xb", "int", 4), ("field2:0x4:0xc", "int", 4), ("fieldSHORT", "short", 0)],
        );
        check(
            "/testUnion\npack()\nUnion testUnion {\n   0   testUnion_s_0   8   _s_0   \"\"\n   0   short   2   fieldSHORT   \"\"\n}\nLength: 8 Alignment: 4\n/testUnion/testUnion_s_0\npack()\nStructure testUnion_s_0 {\n   0   int   4   _padding_   \"\"\n   4   int:11(0)   2   _padding_   \"\"\n   5   int:1(3)   1   field1   \"\"\n   5   int:4(4)   1   field2   \"\"\n}\nLength: 8 Alignment: 4",
            &result,
        );
    }

    #[test]
    fn a_simple_structure_with_bit_fields() {
        let org = organization();
        let result = reconstruct(
            structure("struct", &org),
            false,
            12,
            &[
                ("a", "uchar", 0),
                ("b:0x4:0x0", "uchar", 1),
                ("c:0x4:0x4", "uchar", 1),
                ("d:0x4:0x0", "uchar", 2),
                ("e:0x4:0x0", "uint", 4),
                ("f", "ushort", 8),
            ],
        );
        check(
            "/struct\npack()\nStructure struct {\n   0   uchar   1   a   \"\"\n   1   uchar:4(0)   1   b   \"\"\n   1   uchar:4(4)   1   c   \"\"\n   2   uchar:4(0)   1   d   \"\"\n   4   uint:4(0)   1   e   \"\"\n   8   ushort   2   f   \"\"\n}\nLength: 12 Alignment: 4",
            &result,
        );
    }

    #[test]
    fn a_pack_one_structure_with_bit_fields() {
        let org = organization();
        let result = reconstruct(
            structure("struct", &org),
            false,
            9,
            &[
                ("a", "uchar", 0),
                ("b:0x4:0x0", "uchar", 1),
                ("c:0x4:0x4", "uchar", 1),
                ("d:0x4:0x0", "uchar", 2),
                ("e:0x4:0x0", "uint", 3),
                ("f", "ushort", 7),
            ],
        );
        check(
            "/struct\npack(1)\nStructure struct {\n   0   uchar   1   a   \"\"\n   1   uchar:4(0)   1   b   \"\"\n   1   uchar:4(4)   1   c   \"\"\n   2   uchar:4(0)   1   d   \"\"\n   3   uint:4(0)   1   e   \"\"\n   7   ushort   2   f   \"\"\n}\nLength: 9 Alignment: 1",
            &result,
        );
    }

    #[test]
    fn a_structure_no_packing_reproduces() {
        let org = organization();
        let result = reconstruct(
            structure("struct", &org),
            false,
            9,
            &[("a", "uchar", 0), ("b:0x4:0x0", "uchar", 1), ("e:0x4:0x0", "uint", 3), ("f", "ushort", 7)],
        );
        check(
            "/struct\npack(disabled)\nStructure struct {\n   0   uchar   1   a   \"\"\n   1   uchar:4(0)   1   b   \"\"\n   3   uint:4(0)   1   e   \"\"\n   7   ushort   2   f   \"\"\n}\nLength: 9 Alignment: 1",
            &result,
        );
    }

    #[test]
    fn a_structure_with_filler_bit_fields() {
        let org = organization();
        let members = [
            ("a", "uchar", 0),
            ("b:0x2:0x2", "uchar", 1),
            ("c1:0x1:0x4", "uchar", 1),
            ("c2:0x1:0x6", "uchar", 1),
            ("d:0x7:0x0", "uchar", 2),
            ("e:0x4:0x0", "uint", 4),
            ("f", "ushort", 8),
        ];
        let result = reconstruct(structure("struct", &org), false, 12, &members);
        check(
            "/struct\npack()\nStructure struct {\n   0   uchar   1   a   \"\"\n   1   uchar:2(0)   1   _padding_   \"\"\n   1   uchar:2(2)   1   b   \"\"\n   1   uchar:1(4)   1   c1   \"\"\n   1   uchar:1(5)   1   _padding_   \"\"\n   1   uchar:1(6)   1   c2   \"\"\n   2   uchar:7(0)   1   d   \"\"\n   4   uint:4(0)   1   e   \"\"\n   8   ushort   2   f   \"\"\n}\nLength: 12 Alignment: 4",
            &result,
        );
        let result = reconstruct(structure("struct", &org), true, 12, &members);
        check(
            "/struct\naligned(4) pack(disabled)\nStructure struct {\n   0   uchar   1   a   \"\"\n   1   uchar:2(2)   1   b   \"\"\n   1   uchar:1(4)   1   c1   \"\"\n   1   uchar:1(6)   1   c2   \"\"\n   2   uchar:7(0)   1   d   \"\"\n   4   uint:4(0)   1   e   \"\"\n   8   ushort   2   f   \"\"\n}\nLength: 12 Alignment: 4",
            &result,
        );
    }

    #[test]
    fn unioned_structures_with_filler_bit_fields() {
        let org = organization();
        let result = reconstruct(
            structure("struct", &org),
            false,
            1,
            &[
                ("a0:0x1:0x0", "char", 0),
                ("a2:0x1:0x2", "char", 0),
                ("a4:0x1:0x4", "char", 0),
                ("a1:0x1:0x1", "char", 0),
                ("a3:0x1:0x3", "char", 0),
                ("a5:0x1:0x5", "char", 0),
            ],
        );
        check(
            "/struct\npack()\nStructure struct {\n   0   struct_u_0   1      \"\"\n}\nLength: 1 Alignment: 1\n/struct/struct_u_0\npack()\nUnion struct_u_0 {\n   0   struct_u_0_s_0   1   _s_0   \"\"\n   0   struct_u_0_s_1   1   _s_1   \"\"\n}\nLength: 1 Alignment: 1\n/struct/struct_u_0/struct_u_0_s_0\npack()\nStructure struct_u_0_s_0 {\n   0   char:1(0)   1   a0   \"\"\n   0   char:1(1)   1   _padding_   \"\"\n   0   char:1(2)   1   a2   \"\"\n   0   char:1(3)   1   _padding_   \"\"\n   0   char:1(4)   1   a4   \"\"\n}\nLength: 1 Alignment: 1\n/struct/struct_u_0/struct_u_0_s_1\npack()\nStructure struct_u_0_s_1 {\n   0   char:1(0)   1   _padding_   \"\"\n   0   char:1(1)   1   a1   \"\"\n   0   char:1(2)   1   _padding_   \"\"\n   0   char:1(3)   1   a3   \"\"\n   0   char:1(4)   1   _padding_   \"\"\n   0   char:1(5)   1   a5   \"\"\n}\nLength: 1 Alignment: 1",
            &result,
        );
    }

    #[test]
    fn a_simple_union() {
        let org = organization();
        let result = reconstruct(
            union("union", &org),
            false,
            2,
            &[
                ("a", "uchar", 0),
                ("b:0x4:0x0", "uchar", 0),
                ("c:0x4:0x4", "uchar", 0),
                ("d:0x4:0x0", "uchar", 0),
                ("e:0x4:0x4", "uchar", 0),
                ("f", "ushort", 0),
            ],
        );
        check(
            "/union\npack()\nUnion union {\n   0   uchar   1   a   \"\"\n   0   union_s_1   1   _s_1   \"\"\n   0   union_s_2   1   _s_2   \"\"\n   0   ushort   2   f   \"\"\n}\nLength: 2 Alignment: 2\n/union/union_s_1\npack()\nStructure union_s_1 {\n   0   uchar:4(0)   1   b   \"\"\n   0   uchar:4(4)   1   c   \"\"\n}\nLength: 1 Alignment: 1\n/union/union_s_2\npack()\nStructure union_s_2 {\n   0   uchar:4(0)   1   d   \"\"\n   0   uchar:4(4)   1   e   \"\"\n}\nLength: 1 Alignment: 1",
            &result,
        );
    }

    #[test]
    fn a_structure_with_a_flexible_array() {
        let org = organization();
        let result = reconstruct(structure("struct", &org), false, 1, &[("a", "char", 0), ("e", "char[0]", 1)]);
        check(
            "/struct\npack()\nStructure struct {\n   0   char   1   a   \"\"\n   1   char[0]   0   e   \"\"\n}\nLength: 1 Alignment: 1",
            &result,
        );
    }

    #[test]
    fn a_union_of_structures_with_flexible_arrays() {
        let org = organization();
        let result = reconstruct(
            union("union", &org),
            false,
            16,
            &[("a", "int", 0), ("b", "int", 4), ("c", "int", 8), ("d", "char[0]", 12), ("e", "longlong", 0), ("f", "char[0]", 8)],
        );
        check(
            "/union\npack()\nUnion union {\n   0   union_s_0   12   _s_0   \"\"\n   0   union_s_1   8   _s_1   \"\"\n   0   char[16]   16   _padding_   \"\"\n}\nLength: 16 Alignment: 8\n/union/union_s_0\npack()\nStructure union_s_0 {\n   0   int   4   a   \"\"\n   4   int   4   b   \"\"\n   8   int   4   c   \"\"\n   12   char[0]   0   d   \"\"\n}\nLength: 12 Alignment: 4\n/union/union_s_1\npack()\nStructure union_s_1 {\n   0   longlong   8   e   \"\"\n   8   char[0]   0   f   \"\"\n}\nLength: 8 Alignment: 8\n",
            &result,
        );
        let result = reconstruct(
            union("union", &org),
            false,
            12,
            &[("a", "int", 0), ("b", "int", 4), ("c", "int", 8), ("d", "char[0]", 12), ("f", "char[0]", 0)],
        );
        check(
            "/union\npack()\nUnion union {\n   0   union_s_0   12   _s_0   \"\"\n   0   union_s_1   0   _s_1   \"\"\n}\nLength: 12 Alignment: 4\n/union/union_s_0\npack()\nStructure union_s_0 {\n   0   int   4   a   \"\"\n   4   int   4   b   \"\"\n   8   int   4   c   \"\"\n   12   char[0]   0   d   \"\"\n}\nLength: 12 Alignment: 4\n/union/union_s_1\npack()\nStructure union_s_1 {\n   0   char[0]   0   f   \"\"\n}\nLength: 0 Alignment: 1\n",
            &result,
        );
        let result = reconstruct(
            union("union", &org),
            false,
            2,
            &[("a", "char", 0), ("flex", "char[0]", 1), ("b", "char", 0), ("c", "char", 1)],
        );
        check(
            "/union\npack()\nUnion union {\n   0   union_s_0   1   _s_0   \"\"\n   0   union_s_1   2   _s_1   \"\"\n}\nLength: 2 Alignment: 1\n/union/union_s_0\npack()\nStructure union_s_0 {\n   0   char   1   a   \"\"\n   1   char[0]   0   flex   \"\"\n}\nLength: 1 Alignment: 1\n/union/union_s_1\npack()\nStructure union_s_1 {\n   0   char   1   b   \"\"\n   1   char   1   c   \"\"\n}\nLength: 2 Alignment: 1",
            &result,
        );
    }

    #[test]
    fn unions_of_bit_fields_in_a_structure_and_in_a_union() {
        let org = organization();
        let mut members: Vec<(String, &str, i32)> = Vec::new();
        for i in 0..8 {
            members.push((format!("s{i}:0x1:0x{i:x}"), "char", 0));
        }
        for i in 0..8 {
            members.push((format!("u{i}:0x1:0x{i:x}"), "uchar", 0));
        }
        members.push(("a".to_string(), "ulong", 8));
        members.push(("b".to_string(), "longlong", 8));
        let borrowed: Vec<(&str, &str, i32)> = members.iter().map(|(n, t, o)| (n.as_str(), *t, *o)).collect();
        let result = reconstruct(structure("struct", &org), false, 16, &borrowed);
        let bits = |prefix: &str, ty: &str, path: &str| {
            let mut out = String::new();
            for i in 0..8 {
                out.push_str(&format!("   0   {ty}:1({i})   1   {prefix}{i}   \"\"\n"));
            }
            format!("/struct/{path}\npack()\nStructure {} {{\n{out}}}\nLength: 1 Alignment: 1\n", path.rsplit('/').next().unwrap())
        };
        let expected = format!(
            "/struct\npack()\nStructure struct {{\n   0   struct_u_0   1      \"\"\n   8   struct_u_8   8      \"\"\n}}\nLength: 16 Alignment: 8\n/struct/struct_u_0\npack()\nUnion struct_u_0 {{\n   0   struct_u_0_s_0   1   _s_0   \"\"\n   0   struct_u_0_s_1   1   _s_1   \"\"\n}}\nLength: 1 Alignment: 1\n{}{}/struct/struct_u_8\npack()\nUnion struct_u_8 {{\n   0   ulong   4   a   \"\"\n   0   longlong   8   b   \"\"\n}}\nLength: 8 Alignment: 8\n",
            bits("s", "char", "struct_u_0/struct_u_0_s_0"),
            bits("u", "uchar", "struct_u_0/struct_u_0_s_1"),
        );
        check(&expected, &result);
    }

    #[test]
    fn a_union_of_scalars_and_bit_fields_is_not_packed() {
        let org = organization();
        let mut members: Vec<(String, &str, i32)> = vec![("a".to_string(), "ulong", 0), ("b".to_string(), "longlong", 0)];
        for i in 0..8 {
            members.push((format!("s{i}:0x1:0x{i:x}"), "char", 0));
        }
        for i in 0..8 {
            members.push((format!("u{i}:0x1:0x{i:x}"), "uchar", 1));
        }
        let borrowed: Vec<(&str, &str, i32)> = members.iter().map(|(n, t, o)| (n.as_str(), *t, *o)).collect();
        let result = reconstruct(union("union", &org), false, 12, &borrowed);
        let mut rows = String::new();
        for i in 0..8 {
            rows.push_str(&format!("   0   char:1({i})   1   s{i}   \"\"\n"));
        }
        for i in 0..8 {
            rows.push_str(&format!("   1   uchar:1({i})   1   u{i}   \"\"\n"));
        }
        let expected = format!(
            "/union\npack(disabled)\nUnion union {{\n   0   ulong   4   a   \"\"\n   0   longlong   8   b   \"\"\n   0   union_s_2   2   _s_2   \"\"\n   0   char[12]   12   _padding_   \"\"\n}}\nLength: 12 Alignment: 1\n/union/union_s_2\npack()\nStructure union_s_2 {{\n{rows}}}\nLength: 2 Alignment: 1"
        );
        check(&expected, &result);
    }

    #[test]
    fn a_derived_class_keeps_the_padding_for_the_base_it_does_not_list() {
        let org = organization();
        let result = reconstruct(structure("Rect", &org), false, 24, &[("w_", "int", 16), ("h_", "int", 20)]);
        use crate::program::model::data::composite_internal::to_string;
        let dump = to_string(result.root.as_composite());
        assert!(dump.contains("_padding_"), "{dump}");
        check(
            "/Rect\npack()\nStructure Rect {\n   0   longlong   8   _padding_   \"\"\n   8   longlong   8   _padding_   \"\"\n   16   int   4   w_   \"\"\n   20   int   4   h_   \"\"\n}\nLength: 24 Alignment: 8",
            &result,
        );
    }

    #[test]
    fn a_derived_class_with_a_twelve_byte_base_keeps_its_padding() {
        let org = organization();
        let result = reconstruct(structure("Rect", &org), false, 24, &[("w_", "int", 12), ("h_", "int", 16)]);
        check(
            "/Rect\npack()\nStructure Rect {\n   0   longlong   8   _padding_   \"\"\n   8   int   4   _padding_   \"\"\n   12   int   4   w_   \"\"\n   16   int   4   h_   \"\"\n}\nLength: 24 Alignment: 8",
            &result,
        );
    }

}
