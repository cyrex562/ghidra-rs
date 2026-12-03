//! The [`FlowBlock`] value (`block.hh`, classes `FlowBlock` and `BlockEdge`).
//!
//! A flow block is a node of the control-flow graph, or of the hierarchy of *structured* blocks
//! that the control-flow structuring pass builds over that graph. In C++ the second case is a
//! class hierarchy (`BlockGraph`, `BlockList`, `BlockIf`, ...) rooted at `FlowBlock`; here it is
//! one [`FlowBlock`] struct holding the state every kind shares, plus a [`BlockKind`] enum that
//! carries what is particular to the kind.
//!
//! Blocks live in a [`BlockArena`](super::block_arena::BlockArena) and are referred to by
//! [`BlockId`]; the C++ `FlowBlock *` fields (`parent`, `immed_dom`, `copymap`, the edge
//! endpoints) are `Option<BlockId>`/`BlockId`. Anything that touches *two* blocks (every edge
//! edit does) is therefore a method of the arena, not of `FlowBlock`.
//!
//! The structured kinds (`BlockGoto`, `BlockMultiGoto`, `BlockList`, `BlockCondition`, `BlockIf`,
//! `BlockWhileDo`, `BlockDoWhile`, `BlockInfLoop`, `BlockSwitch`) are variants of [`BlockKind`]
//! (task C2); each extends `BlockGraph` in C++ and so carries a component list.
//!
//! # Not ported here
//!
//! * `BlockBasic::data` (the owning `Funcdata`): the block does not point back at its function.
//!   Operations that needed `data` take the piece of the function they need as a parameter
//!   (`BlockArena::is_complex` takes the architecture's `max_implied_ref`).
//! * `printRaw`/`emit` (they need the print language) and `getJumptable` (it needs `Funcdata`);
//!   `printHeader`/`printTree` and `encode`/`decode` are in [`block_codec`](super::block_codec).

use crate::decompiler::core::address::RangeList;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{BlockId, OpId};
use super::op_bank::OpList;

/// `FlowBlock::block_flags`: boolean properties of blocks.
pub mod block_flags {
    /// (Block ends in) non-structured branch (`f_goto_goto`).
    pub const GOTO_GOTO: u32 = 1;
    /// Block ends with a `break;` (`f_break_goto`).
    pub const BREAK_GOTO: u32 = 2;
    /// Block ends with a `continue;` (`f_continue_goto`).
    pub const CONTINUE_GOTO: u32 = 4;
    /// Output is decided by a switch (`f_switch_out`).
    pub const SWITCH_OUT: u32 = 0x10;
    /// Block is the destination of an unstructured goto (`f_unstructured_targ`).
    pub const UNSTRUCTURED_TARG: u32 = 0x20;
    /// Generic way to mark a block (`f_mark`).
    pub const MARK: u32 = 0x80;
    /// A secondary mark (`f_mark2`).
    pub const MARK2: u32 = 0x100;
    /// Official entry point of the function (`f_entry_point`).
    pub const ENTRY_POINT: u32 = 0x200;
    /// The block has an unstructured jump out of its interior (`f_interior_gotoout`).
    pub const INTERIOR_GOTOOUT: u32 = 0x400;
    /// Block is the target of an unstructured jump to its interior (`f_interior_gotoin`).
    pub const INTERIOR_GOTOIN: u32 = 0x800;
    /// Any label printed higher up in the hierarchy (`f_label_bumpup`).
    pub const LABEL_BUMPUP: u32 = 0x1000;
    /// Block does nothing in an infinite loop (a halt) (`f_donothing_loop`).
    pub const DONOTHING_LOOP: u32 = 0x2000;
    /// Block is in process of being deleted (`f_dead`).
    pub const DEAD: u32 = 0x4000;
    /// The conditional block of a while-do is too big to print as `while(cond) {` (`f_whiledo_overflow`).
    pub const WHILEDO_OVERFLOW: u32 = 0x8000;
    /// Out edges have been flipped since the path was last traced (`f_flip_path`).
    pub const FLIP_PATH: u32 = 0x10000;
    /// Block is a merged form of original basic blocks (`f_joined_block`).
    pub const JOINED_BLOCK: u32 = 0x20000;
    /// Block is a duplicated version of an original basic block (`f_duplicate_block`).
    pub const DUPLICATE_BLOCK: u32 = 0x40000;
    /// Potential do-nothing block whose removal has been delayed (`f_delayed_donothing`).
    pub const DELAYED_DONOTHING: u32 = 0x80000;
    /// The final transform has been run (`f_final_transform`).
    pub const FINAL_TRANSFORM: u32 = 0x100000;
}

/// `FlowBlock::edge_flags`: boolean properties of edges.
pub mod edge_flags {
    /// Edge is unstructured (`f_goto_edge`).
    pub const GOTO_EDGE: u32 = 1;
    /// Edge completes a loop; removing these edges gives a DAG (`f_loop_edge`).
    pub const LOOP_EDGE: u32 = 2;
    /// The default edge of a switch block (`f_defaultswitch_edge`).
    pub const DEFAULTSWITCH_EDGE: u32 = 4;
    /// Edge which must be removed to make the graph reducible (`f_irreducible`).
    pub const IRREDUCIBLE: u32 = 8;
    /// An edge in the spanning tree (`f_tree_edge`).
    pub const TREE_EDGE: u32 = 0x10;
    /// An edge that jumps forward in the spanning tree (`f_forward_edge`).
    pub const FORWARD_EDGE: u32 = 0x20;
    /// An edge that crosses subtrees in the spanning tree (`f_cross_edge`).
    pub const CROSS_EDGE: u32 = 0x40;
    /// Within a (reducible) graph, a back edge defining a loop (`f_back_edge`).
    pub const BACK_EDGE: u32 = 0x80;
    /// Edge exits the body of a loop (`f_loop_exit_edge`).
    pub const LOOP_EXIT_EDGE: u32 = 0x100;
    /// Copy propagation has happened across the edge (`f_immed_copy`).
    pub const IMMED_COPY: u32 = 0x200;
}

/// The possible block types (`FlowBlock::block_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockType {
    /// A plain block with only edges (`t_plain`).
    Plain,
    /// A basic block of p-code ops (`t_basic`).
    Basic,
    /// A block built of component blocks (`t_graph`).
    Graph,
    /// A mirror of a block in the structuring copy of the graph (`t_copy`).
    Copy,
    /// A block ending in an unstructured goto (`t_goto`).
    Goto,
    /// A block with an unstructured goto among several out edges (`t_multigoto`).
    MultiGoto,
    /// A sequence of blocks (`t_ls`).
    List,
    /// Two conditions combined with `&&` or `||` (`t_condition`).
    Condition,
    /// An if/else structure (`t_if`): the if, the if/else and the if-goto of C++ (`t_if`,
    /// `t_ifelse`, `t_ifgoto`) are told apart by their number of components.
    If,
    /// An "if" with two bodies, neither of which has an exit (`t_ifnoexit`).
    IfNoExit,
    /// A `while` loop (`t_whiledo`).
    WhileDo,
    /// A `do ... while` loop (`t_dowhile`).
    DoWhile,
    /// A switch (`t_switch`).
    Switch,
    /// An infinite loop (`t_infloop`).
    InfLoop,
}

impl BlockType {
    /// The name used when serializing blocks (`FlowBlock::typeToName`).
    pub fn name(self) -> &'static str {
        match self {
            BlockType::Plain => "plain",
            BlockType::Basic => "basic",
            BlockType::Graph => "graph",
            BlockType::Copy => "copy",
            BlockType::Goto => "goto",
            BlockType::MultiGoto => "multigoto",
            BlockType::List => "list",
            BlockType::Condition => "condition",
            BlockType::If => "properif",
            BlockType::IfNoExit => "ifelse",
            BlockType::WhileDo => "whiledo",
            BlockType::DoWhile => "dowhile",
            BlockType::Switch => "switch",
            BlockType::InfLoop => "infloop",
        }
    }

    /// The block type for a serialized name (`FlowBlock::nameToType`). Like the C++ function it
    /// knows only `"graph"` and `"copy"`; every other name gives [`BlockType::Plain`].
    pub fn from_name(name: &str) -> BlockType {
        match name {
            "graph" => BlockType::Graph,
            "copy" => BlockType::Copy,
            _ => BlockType::Plain,
        }
    }
}

/// A control-flow edge between blocks (`BlockEdge`).
///
/// The edge is owned by one block, in its `in` or its `out` list; `point` is the block at the
/// other end. Which way the control flow runs is known only from the list the edge sits in. Every
/// edge is stored twice, once per end, and `reverse_index` is the position of the other copy in
/// the other block's list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockEdge {
    /// Label of the edge: [`edge_flags`] bits.
    pub label: u32,
    /// The block at the other end.
    pub point: BlockId,
    /// Index of this edge in `point`'s list for the opposite direction.
    pub reverse_index: usize,
}

/// A basic block of p-code ops (`BlockBasic`): the op list and the original address range.
///
/// The ops sit on the [`Chain::Basic`](super::pcode_op::Chain::Basic) links inside the ops
/// themselves, so the block holds only the ends of the list; all operations that walk or edit the
/// list go through [`PcodeOpBank`](super::op_bank::PcodeOpBank).
#[derive(Clone, Debug, Default)]
pub struct BlockBasic {
    pub(super) ops: OpList,
    pub(super) cover: RangeList,
}

impl BlockBasic {
    /// An empty basic block with no address range.
    pub fn new() -> BlockBasic {
        BlockBasic::default()
    }

    /// The p-code ops of the block, in order (`op`).
    pub fn ops(&self) -> &OpList {
        &self.ops
    }

    /// The original range of addresses covered by the block (`cover`).
    pub fn cover(&self) -> &RangeList {
        &self.cover
    }
}

/// The data of a [`BlockKind::Goto`] (`BlockGoto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GotoData {
    /// The target block of the unstructured branch (`gototarget`).
    pub target: BlockId,
    /// The type of unstructured branch: [`block_flags::GOTO_GOTO`], `BREAK_GOTO` or
    /// `CONTINUE_GOTO` (`gototype`).
    pub gototype: u32,
}

/// The data of a [`BlockKind::MultiGoto`] (`BlockMultiGoto`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiGotoData {
    /// The goto targets from the block (`gotoedges`).
    pub gotoedges: Vec<BlockId>,
    /// One of the unstructured edges is the formal switch `default` edge (`defaultswitch`).
    pub defaultswitch: bool,
}

/// The data of a [`BlockKind::Condition`] (`BlockCondition`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConditionData {
    /// The boolean operation combining the two components (`opc`).
    pub opc: OpCode,
}

/// The data of a [`BlockKind::If`] (`BlockIf`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IfData {
    /// The type of unstructured edge, if present (`gototype`).
    pub gototype: u32,
    /// The target of the unstructured edge, if present (`gototarget`).
    pub gototarget: Option<BlockId>,
}

/// The data of a [`BlockKind::WhileDo`] (`BlockWhileDo`): the `for` loop candidates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WhileDoData {
    /// Statement used as `for` loop initializer (`initializeOp`).
    pub initialize_op: Option<OpId>,
    /// Statement used as `for` loop iterator (`iterateOp`).
    pub iterate_op: Option<OpId>,
    /// `MULTIEQUAL` merging the loop variable (`loopDef`).
    pub loop_def: Option<OpId>,
}

/// What a [`BlockKind::Switch`] reads of its `JumpTable`.
///
/// The jump table is not ported (D24); this is the part of it that structuring and printing use.
/// Entry `i` of the table goes to the basic block `block_of_index[i]` and carries the case label
/// `labels[i]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwitchJump {
    /// For each table entry, the basic block it leads to.
    pub block_of_index: Vec<BlockId>,
    /// For each table entry, its (untyped) case label.
    pub labels: Vec<u64>,
    /// The integer display format for case labels (`getDisplayFormat`).
    pub display_format: u32,
    /// The `BRANCHIND` op (`getIndirectOp`).
    pub indirect_op: Option<OpId>,
}

impl SwitchJump {
    /// The number of table entries that lead to basic block `bl` (`numIndicesByBlock`).
    pub fn num_indices_by_block(&self, bl: BlockId) -> usize {
        self.block_of_index.iter().filter(|&&b| b == bl).count()
    }

    /// The `j`-th (in table order) entry leading to basic block `bl` (`getIndexByBlock`).
    pub fn index_by_block(&self, bl: BlockId, j: usize) -> Option<usize> {
        self.block_of_index.iter().enumerate().filter(|(_, &b)| b == bl).nth(j).map(|(i, _)| i)
    }

    /// The label of table entry `index` (`getLabelByIndex`).
    pub fn label_by_index(&self, index: usize) -> u64 {
        self.labels[index]
    }
}

/// One `case` of a switch (`BlockSwitch::CaseOrder`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaseOrder {
    /// The structured `case` block.
    pub block: BlockId,
    /// The first basic block to execute within the `case` block.
    pub basicblock: BlockId,
    /// The label for this case, as an untyped constant.
    pub label: u64,
    /// How deep in a fall-thru chain the case is.
    pub depth: i32,
    /// The case this one immediately chains to (an index into the case list), if any.
    pub chain: Option<usize>,
    /// The index of the edge coming out of the switch to this case.
    pub outindex: usize,
    /// If non-zero, what type of unstructured `case` this is.
    pub gototype: u32,
    /// Does this case flow to the exit block?
    pub isexit: bool,
    /// Is this the formal `default` case of the switch?
    pub isdefault: bool,
}

impl CaseOrder {
    /// The ordering of cases for printing (`CaseOrder::compare`): by label, then by depth in a
    /// fall-thru chain.
    pub fn compare(a: &CaseOrder, b: &CaseOrder) -> std::cmp::Ordering {
        a.label.cmp(&b.label).then(a.depth.cmp(&b.depth))
    }
}

/// The data of a [`BlockKind::Switch`] (`BlockSwitch`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwitchData {
    /// What the switch reads of its jump table, if one is known (`jump`).
    pub jump: Option<SwitchJump>,
    /// The blocks associated with switch cases (`caseblocks`).
    pub caseblocks: Vec<CaseOrder>,
}

/// What distinguishes the kinds of block (the C++ subclasses of `FlowBlock`).
///
/// Every kind but `Plain`, `Basic` and `Copy` is a `BlockGraph` and holds its component list
/// (see [`BlockKind::list`]).
#[derive(Clone, Debug)]
pub enum BlockKind {
    /// A plain `FlowBlock`: edges and nothing else.
    Plain,
    /// A [`BlockBasic`].
    Basic(BlockBasic),
    /// A `BlockGraph`: an ordered list of component blocks, each of which names this block as its
    /// parent.
    Graph(Vec<BlockId>),
    /// A `BlockCopy`: the mirror of the given block (usually a basic block) in the copy of the
    /// graph that is being structured.
    Copy(BlockId),
    /// A `BlockGoto`: one component and an unstructured branch out of it.
    Goto {
        /// The components (exactly one).
        list: Vec<BlockId>,
        /// The target and type of the branch.
        data: GotoData,
    },
    /// A `BlockMultiGoto`: a multi-exit component with some unstructured out edges.
    MultiGoto {
        /// The components (exactly one).
        list: Vec<BlockId>,
        /// The unstructured edges.
        data: MultiGotoData,
    },
    /// A `BlockList`: a sequence of blocks.
    List(Vec<BlockId>),
    /// A `BlockCondition`: two conditions combined with `&&` or `||`.
    Condition {
        /// The components (the two conditions).
        list: Vec<BlockId>,
        /// The boolean operation.
        data: ConditionData,
    },
    /// A `BlockIf`: condition, then (optionally) the true and false clauses.
    If {
        /// The components: 1 (if-goto), 2 (if) or 3 (if/else).
        list: Vec<BlockId>,
        /// The unstructured edge of an if-goto.
        data: IfData,
    },
    /// A `BlockIfNoExit`: condition, then two bodies, neither of which has an exit. The second body
    /// is printed after the first without `else` syntax.
    IfNoExit(Vec<BlockId>),
    /// A `BlockWhileDo`: condition block and loop body.
    WhileDo {
        /// The components: condition, body.
        list: Vec<BlockId>,
        /// The `for` loop candidates.
        data: WhileDoData,
    },
    /// A `BlockDoWhile`: a body block whose condition loops back to itself.
    DoWhile(Vec<BlockId>),
    /// A `BlockInfLoop`: an infinite loop.
    InfLoop(Vec<BlockId>),
    /// A `BlockSwitch`: the switch block followed by the case blocks.
    Switch {
        /// The components: switch block, then the case blocks.
        list: Vec<BlockId>,
        /// The case annotations.
        data: Box<SwitchData>,
    },
}

impl BlockKind {
    /// The component list of a `BlockGraph` kind (`BlockGraph::getList`); `None` for a plain,
    /// basic or copy block.
    pub fn list(&self) -> Option<&Vec<BlockId>> {
        match self {
            BlockKind::Graph(list)
            | BlockKind::List(list)
            | BlockKind::DoWhile(list)
            | BlockKind::InfLoop(list)
            | BlockKind::Goto { list, .. }
            | BlockKind::MultiGoto { list, .. }
            | BlockKind::Condition { list, .. }
            | BlockKind::If { list, .. }
            | BlockKind::IfNoExit(list)
            | BlockKind::WhileDo { list, .. }
            | BlockKind::Switch { list, .. } => Some(list),
            BlockKind::Plain | BlockKind::Basic(_) | BlockKind::Copy(_) => None,
        }
    }

    /// The component list, mutably.
    pub fn list_mut(&mut self) -> Option<&mut Vec<BlockId>> {
        match self {
            BlockKind::Graph(list)
            | BlockKind::List(list)
            | BlockKind::DoWhile(list)
            | BlockKind::InfLoop(list)
            | BlockKind::Goto { list, .. }
            | BlockKind::MultiGoto { list, .. }
            | BlockKind::Condition { list, .. }
            | BlockKind::If { list, .. }
            | BlockKind::IfNoExit(list)
            | BlockKind::WhileDo { list, .. }
            | BlockKind::Switch { list, .. } => Some(list),
            BlockKind::Plain | BlockKind::Basic(_) | BlockKind::Copy(_) => None,
        }
    }

    /// The block type of the kind (`getType`).
    pub fn block_type(&self) -> BlockType {
        match self {
            BlockKind::Plain => BlockType::Plain,
            BlockKind::Basic(_) => BlockType::Basic,
            BlockKind::Graph(_) => BlockType::Graph,
            BlockKind::Copy(_) => BlockType::Copy,
            BlockKind::Goto { .. } => BlockType::Goto,
            BlockKind::MultiGoto { .. } => BlockType::MultiGoto,
            BlockKind::List(_) => BlockType::List,
            BlockKind::Condition { .. } => BlockType::Condition,
            BlockKind::If { .. } => BlockType::If,
            BlockKind::IfNoExit(_) => BlockType::IfNoExit,
            BlockKind::WhileDo { .. } => BlockType::WhileDo,
            BlockKind::DoWhile(_) => BlockType::DoWhile,
            BlockKind::InfLoop(_) => BlockType::InfLoop,
            BlockKind::Switch { .. } => BlockType::Switch,
        }
    }
}

/// A control-flow block (`FlowBlock`).
///
/// The edge lists, flags, index and dominator link are common to every kind of block. The edges
/// are kept in order: for a block ending in a conditional branch the first `out` edge is the
/// *false* branch.
#[derive(Clone, Debug)]
pub struct FlowBlock {
    pub(super) flags: u32,
    pub(super) parent: Option<BlockId>,
    pub(super) immed_dom: Option<BlockId>,
    pub(super) copymap: Option<BlockId>,
    pub(super) index: i32,
    pub(super) visitcount: i32,
    pub(super) numdesc: i32,
    pub(super) leaf_count: i32,
    pub(super) structure_depth: i32,
    pub(super) intothis: Vec<BlockEdge>,
    pub(super) outofthis: Vec<BlockEdge>,
    pub(super) kind: BlockKind,
}

impl FlowBlock {
    /// A block of the given kind with no edges (`FlowBlock()`).
    pub fn new(kind: BlockKind) -> FlowBlock {
        FlowBlock {
            flags: 0,
            parent: None,
            immed_dom: None,
            copymap: None,
            index: 0,
            visitcount: 0,
            numdesc: 0,
            // A graph starts out empty (`BlockGraph()`), any other block is a single leaf
            leaf_count: if kind.list().is_some() { 0 } else { 1 },
            structure_depth: 0,
            intothis: Vec::new(),
            outofthis: Vec::new(),
            kind,
        }
    }

    /// The kind-specific part of the block.
    pub fn kind(&self) -> &BlockKind {
        &self.kind
    }

    /// The kind-specific part of the block, mutable: the printer's tests annotate a built block
    /// with what the structuring actions would have recorded (the `for` loop candidates, the
    /// formal `default` case of a switch).
    #[cfg(test)]
    pub(crate) fn kind_mut(&mut self) -> &mut BlockKind {
        &mut self.kind
    }

    /// The block type (`getType`).
    pub fn block_type(&self) -> BlockType {
        self.kind.block_type()
    }

    /// The number of basic blocks under the structure at this point (`getBasicCount`).
    pub fn basic_count(&self) -> i32 {
        self.leaf_count
    }

    /// The nesting depth of the structure rooted at this block (`getStructureDepth`).
    pub fn structure_depth(&self) -> i32 {
        self.structure_depth
    }

    /// The basic-block part, if this is a basic block.
    pub fn as_basic(&self) -> Option<&BlockBasic> {
        match &self.kind {
            BlockKind::Basic(b) => Some(b),
            _ => None,
        }
    }

    pub(super) fn as_basic_mut(&mut self) -> Option<&mut BlockBasic> {
        match &mut self.kind {
            BlockKind::Basic(b) => Some(b),
            _ => None,
        }
    }

    /// The component blocks, if this is a block graph (`BlockGraph::getList`). Every structured
    /// kind answers here too, as each extends `BlockGraph`.
    pub fn components(&self) -> Option<&[BlockId]> {
        self.kind.list().map(|l| l.as_slice())
    }

    pub(super) fn components_mut(&mut self) -> Option<&mut Vec<BlockId>> {
        self.kind.list_mut()
    }

    // ---- plain state ---------------------------------------------------------------------------

    /// The index assigned to the block (`getIndex`): its position in reverse post order after
    /// [`structure_loops`](super::block_arena::BlockArena::structure_loops).
    pub fn index(&self) -> i32 {
        self.index
    }

    /// Assign the index. Callers that renumber blocks must keep the index equal to the position in
    /// the owning graph's component list, which is what block indexes in covers refer to.
    pub fn set_index(&mut self, index: i32) {
        self.index = index;
    }

    /// The parent block to which this belongs (`getParent`).
    pub fn parent(&self) -> Option<BlockId> {
        self.parent
    }

    /// The immediate dominator (`getImmedDom`).
    pub fn immed_dom(&self) -> Option<BlockId> {
        self.immed_dom
    }

    /// The block mapped to this one by [`buildCopy`](super::block_arena::BlockArena::build_copy)
    /// or by the spanning tree (`getCopyMap`).
    pub fn copy_map(&self) -> Option<BlockId> {
        self.copymap
    }

    /// The [`block_flags`] properties (`getFlags`).
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Set boolean properties (`setFlag`).
    pub fn set_flag(&mut self, fl: u32) {
        self.flags |= fl;
    }

    /// Clear boolean properties (`clearFlag`).
    pub fn clear_flag(&mut self, fl: u32) {
        self.flags &= !fl;
    }

    /// Clear every property (`clearAllFlags`).
    pub fn clear_all_flags(&mut self) {
        self.flags = 0;
    }

    /// Set the number of times the block has been visited (`setVisitCount`).
    pub fn set_visit_count(&mut self, i: i32) {
        self.visitcount = i;
    }

    /// The count of visits (`getVisitCount`).
    pub fn visit_count(&self) -> i32 {
        self.visitcount
    }

    /// Number of descendants in the spanning tree, counting the block itself (`numdesc`).
    pub fn num_descendants(&self) -> i32 {
        self.numdesc
    }

    // ---- edges ---------------------------------------------------------------------------------

    /// The incoming edges.
    pub fn in_edges(&self) -> &[BlockEdge] {
        &self.intothis
    }

    /// The outgoing edges. The first edge of a conditional block is the false branch.
    pub fn out_edges(&self) -> &[BlockEdge] {
        &self.outofthis
    }

    /// Number of out edges (`sizeOut`).
    pub fn size_out(&self) -> usize {
        self.outofthis.len()
    }

    /// Number of in edges (`sizeIn`).
    pub fn size_in(&self) -> usize {
        self.intothis.len()
    }

    /// The `i`-th output block (`getOut`).
    pub fn out_block(&self, i: usize) -> BlockId {
        self.outofthis[i].point
    }

    /// The `i`-th input block (`getIn`).
    pub fn in_block(&self, i: usize) -> BlockId {
        self.intothis[i].point
    }

    /// The false output (`getFalseOut`).
    pub fn false_out(&self) -> BlockId {
        self.outofthis[0].point
    }

    /// The true output (`getTrueOut`).
    pub fn true_out(&self) -> BlockId {
        self.outofthis[1].point
    }

    /// The input index of the `i`-th output block (`getOutRevIndex`).
    pub fn out_rev_index(&self, i: usize) -> usize {
        self.outofthis[i].reverse_index
    }

    /// The output index of the `i`-th input block (`getInRevIndex`).
    pub fn in_rev_index(&self, i: usize) -> usize {
        self.intothis[i].reverse_index
    }

    /// Has an immediate COPY propagated across the `i`-th out edge (`hasImmedCopyEdge`)?
    pub fn has_immed_copy_edge(&self, i: usize) -> bool {
        self.outofthis[i].label & edge_flags::IMMED_COPY != 0
    }

    /// Is there a looping edge coming into the block, i.e. is it the top of a loop (`hasLoopIn`)?
    pub fn has_loop_in(&self) -> bool {
        self.intothis.iter().any(|e| e.label & edge_flags::LOOP_EDGE != 0)
    }

    /// Is there a looping edge going out of the block, i.e. is it the bottom of a loop
    /// (`hasLoopOut`)?
    pub fn has_loop_out(&self) -> bool {
        self.outofthis.iter().any(|e| e.label & edge_flags::LOOP_EDGE != 0)
    }

    /// Is the `i`-th incoming edge a loop edge (`isLoopIn`)?
    pub fn is_loop_in(&self, i: usize) -> bool {
        self.intothis[i].label & edge_flags::LOOP_EDGE != 0
    }

    /// Is the `i`-th outgoing edge a loop edge (`isLoopOut`)?
    pub fn is_loop_out(&self, i: usize) -> bool {
        self.outofthis[i].label & edge_flags::LOOP_EDGE != 0
    }

    /// Is the `i`-th out edge the switch default edge (`isDefaultBranch`)?
    pub fn is_default_branch(&self, i: usize) -> bool {
        self.outofthis[i].label & edge_flags::DEFAULTSWITCH_EDGE != 0
    }

    /// Is the `i`-th incoming edge part of the spanning tree (`isTreeEdgeIn`)?
    pub fn is_tree_edge_in(&self, i: usize) -> bool {
        self.intothis[i].label & edge_flags::TREE_EDGE != 0
    }

    /// Is the `i`-th incoming edge a back edge (`isBackEdgeIn`)?
    pub fn is_back_edge_in(&self, i: usize) -> bool {
        self.intothis[i].label & edge_flags::BACK_EDGE != 0
    }

    /// Is the `i`-th outgoing edge a back edge (`isBackEdgeOut`)?
    pub fn is_back_edge_out(&self, i: usize) -> bool {
        self.outofthis[i].label & edge_flags::BACK_EDGE != 0
    }

    /// Is the `i`-th outgoing edge irreducible (`isIrreducibleOut`)?
    pub fn is_irreducible_out(&self, i: usize) -> bool {
        self.outofthis[i].label & edge_flags::IRREDUCIBLE != 0
    }

    /// Is the `i`-th incoming edge irreducible (`isIrreducibleIn`)?
    pub fn is_irreducible_in(&self, i: usize) -> bool {
        self.intothis[i].label & edge_flags::IRREDUCIBLE != 0
    }

    /// Can the block and its `i`-th output be merged into an if or a list (`isDecisionOut`)?
    pub fn is_decision_out(&self, i: usize) -> bool {
        self.outofthis[i].label
            & (edge_flags::IRREDUCIBLE | edge_flags::BACK_EDGE | edge_flags::GOTO_EDGE)
            == 0
    }

    /// Can the block and its `i`-th input be merged into an if or a list (`isDecisionIn`)?
    pub fn is_decision_in(&self, i: usize) -> bool {
        self.intothis[i].label
            & (edge_flags::IRREDUCIBLE | edge_flags::BACK_EDGE | edge_flags::GOTO_EDGE)
            == 0
    }

    /// Is the `i`-th outgoing edge part of the DAG sub-graph (`isLoopDAGOut`)?
    pub fn is_loop_dag_out(&self, i: usize) -> bool {
        self.outofthis[i].label
            & (edge_flags::IRREDUCIBLE
                | edge_flags::BACK_EDGE
                | edge_flags::LOOP_EXIT_EDGE
                | edge_flags::GOTO_EDGE)
            == 0
    }

    /// Is the `i`-th incoming edge part of the DAG sub-graph (`isLoopDAGIn`)?
    pub fn is_loop_dag_in(&self, i: usize) -> bool {
        self.intothis[i].label
            & (edge_flags::IRREDUCIBLE
                | edge_flags::BACK_EDGE
                | edge_flags::LOOP_EXIT_EDGE
                | edge_flags::GOTO_EDGE)
            == 0
    }

    /// Is the `i`-th incoming edge unstructured (`isGotoIn`)?
    pub fn is_goto_in(&self, i: usize) -> bool {
        self.intothis[i].label & (edge_flags::IRREDUCIBLE | edge_flags::GOTO_EDGE) != 0
    }

    /// Is the `i`-th outgoing edge unstructured (`isGotoOut`)?
    pub fn is_goto_out(&self, i: usize) -> bool {
        self.outofthis[i].label & (edge_flags::IRREDUCIBLE | edge_flags::GOTO_EDGE) != 0
    }

    /// The incoming edge index of the given block, or `None` if it does not flow into this
    /// block (`getInIndex`, which answers `-1`).
    pub fn in_index_of(&self, bl: BlockId) -> Option<usize> {
        self.intothis.iter().position(|e| e.point == bl)
    }

    /// The outgoing edge index of the given block, or `None` (`getOutIndex`).
    pub fn out_index_of(&self, bl: BlockId) -> Option<usize> {
        self.outofthis.iter().position(|e| e.point == bl)
    }

    // ---- flags ---------------------------------------------------------------------------------

    /// Has the block been marked (`isMark`)?
    pub fn is_mark(&self) -> bool {
        self.flags & block_flags::MARK != 0
    }

    /// Mark the block (`setMark`).
    pub fn set_mark(&mut self) {
        self.flags |= block_flags::MARK;
    }

    /// Clear the mark (`clearMark`).
    pub fn clear_mark(&mut self) {
        self.flags &= !block_flags::MARK;
    }

    /// Label the block a do-nothing loop (`setDonothingLoop`).
    pub fn set_donothing_loop(&mut self) {
        self.flags |= block_flags::DONOTHING_LOOP;
    }

    /// Label the block dead (`setDead`).
    pub fn set_dead(&mut self) {
        self.flags |= block_flags::DEAD;
    }

    /// Does the block use a different label (`hasSpecialLabel`)?
    pub fn has_special_label(&self) -> bool {
        self.flags & (block_flags::JOINED_BLOCK | block_flags::DUPLICATE_BLOCK) != 0
    }

    /// Is the block a joined basic block (`isJoined`)?
    pub fn is_joined(&self) -> bool {
        self.flags & block_flags::JOINED_BLOCK != 0
    }

    /// Is the block a duplicated block (`isDuplicated`)?
    pub fn is_duplicated(&self) -> bool {
        self.flags & block_flags::DUPLICATE_BLOCK != 0
    }

    /// Have the out edges been flipped (`getFlipPath`)?
    pub fn flip_path(&self) -> bool {
        self.flags & block_flags::FLIP_PATH != 0
    }

    /// Are labels for the block printed by the parent (`isLabelBumpUp`)?
    pub fn is_label_bump_up(&self) -> bool {
        self.flags & block_flags::LABEL_BUMPUP != 0
    }

    /// Is the block the target of an unstructured goto (`isUnstructuredTarget`)?
    pub fn is_unstructured_target(&self) -> bool {
        self.flags & block_flags::UNSTRUCTURED_TARG != 0
    }

    /// Is there an unstructured goto to the block's interior (`isInteriorGotoTarget`)?
    pub fn is_interior_goto_target(&self) -> bool {
        self.flags & block_flags::INTERIOR_GOTOIN != 0
    }

    /// Is there an unstructured goto out of the block's interior (`hasInteriorGoto`)?
    pub fn has_interior_goto(&self) -> bool {
        self.flags & block_flags::INTERIOR_GOTOOUT != 0
    }

    /// Is the block the entry point of the function (`isEntryPoint`)?
    pub fn is_entry_point(&self) -> bool {
        self.flags & block_flags::ENTRY_POINT != 0
    }

    /// Is the block a switch block (`isSwitchOut`)?
    pub fn is_switch_out(&self) -> bool {
        self.flags & block_flags::SWITCH_OUT != 0
    }

    /// Is the block a do-nothing loop (`isDonothingLoop`)?
    pub fn is_donothing_loop(&self) -> bool {
        self.flags & block_flags::DONOTHING_LOOP != 0
    }

    /// Is the block dead (`isDead`)?
    pub fn is_dead(&self) -> bool {
        self.flags & block_flags::DEAD != 0
    }

    /// Has `finalTransform` been run on the block (`hasFinalTransform`)?
    pub fn has_final_transform(&self) -> bool {
        self.flags & block_flags::FINAL_TRANSFORM != 0
    }

    /// Is the basic block marked for delayed removal (`isDelayedDonothing`)?
    pub fn is_delayed_donothing(&self) -> bool {
        self.flags & block_flags::DELAYED_DONOTHING != 0
    }

    /// Mark the block as a do-nothing block whose removal is delayed (`setDelayedDonothing`).
    pub fn set_delayed_donothing(&mut self) {
        self.flags |= block_flags::DELAYED_DONOTHING;
    }

    /// Clear the delayed-removal mark (`clearDelayedDonothing`).
    pub fn clear_delayed_donothing(&mut self) {
        self.flags &= !block_flags::DELAYED_DONOTHING;
    }
}
