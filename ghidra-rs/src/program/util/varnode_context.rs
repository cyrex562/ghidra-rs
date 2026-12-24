//! Port of `ghidra.program.util.VarnodeContext`.
//!
//! The register/memory value store and varnode arithmetic that `SymbolicPropogator`'s p-code
//! interpreter reads and writes. Values are tracked per *flow*: every register, memory location
//! and unique (temporary) byte holds a [`Varnode`] that is either a constant, a "suspect"
//! constant (a constant that came out of a register that held 0/-1, or out of writable memory,
//! and so should not be fully trusted), or an offset into a *symbolic address space* named after
//! the register / unknown value it is relative to (`RSP`, `RAX-00401000`, ...).
//!
//! # Rust shape
//!
//! Java declares `VarnodeContext` a concrete class (and `shape_rules.py` classifies the `Base`
//! one -- not the unrelated `ghidra.lisa` class of the same name -- as a shared-state class);
//! nothing in the tree extends it, so it is a plain `struct`. It works over the concrete
//! [`ProgramDB`]: instructions come from the listing store, memory bytes from the memory map,
//! references from the reference store, registers and the `VarnodeTranslator` from the program's
//! language.
//!
//! * **Value-store stacks.** Java's `Stack<HashMap<Address, Varnode>>` values are *shallow*
//!   cloned when a flow forks (`pushMemState`) and the start/end-of-instruction snapshots keep a
//!   reference into the live stack plus a depth. That is a persistent (cactus) stack, so here the
//!   per-flow value layers live in an arena and a "stack" is the id of its top layer; cloning a
//!   stack, saving a snapshot and walking down a snapshot are all O(1)/lookup-only. A layer
//!   shared by two stacks is the same layer, exactly as the shared `HashMap` object is in Java.
//! * **Null values.** A Java map entry may hold `null` (written when a unique result is stored);
//!   a null reads as absent but overwrites on `putAll`. Layers therefore hold
//!   `Option<Varnode>`.
//! * **Symbolic address spaces.** Java's private `OffsetAddressFactory` copies the program's
//!   address factory and mints new `TYPE_SYMBOL` spaces on demand; the private
//!   [`OffsetAddressFactory`] here is the same registry.
//! * **Unique-value stack.** Java's `uniqueVals` stack is only ever cloned and pushed to, never
//!   read; only the saved `tempUniqueVals` of each fork is observable, so only those are kept
//!   (`unique_traces`).
//! * **Evaluator.** `ContextEvaluator` is an `Option<&mut dyn ContextEvaluator>` parameter, as
//!   Java's nullable argument. The evaluator is handed `&mut VarnodeContext`, so it can read and
//!   write the context re-entrantly. Where Java would pass a `null` current instruction (no
//!   instruction at the current address) the evaluator is not consulted and its answer is
//!   treated as "no assumed value".
//!
//! # Differences from Java
//!
//! * Overloads get suffixes: [`get_varnode_value`](VarnodeContext::get_varnode_value) /
//!   [`get_varnode_value_signed`](VarnodeContext::get_varnode_value_signed) are the two `getValue(Varnode, ..)`
//!   overloads; `getValue(Register, boolean)`, `getRegisterValue(Register)`, `hasValue` and
//!   friends are the [`ProcessorContextView`] / [`ProcessorContext`] implementations (Java's
//!   `implements ProcessorContext`).
//! * The unused `spaceProgramContext` constructor argument is dropped; the optional
//!   `ProgramContext` is only used by
//!   [`get_register_value_address_ranges`](VarnodeContext::get_register_value_address_ranges)
//!   and [`has_value_over_range`](VarnodeContext::has_value_over_range).
//! * `FunctionRecord` carries no custom variable storage, so `getReturnVarnode`'s
//!   `hasCustomVariableStorage` branch has no counterpart; a function's calling convention is
//!   looked up by name in the compiler spec.
//! * The concrete address model has no overlay spaces, so `flowToAddress`'s
//!   `getOverlayAddress` is the identity and `getValue` needs no overlay remap.
//! * Where Java compares varnodes by identity (`type != vb` while re-assembling a multi-byte
//!   symbolic value) value equality is used.
//! * Java NPEs (a missing current address, an empty `popMemState`) are, respectively, tolerated
//!   (the checks that need the address are skipped) and a panic.

use std::collections::VecDeque;
use crate::util::fast_hash::HashMap;
use std::sync::Arc;

use crate::program::database::function::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::factory::AddressFactory as _;
use crate::program::model::address::{
    Address, AddressRangeIterator, AddressSet, AddressSetView, AddressSpace, AddressSpaceType,
    SpecialAddress,
};
use crate::program::model::data::built_in_data_type_manager::BuiltInDataTypeManager;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::data::undefined::get_undefined_data_type;
use crate::program::model::lang::compiler_spec::CompilerSpec;
use crate::program::model::lang::processor_context::ProcessorContext;
use crate::program::model::lang::processor_context_view::ProcessorContextView;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::{
    BasicCompilerSpec, Language, PrototypeModel, PrototypePieces, Register, RegisterRef,
};
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::listing::context_change_exception::ContextChangeException;
use crate::program::model::listing::variable_storage::VariableStorage;
use crate::program::model::listing::{Instruction, Program, ProgramContext};
use crate::program::model::pcode::{Varnode, VarnodeTranslator};
use crate::program::model::scalar::scalar::Scalar;
use crate::program::model::symbol::Reference;
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::util::Msg;

/// Name of the address space that holds suspect constants.
pub const SUSPECT_CONST_NAME: &str = "SuspectConst";

/// General number of instructions' worth of unique values kept when the language has cross
/// builds (Java `MaxCrossBuilds`).
const MAX_CROSS_BUILDS: i32 = 200;

/// Most references to a read-only location that are examined for a write.
const MAX_READ_ONLY_REF_CHECKS: usize = 100;

/// A value layer: the values written at one level of a flow. `None` is Java's `null` entry.
type ValueMap = HashMap<Address, Option<Varnode>>;

/// The mask that keeps the low `size` bytes. Java shifts `0xffffffffffffffffL >>> ((8 - size) * 8)`
/// and a `long` shift only uses the low six bits of its count, which this mirrors.
fn size_mask(size: i32) -> i64 {
    let shift = ((8 - size).wrapping_mul(8) as u32) & 63;
    ((u64::MAX) >> shift) as i64
}

/// Reborrows an optional evaluator for one call (`Option::as_deref_mut` cannot shorten the
/// trait object's lifetime inside the `Option`).
fn reborrow<'a>(evaluator: &'a mut Option<&mut dyn ContextEvaluator>) -> Option<&'a mut dyn ContextEvaluator> {
    match evaluator {
        Some(ev) => Some(&mut **ev),
        None => None,
    }
}

/// Java `long << n` (the count is taken modulo 64).
fn shl(value: i64, count: i32) -> i64 {
    value.wrapping_shl(count as u32)
}

/// Java `long >> n` (arithmetic; the count is taken modulo 64).
fn shr(value: i64, count: i32) -> i64 {
    value.wrapping_shr(count as u32)
}

/// Sign-extends the low `size` bytes of `value`.
fn sign_extend_bytes(value: i64, size: i32) -> i64 {
    let count = 8 * (8 - size);
    shr(shl(value, count), count)
}

/// An access-ordered bounded map: Java's `FixedSizeHashMap` (a `LinkedHashMap` in access order
/// that drops its eldest entry once it exceeds its maximum size). `max` of `None` is an
/// unbounded plain `HashMap`.
#[derive(Clone, Debug)]
struct RecencyMap {
    max: Option<usize>,
    /// Each entry's value and the stamp of its latest access.
    entries: HashMap<Address, (Option<Varnode>, u64)>,
    /// Accesses in stamp order, for eviction of the least recently used entry. An access leaves
    /// its earlier records behind: a record is live only if its stamp is still the entry's
    /// (lazy deletion), which keeps `touch` O(1). Unused when unbounded.
    order: VecDeque<(u64, Address)>,
    clock: u64,
}

impl RecencyMap {
    fn new(max: Option<usize>) -> Self {
        Self { max, entries: HashMap::default(), order: VecDeque::new(), clock: 0 }
    }

    fn touch(&mut self, addr: &Address) {
        if let Some((_, stamp)) = self.entries.get_mut(addr) {
            self.clock += 1;
            *stamp = self.clock;
            if self.max.is_some() {
                self.order.push_back((self.clock, addr.clone()));
                self.compact();
            }
        }
    }

    /// Drops the stale access records once they outnumber the live ones.
    fn compact(&mut self) {
        let Some(max) = self.max else { return };
        if self.order.len() > 4 * max.max(16) {
            let entries = &self.entries;
            self.order.retain(|(stamp, addr)| entries.get(addr).is_some_and(|(_, s)| s == stamp));
        }
    }

    /// `get`: a hit refreshes the entry. A null entry reads as `None`.
    fn get(&mut self, addr: &Address) -> Option<Varnode> {
        self.touch(addr);
        self.entries.get(addr).and_then(|(value, _)| value.clone())
    }

    fn put(&mut self, addr: Address, value: Option<Varnode>) {
        self.clock += 1;
        if let Some(max) = self.max {
            self.order.push_back((self.clock, addr.clone()));
            self.entries.insert(addr, (value, self.clock));
            while self.entries.len() > max {
                let Some((stamp, eldest)) = self.order.pop_front() else { break };
                if self.entries.get(&eldest).is_some_and(|(_, s)| *s == stamp) {
                    self.entries.remove(&eldest);
                }
            }
            self.compact();
        } else {
            self.entries.insert(addr, (value, self.clock));
        }
    }
}

/// One value layer and the layer below it.
struct Layer {
    values: ValueMap,
    parent: Option<usize>,
}

/// Arena of value layers. A stack of layers is the index of its top layer ([`LayerId`]).
#[derive(Default)]
struct LayerArena {
    layers: Vec<Layer>,
}

/// The top layer of a (persistent) stack of value layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LayerId(usize);

impl LayerArena {
    /// Pushes a new empty layer on the stack whose top is `top`.
    fn push(&mut self, top: Option<LayerId>) -> LayerId {
        self.layers.push(Layer { values: ValueMap::default(), parent: top.map(|t| t.0) });
        LayerId(self.layers.len() - 1)
    }

    fn values_mut(&mut self, id: LayerId) -> &mut ValueMap {
        &mut self.layers[id.0].values
    }

    /// The first value found at `addr` walking the stack topwards-down; a null entry is skipped.
    fn lookup(&self, top: LayerId, addr: &Address) -> Option<&Varnode> {
        let mut current = Some(top.0);
        while let Some(index) = current {
            let layer = &self.layers[index];
            if let Some(Some(value)) = layer.values.get(addr) {
                return Some(value);
            }
            current = layer.parent;
        }
        None
    }
}

/// The program's address spaces plus the symbolic ones minted for register-relative values.
///
/// Port of the package-private `OffsetAddressFactory` (and `OffsetAddressSpace`, whose only
/// difference from a generic space -- ordering by space id -- is how [`AddressSpace`] already
/// orders).
struct OffsetAddressFactory {
    by_id: HashMap<i32, Arc<AddressSpace>>,
    by_name: HashMap<String, Arc<AddressSpace>>,
    constant_space: Arc<AddressSpace>,
    cur_max_id: i32,
}

impl OffsetAddressFactory {
    /// The program's language spaces first, then any loaded memory space the program added (a
    /// program may have more memory spaces than its language's factory), then the suspect
    /// constant space.
    fn new(language: &SleighLanguage, program: &dyn Program) -> Self {
        let mut factory = Self {
            by_id: HashMap::default(),
            by_name: HashMap::default(),
            constant_space: language.constant_space(),
            cur_max_id: 0,
        };
        for space in language.get_address_factory().get_all_address_spaces() {
            factory.add(space);
        }
        if let Some(program_factory) = program.get_address_factory() {
            for space in program_factory.get_all_address_spaces() {
                if space.is_loaded_memory_space() && !factory.by_name.contains_key(space.name()) {
                    factory.add(space);
                }
            }
        }
        // The decompiler's JOIN type is repurposed for suspect constants. The algorithm is
        // sensitive to the space id (it must stay below 0x7f), which the type determines.
        factory.add(AddressSpace::new(SUSPECT_CONST_NAME, 64, 1, AddressSpaceType::Join, 0));
        factory
    }

    fn add(&mut self, space: Arc<AddressSpace>) {
        self.by_name.insert(space.name().to_string(), space.clone());
        self.by_id.insert(space.space_id(), space);
    }

    fn by_id(&self, space_id: i32) -> Option<&Arc<AddressSpace>> {
        self.by_id.get(&space_id)
    }

    fn by_name(&self, name: &str) -> Option<&Arc<AddressSpace>> {
        self.by_name.get(name)
    }

    fn next_unique_id(&mut self) -> i32 {
        if self.cur_max_id == 0 {
            self.cur_max_id = self.by_id.values().map(|s| s.unique()).max().unwrap_or(0);
        }
        self.cur_max_id += 1;
        self.cur_max_id
    }

    /// `createNewOffsetSpace`: a new symbolic space of `bit_size` (clamped to 8..=64) bits, the
    /// existing space of that name, or `None` when no space ids are left.
    fn create_new_offset_space(&mut self, name: &str, bit_size: i32) -> Option<Arc<AddressSpace>> {
        let bit_size = bit_size.clamp(8, 64);
        let unique = self.next_unique_id();
        if unique > (i32::MAX >> 7) {
            return None; // out of address spaces
        }
        if let Some(existing) = self.by_name.get(name) {
            return Some(existing.clone());
        }
        let space = AddressSpace::new(name, bit_size, 1, AddressSpaceType::Symbol, unique);
        self.add(space.clone());
        Some(space)
    }

    fn is_symbol_space(space_id: i32) -> bool {
        (space_id & ID_TYPE_MASK) == AddressSpaceType::Symbol as i32
    }
}

/// `AddressSpace.ID_TYPE_MASK`.
const ID_TYPE_MASK: i32 = 0x0f;

/// The value of `varnode_context.is_constant` for a space id: the constant space's id has type
/// bits zero.
fn is_constant_space_id(space_id: i32) -> bool {
    (space_id & ID_TYPE_MASK) == AddressSpaceType::Constant as i32
}

/// The register/memory value store used while flowing constants through code.
///
/// Port of `ghidra.program.util.VarnodeContext`; see the module docs.
pub struct VarnodeContext {
    program: Arc<ProgramDB>,
    language: Arc<SleighLanguage>,
    compiler_spec: Option<Arc<BasicCompilerSpec>>,
    trans: VarnodeTranslator,
    addr_factory: OffsetAddressFactory,
    program_context: Option<Box<dyn ProgramContext>>,

    arena: LayerArena,
    /// Current flow memory values.
    memory_top: LayerId,
    /// Current flow register values.
    reg_top: LayerId,
    /// Saved memory stacks of the forks of execution flow.
    mem_traces: Vec<LayerId>,
    /// Saved register stacks of the forks of execution flow.
    reg_traces: Vec<LayerId>,
    /// Saved temp unique values of the forks of execution flow.
    unique_traces: Vec<RecencyMap>,
    last_set_saves: Vec<HashMap<Varnode, Address>>,

    flow_to_from_lists: HashMap<Address, Vec<Address>>,
    /// Register stack at the start of each instruction.
    addr_start_state: HashMap<Address, LayerId>,
    /// Register stack at the end of each instruction.
    addr_end_state: HashMap<Address, LayerId>,

    /// Values of the instruction being computed, before they are merged into the flow state.
    temp_vals: ValueMap,
    temp_unique_vals: RecencyMap,
    keep_temp_unique_values: bool,
    max_unique_bytes: usize,
    /// Values that must be cleared from the final instruction flow state.
    clear_vals: Vec<Varnode>,
    /// Locations where registers were last set.
    last_set: HashMap<Varnode, Address>,
    /// All locations where a register was last explicitly set: appended per set, in no order
    /// and possibly repeating, and read through
    /// [`Self::get_last_set_location`], which sorts and dedups them.
    all_last_set: HashMap<Varnode, Vec<Address>>,

    ret_varnodes: Option<Vec<Varnode>>,
    killed_varnodes: Option<Vec<Varnode>>,
    stack_varnode: Option<Varnode>,
    stack_reg: Option<Register>,
    valid_symbolic_stack_names: std::collections::HashSet<String>,

    bad_address: Address,
    bad_varnode: Varnode,
    bad_offset_space_id: i32,
    suspect_offset_space_id: i32,
    suspect_zero_address: Address,
    bad_space_id_value: i32,

    hit_dest: bool,
    pointer_bit_size: i32,
    current_address: Option<Address>,
    current_instruction: Option<Arc<dyn Instruction>>,
    is_be: bool,
    record_start_end_state: bool,
    debug: bool,
    hit_max_address_spaces: bool,
}

impl VarnodeContext {
    /// Creates a context over `program`.
    ///
    /// Port of `VarnodeContext(Program, ProgramContext, ProgramContext, boolean)`;
    /// `program_context` is the program's context-register store, `record_start_end_state`
    /// keeps the register state at the start and end of each instruction (see
    /// [`flow_start`](Self::flow_start)).
    pub fn new(
        program: Arc<ProgramDB>,
        program_context: Option<Box<dyn ProgramContext>>,
        record_start_end_state: bool,
    ) -> Self {
        let language = program.get_language().clone();
        let is_be = language.is_big_endian();
        let default_pointer_size = language.get_default_space().pointer_size();
        let pointer_bit_size = default_pointer_size * 8;

        // a copy of the program's spaces, because new spaces will be made
        let mut addr_factory = OffsetAddressFactory::new(&language, &*program);

        let bad_space = addr_factory
            .create_new_offset_space("BAD_ADDRESS_SPACE", pointer_bit_size)
            .expect("a fresh address factory has address spaces left");
        let bad_address = Address::new(bad_space.clone(), 0);
        let bad_space_id_value = bad_space.space_id();
        let bad_offset_space_id = addr_factory
            .create_new_offset_space("(Bad Address Offset)", pointer_bit_size)
            .expect("a fresh address factory has address spaces left")
            .space_id();
        let bad_varnode = Varnode::new(bad_address.clone(), 0);

        // Suspect constants act like constants, but are in a SuspectConst address space instead
        // of the constant space.
        let suspect_space = addr_factory
            .by_name(SUSPECT_CONST_NAME)
            .expect("the suspect constant space is registered")
            .clone();
        let suspect_offset_space_id = suspect_space.space_id();
        let suspect_zero_address = Address::new(suspect_space, 0);

        let max_unique_bytes = (MAX_CROSS_BUILDS * default_pointer_size) as usize;

        let mut arena = LayerArena::default();
        let memory_top = arena.push(None);
        let reg_top = arena.push(None);

        let trans = VarnodeTranslator::new(language.clone());
        let compiler_spec = program
            .get_compiler_spec_id()
            .and_then(|id| language.get_basic_compiler_spec_by_id(&id).ok());

        // Must preserve temp values if named pcode sections exist (i.e., cross-builds are used)
        let keep_temp_unique_values = language.num_sections() != 0;
        let temp_unique_vals = if keep_temp_unique_values {
            RecencyMap::new(Some(max_unique_bytes))
        } else {
            RecencyMap::new(None)
        };

        let mut context = Self {
            program,
            language,
            compiler_spec,
            trans,
            addr_factory,
            program_context,
            arena,
            memory_top,
            reg_top,
            mem_traces: Vec::new(),
            reg_traces: Vec::new(),
            unique_traces: Vec::new(),
            last_set_saves: Vec::new(),
            flow_to_from_lists: HashMap::default(),
            addr_start_state: HashMap::default(),
            addr_end_state: HashMap::default(),
            temp_vals: ValueMap::default(),
            temp_unique_vals,
            keep_temp_unique_values,
            max_unique_bytes,
            clear_vals: Vec::new(),
            last_set: HashMap::default(),
            all_last_set: HashMap::default(),
            ret_varnodes: None,
            killed_varnodes: None,
            stack_varnode: None,
            stack_reg: None,
            valid_symbolic_stack_names: std::collections::HashSet::new(),
            bad_address,
            bad_varnode,
            bad_offset_space_id,
            suspect_offset_space_id,
            suspect_zero_address,
            bad_space_id_value,
            hit_dest: false,
            pointer_bit_size,
            current_address: None,
            current_instruction: None,
            is_be,
            record_start_end_state,
            debug: false,
            hit_max_address_spaces: false,
        };
        context.setup_valid_symbolic_stack_names();
        context
    }

    // ------------------------------------------------------------------ simple state

    /// Port of `setDebug(boolean)`.
    pub fn set_debug(&mut self, debug_on: bool) {
        self.debug = debug_on;
    }

    /// Port of `getDebug()`.
    pub fn get_debug(&self) -> bool {
        self.debug
    }

    /// The program this context computes over.
    pub fn program(&self) -> &Arc<ProgramDB> {
        &self.program
    }

    /// `BAD_ADDRESS`: the address every bad (unknown, untrackable) varnode lives at.
    pub fn bad_address(&self) -> &Address {
        &self.bad_address
    }

    /// `BAD_VARNODE`: the zero-sized varnode at [`bad_address`](Self::bad_address).
    pub fn bad_varnode(&self) -> &Varnode {
        &self.bad_varnode
    }

    /// `SUSPECT_ZERO_ADDRESS`: offset zero of the suspect constant space.
    pub fn suspect_zero_address(&self) -> &Address {
        &self.suspect_zero_address
    }

    /// `BAD_SPACE_ID_VALUE`: the id of the bad address space.
    pub fn bad_space_id_value(&self) -> i32 {
        self.bad_space_id_value
    }

    /// The address the flow is currently at (`currentAddress`), if any.
    pub fn current_address(&self) -> Option<&Address> {
        self.current_address.as_ref()
    }

    /// Port of `setCurrentInstruction(Instruction)`.
    pub fn set_current_instruction(&mut self, instr: Option<Arc<dyn Instruction>>) {
        self.current_instruction = instr;
    }

    /// The current instruction; looked up by `addr` (and remembered) when none is set.
    ///
    /// Port of `getCurrentInstruction(Address)`.
    pub fn get_current_instruction(&mut self, addr: &Address) -> Option<Arc<dyn Instruction>> {
        // if the current instruction is set, assume that it is good
        if let Some(instr) = &self.current_instruction {
            return Some(instr.clone());
        }
        // if not set, look it up by address
        self.current_instruction = self.instruction_containing(addr);
        self.current_instruction.clone()
    }

    /// `getCurrentInstruction(currentAddress)`.
    fn current_instruction_for_evaluator(&mut self) -> Option<Arc<dyn Instruction>> {
        match self.current_address.clone() {
            Some(addr) => self.get_current_instruction(&addr),
            None => self.current_instruction.clone(),
        }
    }

    /// `Listing.getInstructionContaining`, as an [`Instruction`].
    fn instruction_containing(&self, addr: &Address) -> Option<Arc<dyn Instruction>> {
        let memory = Program::get_memory(&*self.program)?;
        let listing = self.program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        let id = listing.instruction_containing(addr)?;
        let program: Arc<dyn Program> = self.program.clone();
        let instruction = listing.to_instruction(
            id,
            &*memory,
            Some(program),
            SleighLanguage::get_address_factory(&self.language),
        )?;
        let instruction: Arc<dyn Instruction> = Arc::new(instruction);
        Some(instruction)
    }

    fn has_instruction_containing(&self, addr: &Address) -> bool {
        let listing = self.program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        listing.instruction_containing(addr).is_some()
    }

    // ------------------------------------------------------------------ flow bookkeeping

    /// The addresses known to flow to `to_addr`.
    ///
    /// Port of `getKnownFlowToAddresses(Address)`.
    pub fn get_known_flow_to_addresses(&self, to_addr: &Address) -> Vec<Address> {
        self.flow_to_from_lists.get(to_addr).cloned().unwrap_or_default()
    }

    /// Records flow from/to basic blocks, or non-fallthru flow.
    ///
    /// Port of `flowToAddress(Address, Address)`. As in Java, the list for a `to_addr` that has
    /// none yet is filed under `from_addr`.
    pub fn flow_to_address(&mut self, from_addr: &Address, to_addr: &Address) {
        // the destination is in the same space as the source (no overlay spaces to remap)
        self.current_address = Some(to_addr.clone());
        match self.flow_to_from_lists.get_mut(to_addr) {
            Some(list) => list.push(from_addr.clone()),
            None => {
                self.flow_to_from_lists.insert(from_addr.clone(), vec![from_addr.clone()]);
            }
        }
    }

    /// Starts flow at an address, recording the initial state for the instruction there when
    /// start/end state is being kept.
    ///
    /// Port of `flowStart(Address)`.
    pub fn flow_start(&mut self, to_addr: &Address) {
        self.current_address = Some(to_addr.clone());
        if self.record_start_end_state {
            self.addr_start_state.insert(to_addr.clone(), self.reg_top);
            self.reg_top = self.arena.push(Some(self.reg_top));
        }
    }

    /// Ends flow, saving the end state of the instruction at `address` when it is being kept.
    ///
    /// Port of `flowEnd(Address)`.
    pub fn flow_end(&mut self, address: &Address) {
        if self.record_start_end_state {
            self.addr_end_state.insert(address.clone(), self.reg_top);
        }
        self.current_address = None;
    }

    // ------------------------------------------------------------------ calling convention

    /// The varnodes where `target_func` (or, without one, the default calling convention)
    /// places its return value.
    ///
    /// Port of `getReturnVarnode(Function)`.
    pub fn get_return_varnode(&mut self, target_func: Option<&FunctionRecord>) -> Vec<Varnode> {
        let default_cc = self.compiler_spec.as_ref().and_then(|spec| spec.get_default_calling_convention());
        if let Some(func) = target_func {
            let calling_convention = func
                .calling_convention()
                .and_then(|name| self.compiler_spec.as_ref().and_then(|spec| spec.get_calling_convention(name)));
            if let Some(model) = calling_convention {
                let is_default = default_cc.as_ref().is_some_and(|d| Arc::ptr_eq(d, &model));
                if !is_default {
                    let pointer_size = self.language.get_default_space().pointer_size();
                    if let Some(storage) = Self::return_storage(&model, pointer_size) {
                        if storage.is_valid() {
                            return storage.get_varnodes();
                        }
                    }
                }
            }
        }

        // no function, so get the default convention and use that
        if let Some(ret) = &self.ret_varnodes {
            return ret.clone();
        }

        // the default register used for return values must be assumed unknown upon return
        let pointer_size = self.language.get_default_space().pointer_size();
        let varnodes = default_cc
            .as_ref()
            .and_then(|model| Self::return_storage(model, pointer_size))
            .filter(|storage| storage.is_valid())
            .map(|storage| storage.get_varnodes())
            .unwrap_or_default();
        self.ret_varnodes = Some(varnodes.clone());
        varnodes
    }

    /// Where `model` returns an `undefined` value of pointer size
    /// (`PrototypeModel.getReturnLocation`, which only needs a data type manager to size
    /// pointers).
    fn return_storage(model: &PrototypeModel, pointer_size: i32) -> Option<Box<dyn VariableStorage>> {
        let dtm: &dyn DataTypeManager = BuiltInDataTypeManager::get_data_type_manager();
        let undefined = get_undefined_data_type(pointer_size);
        let cloned: Arc<dyn crate::program::model::data::data_type::DataType> =
            Arc::from(undefined.clone_data_type(dtm));
        let proto = PrototypePieces::with_out_type(None, Some(cloned));
        let mut pieces = Vec::new();
        model.get_output_params()?.assign_map(&proto, dtm, &mut pieces, false);
        let program = NoProgram;
        pieces.first_mut().map(|piece| piece.get_variable_storage(&program))
    }

    /// The varnodes killed by a call to `target_func` (or by the default calling convention);
    /// for the default convention the return varnodes are removed from the list.
    ///
    /// Port of `getKilledVarnodes(Function)`.
    pub fn get_killed_varnodes(&mut self, target_func: Option<&FunctionRecord>) -> Vec<Varnode> {
        if let Some(func) = target_func {
            // custom calling-convention killed-by-call lists are not supported by Ghidra yet
            let calling_convention = func
                .calling_convention()
                .and_then(|name| self.compiler_spec.as_ref().and_then(|spec| spec.get_calling_convention(name)));
            if let Some(model) = calling_convention {
                return model.get_killed_by_call_list();
            }
        }

        if let Some(killed) = &self.killed_varnodes {
            return killed.clone();
        }

        let killed = self
            .compiler_spec
            .as_ref()
            .and_then(|spec| spec.get_default_calling_convention())
            .map(|model| model.get_killed_by_call_list())
            .unwrap_or_default();

        // clean return varnodes out of the list
        let return_varnodes = self.get_return_varnode(None);
        let killed: Vec<Varnode> = killed.into_iter().filter(|v| !return_varnodes.contains(v)).collect();
        self.killed_varnodes = Some(killed.clone());
        killed
    }

    /// The varnode that represents the stack register.
    ///
    /// Port of `getStackVarnode()`.
    pub fn get_stack_varnode(&mut self) -> Option<Varnode> {
        if let Some(varnode) = &self.stack_varnode {
            return Some(varnode.clone());
        }
        let stack_register = self.get_stack_register()?;
        let varnode = self.trans.get_varnode(&stack_register);
        self.stack_varnode = Some(varnode.clone());
        Some(varnode)
    }

    /// The valid names for stack register based spaces: the symbolic stack spaces are named
    /// after the register used to store things into them.
    fn setup_valid_symbolic_stack_names(&mut self) {
        let Some(stack_register) = self.get_stack_register() else { return };
        self.valid_symbolic_stack_names.insert(stack_register.name().to_string());
        for register in stack_register.child_registers() {
            self.valid_symbolic_stack_names.insert(register.name().to_string());
        }
    }

    /// The register that represents the stack.
    ///
    /// Port of `getStackRegister()`.
    pub fn get_stack_register(&mut self) -> Option<Register> {
        if self.stack_reg.is_some() {
            return self.stack_reg.clone();
        }
        self.stack_reg = self.compiler_spec.as_ref().and_then(|spec| spec.get_stack_pointer());
        self.stack_reg.clone()
    }

    // ------------------------------------------------------------------ reading values

    /// The value of `varnode`: a constant, a symbolic (register-relative) value, or the register
    /// itself when its value is unknown. `None` when the value is bad.
    ///
    /// Port of `getValue(Varnode, ContextEvaluator)`.
    pub fn get_varnode_value(
        &mut self,
        varnode: Option<&Varnode>,
        evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let varnode = varnode?;
        self.get_varnode_value_signed(Some(varnode), false, evaluator)
    }

    /// As [`get_varnode_value`](Self::get_varnode_value), sign-extending constants of `signed` reads.
    ///
    /// Port of `getValue(Varnode, boolean, ContextEvaluator)`.
    pub fn get_varnode_value_signed(
        &mut self,
        varnode: Option<&Varnode>,
        signed: bool,
        mut evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let varnode = varnode?;
        // for constant, return the constant value
        if self.is_constant(Some(varnode)) {
            return Some(varnode.clone());
        }
        let rvnode = if varnode.is_unique() {
            // Cross builds are flushed on branches, so only the temp uniques are consulted.
            self.unique_value(varnode, signed)
        } else {
            self.value_in_map(&self.temp_vals, varnode, signed)
        };
        if let Some(rvnode) = rvnode {
            if self.debug {
                Msg::info("VarnodeContext", &format!("     Tmp {:?}  =  {:?}", varnode, rvnode));
            }
            if rvnode.get_address() == &self.bad_address {
                return None;
            }
            return Some(rvnode);
        }

        if self.is_register(Some(varnode)) {
            return Some(self.register_value(varnode, signed));
        }

        let is_addr = varnode.is_address();
        let is_symbolic_addr = self.is_symbolic_space_id(varnode.get_space_id());
        if is_addr || is_symbolic_addr {
            // Never trust a load from memory location 0/-1 even if we wrote it, it could be a
            // null/flag. References can be put there, but values are not trusted. (Java also
            // compares against the int 0xffffffff, which is -1.)
            let varnode_offset = varnode.get_offset();
            if is_addr && (varnode_offset == 0 || varnode_offset == -1) {
                return None;
            }

            // see if we wrote a value to memory here
            if let Some(lvalue) = self.value_in_stack(self.memory_top, varnode, signed) {
                if self.debug {
                    Msg::info("VarnodeContext", &format!("   {:?} = {}", varnode, self.print(Some(&lvalue))));
                }
                // An offset reference is only trusted for the stack, no other register offset,
                // as the offset can't be counted on to stay the same.
                if is_symbolic_addr
                    && self.is_constant(Some(&lvalue))
                    && (lvalue.get_offset() == 0 || lvalue.get_offset() == -1)
                {
                    // don't allow a zero/-1 constant pulled from a symbolic space
                    return None;
                }
                return Some(lvalue);
            }

            // get the value from memory
            let addr = varnode.get_address().clone();
            if is_symbolic_addr {
                return None;
            }

            if self.has_instruction_containing(&addr) {
                self.hit_dest = true;
            }

            // don't trust any place that has an external reference off of it
            let first_ref = self.program.references_from(&addr).into_iter().next();
            if let Some(reference) = first_ref {
                let to = reference.to_address();
                if to.is_external_address() {
                    self.addr_factory.add(to.space().clone());
                    return Some(self.create_varnode(to.offset(), to.space().space_id(), 0));
                }
            }

            // If the memory is writeable, then maybe don't trust it
            let is_read_only = self.is_read_only(&addr);
            if !is_read_only {
                // don't try to see how far away if it is in a different space
                if let Some(current) = self.current_address.clone() {
                    if addr.space() == current.space() {
                        let diff = addr.subtract(&current);
                        // if the value loaded is too far away, ask the evaluator if it should be trusted
                        if !(0..=4096).contains(&diff) {
                            if let Some(ev) = evaluator.as_deref_mut() {
                                if !ev.allow_access(self, &addr) {
                                    return None;
                                }
                            }
                        }
                    }
                }
            }
            let size = varnode.get_size();
            match self.read_memory_value(&addr, size) {
                // not a size that is read
                Some(None) => return None,
                Some(Some(mut value)) => {
                    // Don't trust zero values loaded out of memory, even if it is read-only memory.
                    if value == 0 {
                        return None;
                    }
                    if signed {
                        value = sign_extend_bytes(value, size);
                    }
                    // Constants pulled from memory are suspect unless memory is read-only, or the
                    // evaluator allows the access (trustWriteAccess).
                    let trusted = is_read_only
                        || match evaluator.as_deref_mut() {
                            Some(ev) => ev.allow_access(self, &addr),
                            None => false,
                        };
                    let space_id = if trusted { 0 } else { self.suspect_offset_space_id };
                    return Some(self.create_varnode(value, space_id, size));
                }
                // a MemoryAccessException: don't care
                None => {}
            }
        }

        // is there an assumed value that should be returned for any unknown value?
        if evaluator.is_some() && !varnode.is_address() {
            let instr = self.current_instruction_for_evaluator();
            let assumed = match (evaluator.as_deref_mut(), instr) {
                (Some(ev), Some(instr)) => ev.unknown_value(self, &*instr, varnode),
                _ => None,
            };
            if assumed.is_none() && !varnode.is_unique() {
                return Some(varnode.clone());
            }
        }
        None
    }

    /// The memory value at `addr` of `size` bytes (1, 2, 4 or 8), `Some(None)` for another size
    /// (Java returns null outright), `None` when the bytes cannot be read.
    ///
    /// Java widens a 4-byte read through `int & 0xffffffff`, an `int` mask, so the value is
    /// sign-extended; this reproduces that.
    fn read_memory_value(&self, addr: &Address, size: i32) -> Option<Option<i64>> {
        if !matches!(size, 1 | 2 | 4 | 8) {
            return Some(None);
        }
        let memory = Program::get_memory(&*self.program)?;
        let mut bytes = [0u8; 8];
        let len = size as usize;
        if memory.get_bytes(addr, &mut bytes[..len]) < len {
            return None;
        }
        let value = match size {
            1 => i64::from(bytes[0]),
            2 => {
                let raw = [bytes[0], bytes[1]];
                i64::from(if self.is_be { u16::from_be_bytes(raw) } else { u16::from_le_bytes(raw) })
            }
            4 => {
                let raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
                i64::from(if self.is_be { i32::from_be_bytes(raw) } else { i32::from_le_bytes(raw) })
            }
            _ => {
                if self.is_be {
                    i64::from_be_bytes(bytes)
                } else {
                    i64::from_le_bytes(bytes)
                }
            }
        };
        Some(Some(value))
    }

    /// The register branch of `getValue`: the register's value in the current flow state, with
    /// constants of 0 and -1 turned into suspect constants; the register itself when it has no
    /// (or a bad) value.
    fn register_value(&self, varnode: &Varnode, signed: bool) -> Varnode {
        if let Some(mut value) = self.value_in_stack(self.reg_top, varnode, signed) {
            let mut space_val = value.get_space_id();
            if value.is_constant() {
                let mut lvalue = value.get_offset();
                let size = value.get_size();
                // -1 and zero constants pulled from a register are suspect
                if lvalue == -1 || lvalue == 0 {
                    space_val = self.suspect_offset_space_id;
                    value = self.create_varnode(lvalue, space_val, size);
                } else if signed {
                    lvalue = sign_extend_bytes(lvalue, size);
                    value = self.create_varnode(lvalue, space_val, size);
                }
            }
            if self.debug {
                let name = self
                    .trans
                    .get_register(Some(varnode))
                    .map(|r| r.name().to_string())
                    .unwrap_or_else(|| format!("{:?}", varnode));
                Msg::info("VarnodeContext", &format!("  {} = {}", name, self.print(Some(&value))));
            }
            // a bad value: just return the original, someone else will deal with it
            if value.get_address() != &self.bad_address {
                return value;
            }
        }
        // just return the register then, someone else will deal with it...
        varnode.clone()
    }

    /// The value of a register varnode as [`get_varnode_value_signed`](Self::get_varnode_value_signed) computes
    /// it, without needing the mutable state (temp lookup, then the register branch).
    fn register_varnode_value(&self, varnode: &Varnode, signed: bool) -> Option<Varnode> {
        if self.is_constant(Some(varnode)) {
            return Some(varnode.clone());
        }
        if let Some(rvnode) = self.value_in_map(&self.temp_vals, varnode, signed) {
            if rvnode.get_address() == &self.bad_address {
                return None;
            }
            return Some(rvnode);
        }
        Some(self.register_value(varnode, signed))
    }

    /// The unique (temporary) value, refreshing it in the access-ordered cache.
    fn unique_value(&mut self, varnode: &Varnode, signed: bool) -> Option<Varnode> {
        let size = varnode.get_size();
        if size <= 0 {
            return None;
        }
        let addr = varnode.get_address();
        let mut split = Vec::with_capacity(size as usize);
        for i in 0..size {
            split.push(self.temp_unique_vals.get(&addr.add_wrap(i64::from(i)))?);
        }
        self.assemble(split, size, signed)
    }

    /// Port of `getMemoryValue(HashMap, Varnode, boolean)`: each byte of `varnode` from one layer.
    fn value_in_map(&self, map: &ValueMap, varnode: &Varnode, signed: bool) -> Option<Varnode> {
        let size = varnode.get_size();
        if size <= 0 {
            return None;
        }
        let addr = varnode.get_address();
        let mut split = Vec::with_capacity(size as usize);
        for i in 0..size {
            split.push(map.get(&addr.add_wrap(i64::from(i)))?.clone()?);
        }
        self.assemble(split, size, signed)
    }

    /// Port of `getMemoryValue(List, int, Varnode, boolean)`: each byte of `varnode` from the
    /// first layer of the stack topped by `top` that has it.
    fn value_in_stack(&self, top: LayerId, varnode: &Varnode, signed: bool) -> Option<Varnode> {
        let size = varnode.get_size();
        if size <= 0 {
            return None;
        }
        let addr = varnode.get_address();
        let mut split = Vec::with_capacity(size as usize);
        for i in 0..size {
            // go through the stack until hit for each byte, accumulating each; if one is missing, fail
            split.push(self.arena.lookup(top, &addr.add_wrap(i64::from(i)))?.clone());
        }
        self.assemble(split, size, signed)
    }

    /// Re-assembles a value from its bytes: constants must be all constant bytes, a symbolic
    /// value must be the same symbolic value of the right size in every byte.
    fn assemble(&self, split: Vec<Varnode>, size: i32, signed: bool) -> Option<Varnode> {
        let value_type = split[0].clone();
        let typesize = value_type.get_size();
        let is_const = value_type.is_constant();
        if !is_const && typesize != 0 && typesize != size {
            return None;
        }
        let mut value: i64 = 0;
        for (i, vb) in split.iter().enumerate() {
            if vb.get_space_id() != value_type.get_space_id() {
                return None;
            }
            if is_const {
                // assemble constant
                let byte_index = if self.is_be { size - i as i32 - 1 } else { i as i32 };
                value |= shl(vb.get_offset(), byte_index * 8);
            } else if *vb != value_type {
                return None;
            }
        }

        if is_const {
            if size != 0 {
                value = if signed { sign_extend_bytes(value, size) } else { value };
            }
            return Some(self.create_constant_varnode(value, size));
        }

        if signed && typesize != 0 && typesize < 8 {
            let value = sign_extend_bytes(value_type.get_offset(), size);
            return Some(self.create_varnode(value, value_type.get_space_id(), value_type.get_size()));
        }
        Some(value_type)
    }

    // ------------------------------------------------------------------ writing values

    /// Puts the value for `out` on the top of the memory state stack.
    fn put_memory_value_in_memory(&mut self, out: &Varnode, value: Option<&Varnode>) {
        let top = self.memory_top;
        let mut layer = std::mem::take(self.arena.values_mut(top));
        self.put_memory_value(&mut layer, out, value);
        *self.arena.values_mut(top) = layer;
    }

    fn put_memory_value(&self, top: &mut ValueMap, out: &Varnode, value: Option<&Varnode>) {
        self.for_each_byte_value(out, value, |addr, byte| {
            top.insert(addr, byte);
        });
    }

    /// Hands `sink` the value of each byte of `out` that storing `value` there sets: the value
    /// itself for each byte of a symbolic one, the byte constants of a constant (each bad if it
    /// can't be split), `None` for each byte when there is no value.
    fn for_each_byte_value(&self, out: &Varnode, value: Option<&Varnode>, mut sink: impl FnMut(Address, Option<Varnode>)) {
        let len = out.get_size();
        let addr = out.get_address();
        if len == 1 {
            sink(addr.clone(), value.cloned());
            return;
        }
        let Some(value) = value else {
            for node_off in 0..len {
                sink(addr.add_wrap(i64::from(node_off)), None);
            }
            return;
        };
        if !value.is_constant() {
            for node_off in 0..len {
                sink(addr.add_wrap(i64::from(node_off)), Some(value.clone()));
            }
            return;
        }

        // a constant is split into byte constants; if it can't be, each byte is bad
        let split = self.split_to_bytes(value, len);
        for node_off in 0..len {
            let byte = match &split {
                None => self.bad_varnode.clone(),
                Some(split) => split[node_off as usize].clone(),
            };
            sink(addr.add_wrap(i64::from(node_off)), Some(byte));
        }
    }

    fn put_unique_value(&mut self, out: &Varnode, value: Option<&Varnode>) {
        let mut stores: Vec<(Address, Option<Varnode>)> = Vec::with_capacity(out.get_size().max(1) as usize);
        self.for_each_byte_value(out, value, |addr, byte| stores.push((addr, byte)));
        for (addr, value) in stores {
            self.temp_unique_vals.put(addr, value);
        }
    }

    fn put_temp_value(&mut self, out: &Varnode, value: Option<&Varnode>) {
        let mut layer = std::mem::take(&mut self.temp_vals);
        self.put_memory_value(&mut layer, out, value);
        self.temp_vals = layer;
    }

    /// Whether `addr` is in a block that is not writable and has no write references.
    ///
    /// Port of `isReadOnly(Address)`.
    fn is_read_only(&self, addr: &Address) -> bool {
        let Some(memory) = Program::get_memory(&*self.program) else { return false };
        let Some(block) = memory.get_block(addr) else { return false };
        let mut read_only = !block.is_write();
        // if the block says read-only, check the refs to the variable
        if read_only {
            for reference in self.program.references_to(addr).into_iter().take(MAX_READ_ONLY_REF_CHECKS) {
                if reference.reference_type().is_write() {
                    read_only = false;
                    break;
                }
            }
        }
        read_only
    }

    /// A varnode of `size` bytes at offset `value` in the space `space_id`: a constant for the
    /// constant space, the bad address when the space is the bad space or unknown.
    ///
    /// Port of `createVarnode(long, int, int)`.
    pub fn create_varnode(&self, value: i64, space_id: i32, size: i32) -> Varnode {
        if is_constant_space_id(space_id) {
            return self.create_constant_varnode(value, size);
        }
        let addr = match self.addr_factory.by_id(space_id) {
            Some(space) if space_id != self.bad_space_id_value => Address::new(space.clone(), value),
            _ => self.bad_address.clone(),
        };
        Varnode::new(addr, size)
    }

    /// A constant varnode; one-byte constants are normalised to their byte.
    ///
    /// Port of `createConstantVarnode(long, int)`.
    pub fn create_constant_varnode(&self, value: i64, size: i32) -> Varnode {
        let value = if size == 1 { i64::from(value as u8) } else { value };
        Varnode::new(Address::new(self.addr_factory.constant_space.clone(), value), size)
    }

    /// Splits a constant into `len` one-byte constants in memory order; `None` when `v` is not
    /// a constant.
    ///
    /// Port of `splitToBytes(Varnode, int)`.
    pub fn split_to_bytes(&self, v: &Varnode, len: i32) -> Option<Vec<Varnode>> {
        if !self.is_constant(Some(v)) {
            return None;
        }
        let value = v.get_offset();
        let mut split = vec![self.bad_varnode.clone(); len.max(0) as usize];
        for i in 0..len {
            let subv = shr(value, i * 8);
            let index = if self.is_be { len - i - 1 } else { i };
            split[index as usize] = self.create_constant_varnode(subv, 1);
        }
        Some(split)
    }

    /// Port of `createBadVarnode()`.
    pub fn create_bad_varnode(&self) -> Varnode {
        Varnode::new(self.bad_address.clone(), 0)
    }

    /// As [`create_varnode`](Self::create_varnode) from arbitrary-precision values: `None` for
    /// more than 8 bytes or a space id that is not an `int`; a missing space means a constant.
    ///
    /// Port of `createVarnode(BigInteger, BigInteger, int)`.
    pub fn create_varnode_big(&self, big_val: i128, space_val: Option<i128>, size: i32) -> Option<Varnode> {
        if size > 8 {
            return None; // varnodes only support long offsets
        }
        // no space, assume a constant
        let Some(space_val) = space_val else {
            return Some(self.create_constant_varnode(big_val as i64, size));
        };
        // the space id is only an int; a bigger value means a bad space
        let space_id = space_val as i64;
        if i64::from(space_id as i32) != space_id {
            return None;
        }
        Some(self.create_varnode(big_val as i64, space_val as i32, size))
    }

    /// Puts `result` into `out` (flow state is merged by
    /// [`propogate_results`](Self::propogate_results)). A `None` result is a bad value.
    ///
    /// Port of `putValue(Varnode, Varnode, boolean)`.
    pub fn put_value(&mut self, out: Option<&Varnode>, result: Option<Varnode>, must_clear: bool) {
        let Some(out) = out else { return };
        let Some(result) = result else {
            let bad = self.bad_varnode.clone();
            self.put_value(Some(out), Some(bad), false);
            return;
        };

        let is_symbolic_addr = self.is_symbolic_space_id(out.get_space_id());
        if (out.is_address() || is_symbolic_addr) && !self.is_register(Some(out)) {
            if self.debug {
                Msg::info(
                    "VarnodeContext",
                    &format!(
                        "      {} <- {} at {:?}",
                        self.print(Some(out)),
                        self.print(Some(&result)),
                        self.current_address
                    ),
                );
            }

            // put the location on both the lastSet, and all locations set
            self.add_set_varnode_to_last_set_locations(out, self.current_address.clone());

            // Don't put a value into a bad address space; values could be pulled from a different
            // bad address offset.
            if is_symbolic_addr && out.get_space_id() == self.bad_offset_space_id {
                return;
            }
            self.put_memory_value_in_memory(out, Some(&result));
            return;
        }

        // never store an unknown unique into a location
        let mut stored = if result.is_unique() { None } else { Some(result.clone()) };
        if out.is_unique() {
            if must_clear {
                stored = None;
            }
            self.put_unique_value(out, stored.as_ref());
        } else {
            // If storing a bad address, a new register/address relative symbolic space is
            // needed.
            if let Some(value) = &stored {
                if value.get_address() == &self.bad_address {
                    // If the register is worth tracking as a potential address space with
                    // stores/loads of constants to it, create a fake address space for it.
                    if let Some(register) = self.get_register_for_varnode(Some(out)) {
                        if Self::should_track_register(&register) {
                            let current = self.current_address_text();
                            let size = self.current_address.as_ref().map_or(self.pointer_bit_size, |a| a.space().size());
                            let new_reg_space_id =
                                self.get_address_space(&format!("{}-{}", register.name(), current), size);
                            stored = Some(self.create_varnode(0, new_reg_space_id, out.get_size()));
                        }
                    }
                }
                self.add_set_varnode_to_last_set_locations(out, self.current_address.clone());
            }
            self.put_temp_value(out, stored.as_ref());
        }

        if self.debug {
            Msg::info(
                "VarnodeContext",
                &format!(
                    "      {} <- {} at {:?}",
                    self.print(Some(out)),
                    self.print(stored.as_ref()),
                    self.current_address
                ),
            );
        }
        if must_clear && !self.clear_vals.contains(out) {
            self.clear_vals.push(out.clone());
        }
    }

    /// A register or flag not likely to be used as an offset into a space to store/load
    /// constant values should not be tracked symbolically.
    fn should_track_register(register: &Register) -> bool {
        // if the register is small, and not part of a larger register
        !(register.bit_length() <= 8 && register.parent_register().is_none())
    }

    fn current_address_text(&self) -> String {
        match &self.current_address {
            Some(addr) => addr.to_string(),
            None => "null".to_string(),
        }
    }

    /// Whether executable code (an instruction) was read as data.
    ///
    /// Port of `readExecutableCode()`.
    pub fn read_executable_code(&self) -> bool {
        self.hit_dest
    }

    /// Port of `setReadExecutableCode()`.
    pub fn set_read_executable_code(&mut self) {
        self.hit_dest = true;
    }

    /// Port of `clearReadExecutableCode()`.
    pub fn clear_read_executable_code(&mut self) {
        self.hit_dest = false;
    }

    /// Merges the values computed for the current instruction into the flow state.
    ///
    /// `clear_context` clears the computation cache; the propagation could be for flow purposes
    /// while the instruction's effects are kept.
    ///
    /// Port of `propogateResults(boolean)`.
    pub fn propogate_results(&mut self, clear_context: bool) {
        for node in self.clear_vals.clone() {
            let Some(reg) = self.trans.get_register(Some(&node)) else { continue };
            if self.debug {
                Msg::info("VarnodeContext", &format!("      {}<- Clear", reg.name()));
            }
            self.clear_register_value(&reg);
        }

        // merge the temp values into the top of the register values
        let top = self.reg_top;
        let layer = self.arena.values_mut(top);
        for (addr, value) in &self.temp_vals {
            layer.insert(addr.clone(), value.clone());
        }

        if clear_context {
            if !self.keep_temp_unique_values {
                self.temp_unique_vals = RecencyMap::new(None);
            }
            self.temp_vals = ValueMap::default();
            self.clear_vals = Vec::new();
        }
    }

    /// Sets the value of `reg` (held in `node`) to `val` at `address` directly in the flow state.
    ///
    /// Port of `propogateValue(Register, Varnode, Varnode, Address)`.
    pub fn propogate_value(&mut self, reg: &Register, node: &Varnode, val: &Varnode, address: &Address) {
        if self.debug {
            Msg::info("VarnodeContext", &format!("   {}<-{:?} at {:?}", reg.name(), val, self.current_address));
        }

        self.add_set_varnode_to_last_set_locations(node, Some(address.clone()));

        let top = self.reg_top;
        let mut layer = std::mem::take(self.arena.values_mut(top));
        self.put_memory_value(&mut layer, node, Some(val));
        *self.arena.values_mut(top) = layer;

        // set lastSet for any children locations
        for register in reg.child_registers() {
            if register.minimum_byte_size() >= self.language.get_default_space().pointer_size() {
                let child = self.get_register_varnode(&register);
                self.add_set_varnode_to_last_set_locations(&child, Some(address.clone()));
            }
        }
    }

    fn add_set_varnode_to_last_set_locations(&mut self, node: &Varnode, address: Option<Address>) {
        let Some(address) = address else { return };
        match self.last_set.get_mut(node) {
            Some(last) => *last = address.clone(),
            None => {
                self.last_set.insert(node.clone(), address.clone());
            }
        }
        match self.all_last_set.get_mut(node) {
            Some(all) => {
                if all.last() != Some(&address) {
                    all.push(address.clone());
                }
            }
            None => {
                self.all_last_set.insert(node.clone(), vec![address.clone()]);
            }
        }

        // For registers with a parent larger register, record that they were last set at this
        // address as well. Really large overlapping registers don't matter.
        if node.is_register() && node.get_size() <= 8 {
            let Some(register) = self.trans.get_register(Some(node)) else { return };
            let Some(parent) = register.parent_register() else { return };
            if parent.bit_length() <= 64 {
                let parent_node = self.trans.get_varnode(&parent);
                self.add_set_varnode_to_last_set_locations(&parent_node, Some(address));
            }
        }
    }

    /// The location a register was last set. This is transient, so it should only be used while
    /// a particular flow is being processed.
    ///
    /// `bval` is the value to look for to differentiate set locations; `None` if don't care.
    ///
    /// Port of `getLastSetLocation(Register, BigInteger)`.
    pub fn get_last_set_location(&self, reg: &Register, bval: Option<u128>) -> Option<Address> {
        let rvar = self.trans.get_varnode(reg);

        // lastSet is a set of single addresses, and gets overwritten each time the value is set
        if let Some(last) = self.last_set.get(&rvar) {
            return Some(last.clone());
        }

        // allLastSet is all the locations set for a given variable, so that if the value isn't
        // found in the lastSet, it can be quickly found
        let all = self.all_last_set.get(&rvar)?;
        let mut locations = all.clone();
        locations.sort();
        locations.dedup();
        for address in locations {
            let Some(rval) = self.get_register_value_from_to(reg, &SpecialAddress::no_address(), &address)
            else {
                continue;
            };
            if bval.is_none() || rval.unsigned_value() == bval {
                return Some(address);
            }
        }
        None
    }

    /// The location a varnode was last set. This is transient, as
    /// [`get_last_set_location`](Self::get_last_set_location).
    ///
    /// Port of `getLastSetLocation(Varnode, BigInteger)`; the value argument is unused in Java
    /// and is omitted.
    pub fn get_last_set_location_of(&self, rvar: &Varnode) -> Option<Address> {
        self.last_set.get(rvar).cloned()
    }

    /// A varnode at `offset` of the space `space_id`, or `None` when the space is unknown.
    ///
    /// Port of `getVarnode(int, long, int)`.
    pub fn get_varnode(&self, space_id: i32, offset: i64, size: i32) -> Option<Varnode> {
        let space = self.addr_factory.by_id(space_id)?;
        Some(Varnode::new(Address::new(space.clone(), offset), size))
    }

    /// The constant value of `vnode`, or the value `evaluator` assumes for it.
    ///
    /// Port of `getConstant(Varnode, ContextEvaluator)`.
    pub fn get_constant(
        &mut self,
        vnode: Option<&Varnode>,
        evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<i64> {
        let vnode = vnode?;
        if self.is_constant(Some(vnode)) {
            return Some(vnode.get_offset());
        }
        let ev = evaluator?;
        // is there an assumed value that should be returned for any unknown value?
        let instr = self.current_instruction_for_evaluator()?;
        ev.unknown_value(self, &*instr, vnode)
    }

    /// A varnode `size` bytes at the offset `offset` into the symbolic space whose id is the
    /// offset of the `space` varnode.
    ///
    /// Port of `getVarnode(Varnode, Varnode, int, ContextEvaluator)`.
    pub fn get_varnode_in_space(
        &mut self,
        space: Option<&Varnode>,
        offset: Option<&Varnode>,
        size: i32,
        evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let offset = offset?;
        let space = space?;
        let mut space_id = offset.get_space_id();
        let mut valbase: i64;
        if self.is_register(Some(offset)) {
            let reg = self.trans.get_register(Some(offset))?;
            space_id = self.get_address_space(reg.name(), reg.bit_length());
            valbase = 0;
        } else if offset.is_constant() || self.is_suspect_constant(Some(offset)) {
            // A suspect constant is handled as a normal constant but keeps its suspicious space
            // instead of falling into symbolic.
            valbase = offset.get_offset();
            space_id = space.get_offset() as i32;
        } else if OffsetAddressFactory::is_symbol_space(space_id) {
            let ev = evaluator?;
            // is there an assumed value that should be returned for any unknown value?
            let instr = self.current_instruction_for_evaluator();
            let assumed = match instr {
                Some(instr) => ev.unknown_value(self, &*instr, offset),
                None => None,
            };
            valbase = offset.get_offset();
            if let Some(assumed) = assumed {
                space_id = space.get_offset() as i32;
                valbase = valbase.wrapping_add(assumed);
            }
        } else {
            return None;
        }
        self.get_varnode(space_id, valbase, size)
    }

    /// The state stack and depth to read a register from for the instruction at `to_addr`: the
    /// recorded state if there is one, else the current state.
    fn register_state_for(&self, to_addr: &Address) -> LayerId {
        self.addr_start_state.get(to_addr).copied().unwrap_or(self.reg_top)
    }

    /// The value (value, space, size) of a register at the start of the last execution flow
    /// taken for the instruction at `to_addr`; `from_addr` is not used (future use to retrieve
    /// multiple flows).
    ///
    /// Port of `getRegisterVarnodeValue(Register, Address, Address, boolean)`.
    pub fn get_register_varnode_value_at(
        &self,
        reg: &Register,
        _from_addr: &Address,
        to_addr: &Address,
        signed: bool,
    ) -> Option<Varnode> {
        let rvnode = self.trans.get_varnode(reg);
        let state = self.register_state_for(to_addr);
        let value = self.value_in_stack(state, &rvnode, signed)?;
        let size_needed = reg.bit_length() / 8;
        // lucky, got location and full size looking for
        (value.get_size() == size_needed || value.get_size() == 0).then_some(value)
    }

    /// The value (value, space, size) of a register at the end of the last execution flow taken
    /// for the instruction at `to_addr`.
    ///
    /// Port of `getEndRegisterVarnodeValue(Register, Address, Address, boolean)`.
    ///
    /// # Panics
    /// Panics if the context was not constructed with `record_start_end_state` (Java throws
    /// `UnsupportedOperationException`).
    pub fn get_end_register_varnode_value(
        &self,
        reg: &Register,
        _from_addr: &Address,
        to_addr: &Address,
        signed: bool,
    ) -> Option<Varnode> {
        assert!(self.record_start_end_state, "Must construct class with recordStartEndState == true");
        let rvnode = self.trans.get_varnode(reg);
        let state = *self.addr_end_state.get(to_addr)?;
        let value = self.value_in_stack(state, &rvnode, signed)?;
        let size_needed = reg.bit_length() / 8;
        (value.get_size() == size_needed || value.get_size() == 0).then_some(value)
    }

    /// Port of `print(Varnode)`.
    fn print(&self, rvnode: Option<&Varnode>) -> String {
        let Some(rvnode) = rvnode else { return "<null>".to_string() };
        if rvnode.is_register() {
            return match self.trans.get_register(Some(rvnode)) {
                Some(reg) => reg.name().to_string(),
                None => format!("<bad reg {}>", rvnode.get_offset()),
            };
        }
        format!("{:?}", rvnode)
    }

    /// The current value of the register at an address (the current value when start/end state
    /// is not recorded).
    ///
    /// Port of `getRegisterValue(Register, Address)`.
    pub fn get_register_value_at(&self, reg: &Register, to_addr: &Address) -> Option<RegisterValue> {
        self.get_register_value_from_to(reg, &SpecialAddress::no_address(), to_addr)
    }

    /// The value of a register that was set coming from `from_addr` to `to_addr`.
    ///
    /// Port of `getRegisterValue(Register, Address, Address)`.
    pub fn get_register_value_from_to(
        &self,
        reg: &Register,
        from_addr: &Address,
        to_addr: &Address,
    ) -> Option<RegisterValue> {
        let rvnode = self.get_register_varnode_value_at(reg, from_addr, to_addr, false)?;
        let space_id = rvnode.get_space_id();

        // check normal constants and suspect constants
        if !is_constant_space_id(space_id) && space_id != self.suspect_offset_space_id {
            return None;
        }
        Some(RegisterValue::with_value(reg.clone(), rvnode.get_offset() as u128))
    }

    /// The address ranges that have a value for `reg` in the program's context, if the context
    /// was given.
    ///
    /// Port of `getRegisterValueAddressRanges(Register)`.
    pub fn get_register_value_address_ranges(&self, reg: &Register) -> Option<Box<dyn AddressRangeIterator>> {
        self.program_context.as_ref().map(|context| context.get_register_value_address_ranges(reg))
    }

    /// Whether the program's context gives `reg` the value `bval` over all of `set`.
    ///
    /// Port of `hasValueOverRange(Register, BigInteger, AddressSet)`.
    pub fn has_value_over_range(&self, reg: &Register, bval: i128, set: &dyn AddressSetView) -> bool {
        self.program_context.as_ref().is_some_and(|context| context.has_value_over_range(reg, bval, set))
    }

    // ------------------------------------------------------------------ arithmetic

    /// Copies the varnode with as little manipulation as possible; partial state is kept intact
    /// if a real value isn't required.
    ///
    /// `must_clear_all` means must clear if the value is not unique.
    ///
    /// Port of `copy(Varnode, Varnode, boolean, ContextEvaluator)`.
    pub fn copy(
        &mut self,
        out: &Varnode,
        in_vn: &Varnode,
        must_clear_all: bool,
        evaluator: Option<&mut dyn ContextEvaluator>,
    ) {
        // if just a copy of itself, do nothing
        if out == in_vn {
            return;
        }
        let mut val1 = self.get_varnode_value(Some(in_vn), evaluator);
        // if truncating a constant get a new constant of the proper size
        if let Some(value) = &val1 {
            if in_vn.get_size() > out.get_size() && self.is_constant(Some(value)) {
                val1 = Some(self.create_varnode(value.get_offset(), value.get_space_id(), out.get_size()));
            }
        }

        if !in_vn.is_register() || !out.is_register() {
            // normal case easy get value, put value
            self.put_value(Some(out), val1, must_clear_all);
            return;
        }
        if must_clear_all && !self.clear_vals.contains(out) {
            self.clear_vals.push(out.clone());
        }
        self.put_value(Some(out), val1, must_clear_all);
    }

    /// Adds two varnodes together to get a new value: a constant, an offset into a (possibly
    /// new) symbolic space, or `None`.
    ///
    /// Port of `add(Varnode, Varnode, ContextEvaluator)`.
    pub fn add(
        &mut self,
        val1: Option<&Varnode>,
        val2: Option<&Varnode>,
        mut evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let (mut val1, mut val2) = (val1?.clone(), val2?.clone());
        // try to make the constant value the addend
        if self.is_constant(Some(&val1)) || val1.is_address() {
            std::mem::swap(&mut val1, &mut val2);
        }
        let mut space_id = val1.get_space_id();
        let mut valbase: i64 = 0;
        if self.is_register(Some(&val1)) && val1 == val2 {
            // both are registers: adding a register and a register will fail below
        } else if self.is_register(Some(&val1)) {
            let reg = self.trans.get_register(Some(&val1))?;
            space_id = self.get_address_space(reg.name(), reg.bit_length());
            valbase = 0;
            // check if the evaluator wants to override unknown
            let instr = self.current_instruction_for_evaluator();
            if let (Some(ev), Some(instr)) = (evaluator.as_deref_mut(), instr) {
                if let Some(uval) = ev.unknown_value(self, &*instr, &val1) {
                    // the 2nd value could be a constant, or a register, which would create an
                    // offset from the register
                    valbase = uval;
                    space_id = val2.get_space_id();
                }
            }
        } else if val1.get_address() == &self.bad_address {
            // use the bad address offset space, allows offsets to unknown things to continue
            space_id = self.bad_offset_space_id;
            valbase = 0;
            let instr = self.current_instruction_for_evaluator();
            if let (Some(ev), Some(instr)) = (evaluator.as_deref_mut(), instr) {
                if let Some(uval) = ev.unknown_value(self, &*instr, &val1) {
                    valbase = uval;
                    space_id = val2.get_space_id();
                }
            }
        } else if self.is_constant(Some(&val1)) {
            valbase = val1.get_offset();
            if !self.is_suspect_constant(Some(&val1)) {
                space_id = val2.get_space_id();
            }
        } else if self.is_symbolic_space_id(space_id) {
            let instr = self.current_instruction_for_evaluator();
            valbase = val1.get_offset();
            if let (Some(ev), Some(instr)) = (evaluator.as_deref_mut(), instr) {
                if let Some(uval) = ev.unknown_value(self, &*instr, &val1) {
                    if val2.is_register() {
                        let space_name = self.addr_factory.by_id(space_id).map(|s| s.name().to_string());
                        let reg2 = self.trans.get_register(Some(&val2));
                        if let (Some(space_name), Some(reg2)) = (space_name, reg2) {
                            if space_name == reg2.name() || space_name.starts_with(&format!("{}-", reg2.name())) {
                                // Since this is essentially a multiply by two, and it is the
                                // same register, just multiply the current offset by 2, since
                                // the base register isn't known anyway...
                                valbase = valbase.wrapping_add(uval.wrapping_mul(2));
                                return Some(self.create_constant_varnode(valbase, val1.get_size()));
                            }
                        }
                    }
                    let base = self.create_constant_varnode(uval, val1.get_size());
                    return self.add(Some(&base), Some(&val2), evaluator);
                }
            }
        } else {
            return None;
        }

        // create a new varnode with the correct space and offset; a bad space gives a new
        // BAD_ADDRESS
        let val2_const = self.get_constant(Some(&val2), None)?;
        let result = valbase.wrapping_add(val2_const) & size_mask(val1.get_size());
        Some(self.create_varnode(result, space_id, val1.get_size()))
    }

    /// Bitwise and of two varnodes.
    ///
    /// Port of `and(Varnode, Varnode, ContextEvaluator)`.
    pub fn and(
        &mut self,
        val1: Option<&Varnode>,
        val2: Option<&Varnode>,
        _evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let (mut val1, mut val2) = (val1?.clone(), val2?.clone());
        if val1 == val2 {
            return Some(val1);
        }
        if self.is_constant(Some(&val1)) || val1.is_address() {
            std::mem::swap(&mut val1, &mut val2);
        }
        let mut space_id = val1.get_space_id();
        let valbase: i64;
        if self.is_register(Some(&val1)) {
            let reg = self.trans.get_register(Some(&val1))?;
            space_id = self.get_address_space(reg.name(), reg.bit_length());
            valbase = 0;
        } else if val1.is_constant() {
            valbase = val1.get_offset();
            if !self.is_suspect_constant(Some(&val1)) {
                space_id = val2.get_space_id();
            }
        } else if self.is_symbolic_space_id(space_id) {
            valbase = val1.get_offset();
            if val2.is_constant() {
                let val2_const = self.get_constant(Some(&val2), None)?;
                // check if the value could be an alignment mask from an unknown register
                if ((val2_const >> 1) << 1) != val2_const && ((val2_const >> 2) << 2) != val2_const {
                    return None;
                }
            }
        } else if self.is_external_space(space_id) {
            return Some(val1); // can't mess with an external address
        } else {
            return None;
        }
        let val2_const = self.get_constant(Some(&val2), None)?;
        let result = (valbase & val2_const) & size_mask(val1.get_size());
        Some(self.create_varnode(result, space_id, val1.get_size()))
    }

    /// Bitwise or of two varnodes.
    ///
    /// Port of `or(Varnode, Varnode, ContextEvaluator)`.
    pub fn or(
        &mut self,
        val1: Option<&Varnode>,
        val2: Option<&Varnode>,
        evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let (mut val1, mut val2) = (val1?.clone(), val2?.clone());
        if val1 == val2 {
            return Some(val1);
        }
        if self.is_constant(Some(&val1)) || val1.is_address() {
            std::mem::swap(&mut val1, &mut val2);
        }
        let mut space_id = val1.get_space_id();
        let val2_const = self.get_constant(Some(&val2), None)?;
        // got a constant from val2, (value | 0) == value, so just return value
        if val2_const == 0 {
            if !self.is_suspect_constant(Some(&val2)) {
                return Some(val1);
            }
            space_id = val2.get_space_id();
        }
        let val1_const = self.get_constant(Some(&val1), evaluator)?;
        Some(self.create_varnode(val1_const | val2_const, space_id, val1.get_size()))
    }

    /// Left shift of a constant (or assumed value) by a constant.
    ///
    /// Port of `left(Varnode, Varnode, ContextEvaluator)`.
    pub fn left(
        &mut self,
        val1: Option<&Varnode>,
        val2: Option<&Varnode>,
        mut evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let (val1, val2) = (val1?, val2?);
        let val1_const = self.get_constant(Some(val1), reborrow(&mut evaluator))?;
        let val2_const = self.get_constant(Some(val2), evaluator)?;
        let result = shl(val1_const, val2_const as i32) & size_mask(val1.get_size());
        Some(self.create_varnode(result, val1.get_space_id(), val1.get_size()))
    }

    /// The id of the address space called `name`, created as a symbolic space of at least
    /// pointer size if it does not exist. The bad space's id when no spaces are left.
    ///
    /// Port of `getAddressSpace(String, int)`.
    pub fn get_address_space(&mut self, name: &str, bit_size: i32) -> i32 {
        let space = match self.addr_factory.by_name(name) {
            Some(space) => Some(space.clone()),
            None => {
                // Don't allow symbolic spaces smaller than a pointer so the offset value can
                // hold a pointer.
                let space_bit_size = bit_size.max(self.pointer_bit_size);
                self.addr_factory.create_new_offset_space(name, space_bit_size)
            }
        };
        match space {
            Some(space) => space.space_id(),
            None => {
                if !self.hit_max_address_spaces {
                    Msg::error(
                        "VarnodeContext",
                        &format!(
                            "VarnodeContext: out of address spaces at @{} for: {}",
                            self.current_address_text(),
                            name
                        ),
                    );
                    self.hit_max_address_spaces = true;
                }
                self.bad_space_id_value
            }
        }
    }

    /// Subtracts two varnodes to get a new value: a constant or an offset into a (possibly new)
    /// symbolic space.
    ///
    /// Port of `subtract(Varnode, Varnode, ContextEvaluator)`.
    pub fn subtract(
        &mut self,
        val1: Option<&Varnode>,
        val2: Option<&Varnode>,
        mut evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let (val1, val2) = (val1?, val2?);

        // degenerate case, don't need to know the value
        if val1 == val2 {
            if self.is_bad_address(Some(val1)) {
                return Some(val1.clone());
            }
            let size = if val1.get_size() > 0 { val1.get_size() } else { 1 }; // turning into constant, make sure it has a size
            return Some(self.create_constant_varnode(0, size));
        }
        let mut space_id = val1.get_space_id();
        let valbase: i64;
        if self.is_constant(Some(val1)) {
            valbase = val1.get_offset();
            if !self.is_suspect_constant(Some(val1)) {
                space_id = val2.get_space_id();
            }
        } else if self.is_register(Some(val1)) {
            let reg = self.trans.get_register(Some(val1))?;
            space_id = self.get_address_space(reg.name(), reg.bit_length());
            valbase = 0;
        } else if self.is_symbolic_space_id(space_id) {
            let instr = self.current_instruction_for_evaluator();
            valbase = val1.get_offset();
            if let (Some(ev), Some(instr)) = (evaluator.as_deref_mut(), instr) {
                if let Some(uval) = ev.unknown_value(self, &*instr, val1) {
                    let base = self.create_constant_varnode(uval, val1.get_size());
                    return self.add(Some(&base), Some(val2), evaluator);
                }
            }
        } else {
            return None;
        }
        let val2_const = self.get_constant(Some(val2), None)?;
        let result = valbase.wrapping_sub(val2_const) & size_mask(val1.get_size());
        Some(self.create_varnode(result, space_id, val1.get_size()))
    }

    /// Extends a constant value (or a register) to the size of `out`, zero or sign extending.
    ///
    /// `in_vn[0]` is the varnode being extended. Port of
    /// `extendValue(Varnode, Varnode[], boolean, ContextEvaluator)`.
    pub fn extend_value(
        &mut self,
        out: &Varnode,
        in_vn: &[Varnode],
        sign_extend: bool,
        evaluator: Option<&mut dyn ContextEvaluator>,
    ) -> Option<Varnode> {
        let mut vnode_val = self.get_varnode_value_signed(in_vn.first(), sign_extend, evaluator)?;

        if self.is_constant(Some(&vnode_val)) && in_vn[0].get_size() < out.get_size() {
            if vnode_val.get_size() <= 8 {
                // (Java's Scalar rejects a nonzero value in zero bits)
                let bits = 8 * vnode_val.get_size();
                if bits == 0 && vnode_val.get_offset() != 0 {
                    return None;
                }
                let scalar = Scalar::new_with_signedness(bits as u8, vnode_val.get_offset(), sign_extend);
                vnode_val = self.create_varnode(scalar.get_value(), vnode_val.get_space_id(), out.get_size());
            } else {
                // too big anyway, already extended as far as it will go
                vnode_val = self.create_varnode(vnode_val.get_offset(), vnode_val.get_space_id(), out.get_size());
            }
        } else if vnode_val.is_register() && vnode_val.get_size() < out.get_size() {
            let reg = self.get_register_for_varnode(Some(&vnode_val))?;
            let space_id = self.get_address_space(reg.name(), reg.bit_length());
            vnode_val = self.create_varnode(0, space_id, out.get_size());
        }
        Some(vnode_val)
    }

    /// Clears a register: its value becomes an offset into a new symbolic space started at the
    /// current address.
    fn clear_register_value(&mut self, reg: &Register) {
        // start a new register space
        let space_name = format!("{}-{}", reg.name(), self.current_address_text());
        let space_id = self.get_address_space(&space_name, reg.bit_length());

        let register_varnode = self.get_register_varnode(reg);
        let value = self.create_varnode(0, space_id, register_varnode.get_size());
        self.put_memory_value_in_registers(&register_varnode, &value);
    }

    fn put_memory_value_in_registers(&mut self, out: &Varnode, value: &Varnode) {
        let top = self.reg_top;
        let mut layer = std::mem::take(self.arena.values_mut(top));
        self.put_memory_value(&mut layer, out, Some(value));
        *self.arena.values_mut(top) = layer;
    }

    /// The value of the register as a varnode (the register itself if unknown).
    ///
    /// Port of `getRegisterVarnodeValue(Register)`.
    pub fn get_register_varnode_value(&self, register: &Register) -> Option<Varnode> {
        let reg_vnode = self.trans.get_varnode(register);
        self.register_varnode_value(&reg_vnode, false)
    }

    /// The varnode that maps to the register.
    ///
    /// Port of `getRegisterVarnode(Register)`.
    pub fn get_register_varnode(&self, register: &Register) -> Varnode {
        self.trans.get_varnode(register)
    }

    /// The register at a varnode.
    ///
    /// Port of `getRegister(Varnode)`.
    pub fn get_register_for_varnode(&self, vnode: Option<&Varnode>) -> Option<RegisterRef> {
        self.trans.get_register(vnode)
    }

    // ------------------------------------------------------------------ classification

    /// Whether the varnode is in a symbolic (register/unknown-relative) space.
    ///
    /// Port of `isSymbol(Varnode)`.
    pub fn is_symbol(&self, varnode: Option<&Varnode>) -> bool {
        varnode.is_some_and(|v| self.is_symbolic_space(v.get_address().space()))
    }

    /// Whether the varnode is a register.
    ///
    /// Port of `isRegister(Varnode)`.
    pub fn is_register(&self, varnode: Option<&Varnode>) -> bool {
        varnode.is_some_and(|v| v.is_register() || self.trans.get_register(Some(v)).is_some())
    }

    /// Whether this is a constant, or a suspect constant.
    ///
    /// Port of `isConstant(Varnode)`.
    pub fn is_constant(&self, varnode: Option<&Varnode>) -> bool {
        match varnode {
            None => false,
            Some(v) => v.is_constant() || self.is_suspect_constant(Some(v)),
        }
    }

    /// Whether this is a bad address, or an offset from one.
    ///
    /// Port of `isBadAddress(Varnode)`.
    pub fn is_bad_address(&self, v: Option<&Varnode>) -> bool {
        v.is_some_and(|v| v.get_address() == &self.bad_address || v.get_space_id() == self.bad_offset_space_id)
    }

    /// Whether this is a suspect constant: it acts like a constant, but lives in a suspicious
    /// space and should not be trusted in certain cases.
    ///
    /// Port of `isSuspectConstant(Varnode)`.
    pub fn is_suspect_constant(&self, varnode: Option<&Varnode>) -> bool {
        varnode.is_some_and(|v| v.get_space_id() == self.suspect_offset_space_id)
    }

    /// Whether the varnode is in the symbolic stack space.
    ///
    /// Port of `isStackSymbolicSpace(Varnode)`.
    pub fn is_stack_symbolic_space(&self, varnode: Option<&Varnode>) -> bool {
        let Some(varnode) = varnode else { return false };
        // symbolic spaces are off of a register, find the space
        match self.addr_factory.by_id(varnode.get_space_id()) {
            Some(space) => self.is_stack_space_name(space.name()),
            None => false,
        }
    }

    /// Whether `space_name` is associated with the stack.
    ///
    /// Port of `isStackSpaceName(String)`.
    pub fn is_stack_space_name(&self, space_name: &str) -> bool {
        self.valid_symbolic_stack_names.contains(space_name)
    }

    /// Whether the space is a symbolic space: one named after a register/unknown value, with an
    /// offset into it.
    ///
    /// Port of `isSymbolicSpace(AddressSpace)`.
    pub fn is_symbolic_space(&self, space: &AddressSpace) -> bool {
        self.is_symbolic_space_id(space.space_id())
    }

    /// As [`is_symbolic_space`](Self::is_symbolic_space), by space id.
    ///
    /// Port of `isSymbolicSpace(int)`.
    pub fn is_symbolic_space_id(&self, space_id: i32) -> bool {
        OffsetAddressFactory::is_symbol_space(space_id)
    }

    /// Whether the space id is an external space: single locations with no size normally
    /// associated with a location in another program.
    ///
    /// Port of `isExternalSpace(int)`.
    pub fn is_external_space(&self, space_id: i32) -> bool {
        (space_id & ID_TYPE_MASK) == AddressSpaceType::External as i32
    }

    // ------------------------------------------------------------------ fork/restore

    /// Saves the current memory state (a fork of execution flow). `save_temp_uniques` keeps the
    /// temp unique values for the restored path (internal branching); unique values do not
    /// otherwise survive a branch.
    ///
    /// Port of `pushMemState(boolean)`.
    pub fn push_mem_state(&mut self, save_temp_uniques: bool) {
        self.reg_traces.push(self.reg_top);
        self.reg_top = self.arena.push(Some(self.reg_top));

        // if pushing state for internal branching, the unique state must be saved for the
        // restored path
        let saved = if save_temp_uniques {
            self.temp_unique_vals.clone()
        } else {
            RecencyMap::new(Some(self.max_unique_bytes))
        };
        self.unique_traces.push(saved);

        let mem_trace = self.arena.push(Some(self.memory_top));
        self.mem_traces.push(mem_trace);
        self.memory_top = self.arena.push(Some(self.memory_top));

        self.last_set_saves.push(self.last_set.clone());
    }

    /// Restores the memory state saved by the last [`push_mem_state`](Self::push_mem_state).
    ///
    /// Port of `popMemState()`.
    ///
    /// # Panics
    /// Panics with no state to restore (Java throws `EmptyStackException`).
    pub fn pop_mem_state(&mut self) {
        self.reg_top = self.reg_traces.pop().expect("popMemState without a pushMemState");
        self.memory_top = self.mem_traces.pop().expect("popMemState without a pushMemState");

        // restore the old temp values that were saved
        self.temp_unique_vals = self.unique_traces.pop().expect("popMemState without a pushMemState");

        self.last_set = self.last_set_saves.pop().expect("popMemState without a pushMemState");

        self.temp_vals = ValueMap::default();
        self.clear_vals = Vec::new();
    }
}

impl ProcessorContextView for VarnodeContext {
    /// Not applicable.
    fn get_base_context_register(&self) -> Option<RegisterRef> {
        None
    }

    fn get_registers(&self) -> Vec<RegisterRef> {
        self.trans.get_registers()
    }

    fn get_register(&self, name: &str) -> Option<RegisterRef> {
        self.trans.get_register_by_name(name)
    }

    fn get_value(&self, register: &Register, signed: bool) -> Option<i128> {
        let reg_vnode = self.trans.get_varnode(register);
        let value = self.register_varnode_value(&reg_vnode, signed)?;
        self.is_constant(Some(&value)).then(|| i128::from(value.get_offset()))
    }

    fn get_register_value(&self, register: &Register) -> Option<RegisterValue> {
        let reg_vnode = self.trans.get_varnode(register);
        let value = self.register_varnode_value(&reg_vnode, false)?;
        self.is_constant(Some(&value))
            .then(|| RegisterValue::with_value(register.clone(), value.get_offset() as u128))
    }

    fn has_value(&self, register: &Register) -> bool {
        self.get_register_varnode_value(register).is_some()
    }
}

impl ProcessorContext for VarnodeContext {
    fn set_value(&mut self, register: &Register, value: i128) -> Result<(), ContextChangeException> {
        let reg_vnode = self.trans.get_varnode(register);
        let constant = self.create_constant_varnode(value as i64, reg_vnode.get_size());
        self.put_value(Some(&reg_vnode), Some(constant), false);
        self.propogate_results(false);
        Ok(())
    }

    fn set_register_value(&mut self, value: RegisterValue) -> Result<(), ContextChangeException> {
        let register = value.register();
        let unsigned = value.unsigned_value_ignore_mask();
        ProcessorContext::set_value(self, &register, unsigned as i128)
    }

    fn clear_register(&mut self, register: &Register) -> Result<(), ContextChangeException> {
        self.clear_register_value(register);
        Ok(())
    }
}

/// A [`Program`] that is nothing but a handle: `ParameterPieces.getVariableStorage` takes one
/// but never asks it anything.
struct NoProgram;

impl crate::framework::model::DomainObject for NoProgram {}

impl Program for NoProgram {
    fn get_name(&self) -> String {
        String::new()
    }

    fn get_language_id(&self) -> String {
        String::new()
    }
}

#[cfg(test)]
pub(crate) mod tests;
