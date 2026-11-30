//! Following a program's code flow, forward from or backward to a set of addresses.

use crate::program::database::code::listing_store::DefinedData;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::{FlowView, Instr, ProgramHandles};
use crate::program::model::symbol::{RefType, Reference, SymbolType};
use crate::util::task::TaskMonitor;

/// A code unit met while following flow: an instruction, or data (defined, or one undefined
/// byte of memory).
#[derive(Clone)]
enum Unit {
    Instruction(Instr),
    Data { min: Address, max: Address, defined: Option<DefinedData> },
}

impl Unit {
    fn min(&self) -> &Address {
        match self {
            Unit::Instruction(i) => &i.min,
            Unit::Data { min, .. } => min,
        }
    }

    fn max(&self) -> &Address {
        match self {
            Unit::Instruction(i) => &i.max,
            Unit::Data { max, .. } => max,
        }
    }

    fn is_pointer(&self) -> bool {
        matches!(self, Unit::Data { defined: Some(d), .. } if d.is_pointer())
    }
}

/// Follows the flow of a program from (or to) a set of addresses, optionally not following some
/// flow types.
///
/// Port of `ghidra.program.model.block.FollowFlow`. The flow types that can be excluded are the
/// calls (computed, conditional, unconditional), the jumps (computed, conditional,
/// unconditional) and [`RefType::Indirection`] (pointers); any other type in `do_not_follow`
/// is ignored, as in Java.
///
/// Not ported: the next-function-symbol cache Java keeps to avoid a symbol lookup per
/// fall-through when not following into functions (each is looked up directly; the result is the
/// same).
pub struct FollowFlow {
    handles: ProgramHandles,
    initial_addresses: AddressSet,
    follow_computed_call: bool,
    follow_conditional_call: bool,
    follow_unconditional_call: bool,
    follow_computed_jump: bool,
    follow_conditional_jump: bool,
    follow_unconditional_jump: bool,
    follow_pointers: bool,
    follow_into_function: bool,
    include_data: bool,
    /// Flow is restricted to the address space of this address, if set.
    restricted_space: Option<Address>,
}

impl FollowFlow {
    /// Flow from/to `addresses` in `program`, following every flow type not in `do_not_follow`
    /// (empty follows all), into functions, and including un-disassembled data. Port of
    /// `FollowFlow(Program, AddressSetView, FlowType[])`.
    pub fn new(program: &ProgramDB, addresses: AddressSet, do_not_follow: &[RefType]) -> Self {
        let mut flow = FollowFlow {
            handles: ProgramHandles::of(program),
            initial_addresses: addresses,
            follow_computed_call: true,
            follow_conditional_call: true,
            follow_unconditional_call: true,
            follow_computed_jump: true,
            follow_conditional_jump: true,
            follow_unconditional_jump: true,
            follow_pointers: true,
            follow_into_function: true,
            include_data: true,
            restricted_space: None,
        };
        for flow_type in do_not_follow {
            match flow_type {
                RefType::ComputedCall => flow.follow_computed_call = false,
                RefType::ConditionalCall => flow.follow_conditional_call = false,
                RefType::UnconditionalCall => flow.follow_unconditional_call = false,
                RefType::ComputedJump => flow.follow_computed_jump = false,
                RefType::ConditionalJump => flow.follow_conditional_jump = false,
                RefType::UnconditionalJump => flow.follow_unconditional_jump = false,
                RefType::Indirection => flow.follow_pointers = false,
                _ => {}
            }
        }
        flow
    }

    /// Flow from/to the single `address`. Port of `FollowFlow(Program, Address, FlowType[],
    /// boolean, boolean, boolean)`; `restrict_single_address_space` limits the flow to
    /// `address`'s address space.
    pub fn for_address(
        program: &ProgramDB,
        address: &Address,
        do_not_follow: &[RefType],
        follow_into_functions: bool,
        include_data: bool,
        restrict_single_address_space: bool,
    ) -> Self {
        let set = AddressSet::from_start_end(address.clone(), address.clone());
        let mut flow = Self::new(program, set, do_not_follow)
            .follow_into_functions(follow_into_functions)
            .include_data(include_data);
        if restrict_single_address_space {
            flow.restricted_space = Some(address.clone());
        }
        flow
    }

    /// Whether flows into (or back from) defined functions are followed. Port of the
    /// `followIntoFunctions` constructor argument.
    pub fn follow_into_functions(mut self, follow: bool) -> Self {
        self.follow_into_function = follow;
        self
    }

    /// Whether instruction flows into un-disassembled data are included. Port of the
    /// `includeData` constructor argument.
    pub fn include_data(mut self, include: bool) -> Self {
        self.include_data = include;
        self
    }

    /// The addresses flowed to from the initial addresses. Port of `getFlowAddressSet`; empty if
    /// cancelled.
    pub fn flow_address_set(&self, monitor: &dyn TaskMonitor) -> AddressSet {
        self.address_flow(monitor, true)
    }

    /// The addresses that flow to the initial addresses. Port of `getFlowToAddressSet`; empty if
    /// cancelled.
    pub fn flow_to_address_set(&self, monitor: &dyn TaskMonitor) -> AddressSet {
        self.address_flow(monitor, false)
    }

    fn address_flow(&self, monitor: &dyn TaskMonitor, forward: bool) -> AddressSet {
        if self.initial_addresses.is_empty() {
            return AddressSet::new();
        }
        let view = self.handles.lock();
        let walk = Walk { flow: self, view: &view, monitor };
        let mut flow_set = AddressSet::new();
        let mut covered = AddressSet::new();

        // every instruction and defined data starting in the set (undefined data contributes
        // nothing, so is not visited)
        let mut units: Vec<Unit> = Vec::new();
        for range in self.initial_addresses.to_list() {
            let (lo, hi) = (range.min_address(), range.max_address());
            units.extend(view.listing.instructions_in(lo, hi).map(|id| Unit::Instruction(view.instr(id))));
            units.extend(view.listing.defined_data_in(lo, hi).map(|d| walk.data_unit(d)));
        }
        units.sort_by(|a, b| a.min().cmp(b.min()));
        for unit in units {
            if monitor.is_cancelled() {
                break;
            }
            covered.add_range(unit.min(), unit.max());
            match &unit {
                Unit::Instruction(instr) => {
                    if forward {
                        walk.follow_code(&mut flow_set, Unit::Instruction(instr.clone()), None);
                    } else {
                        walk.follow_code_back(&mut flow_set, Unit::Instruction(instr.clone()), None);
                    }
                }
                Unit::Data { max, .. } => {
                    // isolate each primitive within the initial addresses
                    for range in self.initial_addresses.intersect_range(unit.min(), max).to_list() {
                        for addr in range.addresses() {
                            if monitor.is_cancelled() {
                                break;
                            }
                            if flow_set.contains(&addr) {
                                continue;
                            }
                            if forward {
                                walk.follow_code(&mut flow_set, unit.clone(), Some(&addr));
                            } else {
                                walk.follow_code_back(&mut flow_set, unit.clone(), Some(&addr));
                            }
                        }
                    }
                }
            }
        }

        // data the units above did not start in the set: the rest of the set that lies in defined data
        let rest = self.initial_addresses.subtract(&covered);
        for range in rest.to_list() {
            let mut data: Vec<DefinedData> = view.listing.defined_data_containing(range.min_address()).cloned().into_iter().collect();
            data.extend(view.listing.defined_data_in(range.min_address(), range.max_address()).cloned());
            for d in data {
                let unit = walk.data_unit(&d);
                for r in rest.intersect_range(range.min_address(), range.max_address()).intersect_range(unit.min(), unit.max()).to_list() {
                    for addr in r.addresses() {
                        if monitor.is_cancelled() {
                            break;
                        }
                        if flow_set.contains(&addr) {
                            continue;
                        }
                        if forward {
                            walk.follow_code(&mut flow_set, unit.clone(), Some(&addr));
                        } else {
                            walk.follow_code_back(&mut flow_set, unit.clone(), Some(&addr));
                        }
                    }
                }
            }
        }

        if monitor.is_cancelled() {
            return AddressSet::new(); // no partial result
        }
        flow_set
    }
}

/// One flow query: the options, the locked stores and the monitor.
struct Walk<'a> {
    flow: &'a FollowFlow,
    view: &'a FlowView<'a>,
    monitor: &'a dyn TaskMonitor,
}

impl Walk<'_> {
    fn data_unit(&self, data: &DefinedData) -> Unit {
        Unit::Data { min: data.address().clone(), max: data.max_address(), defined: Some(data.clone()) }
    }

    /// `Listing.getCodeUnitContaining`.
    fn unit_containing(&self, addr: &Address) -> Option<Unit> {
        if let Some(i) = self.view.instruction_containing(addr) {
            return Some(Unit::Instruction(i));
        }
        if let Some(d) = self.view.data_containing(addr) {
            return Some(self.data_unit(d));
        }
        self.view.memory_contains(addr).then(|| Unit::Data { min: addr.clone(), max: addr.clone(), defined: None })
    }

    /// `Listing.getCodeUnitAt`.
    fn unit_at(&self, addr: &Address) -> Option<Unit> {
        if let Some(i) = self.view.instruction_at(addr) {
            return Some(Unit::Instruction(i));
        }
        if let Some(d) = self.view.data_at(addr) {
            return Some(self.data_unit(d));
        }
        self.view.memory_contains(addr).then(|| Unit::Data { min: addr.clone(), max: addr.clone(), defined: None })
    }

    fn in_space(&self, addr: &Address) -> bool {
        self.flow.restricted_space.as_ref().is_none_or(|s| s.same_address_space(addr))
    }

    fn is_function_at(&self, addr: &Address) -> bool {
        matches!(
            self.view.symbols.stored_primary_symbol(addr),
            Ok(Some(symbol)) if symbol.get_symbol_type() == SymbolType::Function
        )
    }

    /// `shouldFollowFlow`.
    fn should_follow(&self, flow_type: RefType) -> bool {
        let f = self.flow;
        match flow_type {
            RefType::ComputedCall => f.follow_computed_call,
            RefType::ComputedJump => f.follow_computed_jump,
            RefType::ConditionalJump => f.follow_conditional_jump,
            RefType::UnconditionalJump => f.follow_unconditional_jump,
            RefType::ConditionalCall => f.follow_conditional_call,
            RefType::UnconditionalCall => f.follow_unconditional_call,
            RefType::Indirection => f.follow_pointers,
            _ => true,
        }
    }

    /// `pushInstruction`: the instruction starting at `addr`, if any.
    fn push_instruction(&self, stack: &mut Vec<Unit>, addr: Option<&Address>) -> bool {
        match addr.and_then(|a| self.view.instruction_at(a)) {
            Some(i) => {
                stack.push(Unit::Instruction(i));
                true
            }
            None => false,
        }
    }

    /// `followCode`.
    fn follow_code(&self, flow_set: &mut AddressSet, unit: Unit, data_addr: Option<&Address>) {
        let mut stack: Vec<Unit> = Vec::new();
        match (&unit, data_addr) {
            (Unit::Data { .. }, Some(addr)) => self.follow_data(&mut stack, flow_set, &unit, addr),
            (Unit::Data { .. }, None) => {}
            _ => stack.push(unit),
        }
        // instructions in delay slots join the flow only at the end, so a branch into a delay
        // slot is handled correctly
        let mut delay_slots = AddressSet::new();
        while !self.monitor.is_cancelled() {
            let Some(unit) = stack.pop() else { break };
            let Unit::Instruction(current) = unit else {
                // probably undefined data, which should be disassembled
                if self.flow.include_data {
                    flow_set.add_range(unit.min(), unit.max());
                }
                continue;
            };
            if flow_set.contains(&current.min) {
                continue;
            }
            let mut instr = current.clone();
            for _ in 0..current.delay_slot_depth {
                match self.view.next_instruction(&instr) {
                    Some(next) => {
                        delay_slots.add_range(&next.min, &next.max);
                        instr = next;
                    }
                    None => break,
                }
            }
            flow_set.add_range(&current.min, &current.max);
            self.follow_instruction(&mut stack, flow_set, &current);
        }
        flow_set.add_set(&delay_slots);
    }

    /// `followCodeBack`.
    fn follow_code_back(&self, flow_set: &mut AddressSet, unit: Unit, data_addr: Option<&Address>) {
        let mut stack: Vec<Unit> = Vec::new();
        match (&unit, data_addr) {
            (Unit::Data { .. }, Some(addr)) => {
                self.follow_data_back(&mut stack, flow_set, &unit, addr);
                // keep the data address from the original selection if no pointer was added
                if !flow_set.contains(addr) {
                    flow_set.add_range(addr, addr);
                }
            }
            (Unit::Data { .. }, None) => {}
            _ => stack.push(unit),
        }
        while !self.monitor.is_cancelled() {
            let Some(unit) = stack.pop() else { break };
            match &unit {
                Unit::Instruction(instr) => {
                    if let Some(adjusted) = self.adjusted_instruction(instr, flow_set) {
                        self.follow_instruction_back(&mut stack, flow_set, &adjusted);
                    }
                }
                Unit::Data { min, .. } => {
                    let addr = data_addr.unwrap_or(min);
                    self.follow_data_back(&mut stack, flow_set, &unit, addr);
                }
            }
        }
    }

    /// `getAdjustedInstruction`: `current` backed up to its delayed instruction, with the delay
    /// slots added to the flow; `None` if `current` was already in the flow.
    fn adjusted_instruction(&self, current: &Instr, flow_set: &mut AddressSet) -> Option<Instr> {
        if flow_set.contains(&current.min) {
            return None;
        }
        let mut instr = current.clone();
        while instr.in_delay_slot {
            let Some(from) = self.view.fall_from(&instr) else {
                // assumes delay-slot instructions have no flow
                flow_set.add_range(&instr.min, &current.max);
                break;
            };
            match self.view.instruction_containing(&from) {
                Some(prev) => instr = prev,
                None => break,
            }
        }
        let adjusted = instr.clone();
        let mut end = instr.max.clone();
        for _ in 0..instr.delay_slot_depth.max(0) {
            match self.view.next_instruction(&instr) {
                Some(next) => {
                    end = next.max.clone();
                    instr = next;
                }
                None => break,
            }
        }
        flow_set.add_range(&adjusted.min, &end);
        Some(adjusted)
    }

    /// `getFlowsFromInstruction`: where `instr` flows, by the flow types followed.
    fn flows_from(&self, instr: &Instr) -> Vec<Address> {
        let mut out = Vec::new();
        for r in self.view.references_from(&instr.min) {
            let ref_type = r.reference_type();
            if ref_type.is_flow() && self.should_follow(ref_type) {
                let to = r.to_address();
                if !self.flow.follow_into_function && self.is_function_at(&to) {
                    continue;
                }
                out.push(to);
            }
        }
        out
    }

    /// `followInstruction`.
    fn follow_instruction(&self, stack: &mut Vec<Unit>, flow_set: &mut AddressSet, instr: &Instr) {
        for next in self.flows_from(instr) {
            if !self.in_space(&next) {
                continue;
            }
            if let Some(unit) = self.unit_containing(&next) {
                if matches!(unit, Unit::Data { .. }) && self.flow.include_data {
                    self.follow_data(stack, flow_set, &unit, &next);
                } else {
                    stack.push(unit);
                }
            }
        }
        // fall through, unless that falls into a function we do not follow into
        let mut fall = instr.fall_through.clone();
        if !self.flow.follow_into_function && fall.as_ref().is_some_and(|f| self.is_function_at(f)) {
            fall = None;
        }
        if let Some(fall) = fall {
            if self.in_space(&fall) {
                if let Some(next) = self.view.instruction_at(&fall) {
                    stack.push(Unit::Instruction(next));
                }
            }
        }
    }

    /// `getFlowsAndPointersToInstruction`: the addresses that flow to `instr`, or point to it.
    fn flows_to(&self, instr: &Instr) -> Vec<Address> {
        if !self.flow.follow_into_function && self.is_function_at(&instr.min) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for r in self.view.references_to(&instr.min) {
            let ref_type = r.reference_type();
            if self.flow.follow_pointers && ref_type.is_data() {
                let from = r.from_address();
                if self.view.data_containing(&from).is_some_and(DefinedData::is_pointer) {
                    out.push(from);
                }
            } else if ref_type.is_flow() && self.should_follow(ref_type) {
                out.push(r.from_address());
            }
        }
        out
    }

    /// `followInstructionBack`.
    fn follow_instruction_back(&self, stack: &mut Vec<Unit>, flow_set: &mut AddressSet, instr: &Instr) {
        if !self.flow.follow_into_function && self.is_function_at(&instr.min) {
            return;
        }
        for from in self.flows_to(instr) {
            match self.unit_containing(&from) {
                Some(unit @ Unit::Data { .. }) => {
                    // flowed back from an instruction to a pointer: continue back from the data
                    if unit.is_pointer() {
                        self.follow_data_back(stack, flow_set, &unit, &from);
                    }
                }
                Some(unit) => stack.push(unit),
                None => {}
            }
        }
        // fallFrom finds flows to the start of delay slots; catch flows directly into one
        self.flows_to_preceding_delay_slots(instr, stack, flow_set);
        if let Some(from) = self.view.fall_from(instr) {
            if let Some(prev) = self.view.instruction_at(&from) {
                stack.push(Unit::Instruction(prev));
            }
        }
    }

    /// `getFlowsToPreceedingDelaySlots` and `handleFlowsIntoDelaySlot`.
    fn flows_to_preceding_delay_slots(&self, current: &Instr, stack: &mut Vec<Unit>, flow_set: &mut AddressSet) {
        let alignment = i64::from(self.view.alignment());
        let mut instr = current.clone();
        let mut pending: Vec<Instr> = Vec::new();
        loop {
            let Ok(before) = instr.min.subtract_no_wrap(alignment) else { return };
            let Some(prev) = self.view.instruction_containing(&before) else { return };
            instr = prev;
            if !instr.in_delay_slot {
                return;
            }
            pending.push(instr.clone());
            let mut found = false;
            for from in self.flows_to(&instr) {
                if let Some(unit) = self.unit_at(&from) {
                    stack.push(unit);
                    found = true;
                }
            }
            if found {
                // the delay slots held so far are part of the flow
                for slot in pending.drain(..) {
                    flow_set.add_range(&slot.min, &slot.max);
                }
            }
        }
    }

    /// `followData`: the pointer at `addr` (if followed) pushes the instruction it references;
    /// the data from `addr` to its end joins the flow.
    fn follow_data(&self, stack: &mut Vec<Unit>, flow_set: &mut AddressSet, data: &Unit, addr: &Address) {
        if flow_set.contains(addr) {
            return;
        }
        let max = data.max().clone();
        if self.flow.follow_pointers && data.is_pointer() {
            // a data reference from the pointer wins; otherwise the pointer's value
            let mut found = false;
            for r in self.view.references_from(addr) {
                if r.reference_type().is_data() && self.push_instruction(stack, Some(&r.to_address())) {
                    found = true;
                }
            }
            if !found {
                if let Unit::Data { defined: Some(d), .. } = data {
                    let value = self.view.pointer_value(d);
                    self.push_instruction(stack, value.as_ref());
                }
            }
        }
        flow_set.add_range(addr, &max);
    }

    /// `followDataBack` (with `addPointerToFlow`).
    fn follow_data_back(&self, stack: &mut Vec<Unit>, flow_set: &mut AddressSet, data: &Unit, addr: &Address) {
        if flow_set.contains(addr) {
            return;
        }
        if data.is_pointer() {
            flow_set.add_range(data.min(), data.max());
        }
        // instructions that reach this data by indirection continue the flow back
        for r in self.view.references_to(addr) {
            if r.reference_type() == RefType::Indirection {
                if let Some(instr) = self.view.instruction_containing(&r.from_address()) {
                    stack.push(Unit::Instruction(instr));
                }
            }
        }
    }
}
