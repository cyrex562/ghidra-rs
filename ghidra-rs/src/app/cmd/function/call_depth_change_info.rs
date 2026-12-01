//! Port of `ghidra.app.cmd.function.CallDepthChangeInfo`: tracks the stack pointer through a
//! function with the symbolic propagator and answers how deep the stack is at each instruction
//! (the register's offset from its value at the function's entry) and how an instruction changes
//! it.
//!
//! ```text
//! 1000: push rbp        depth 0   (before the instruction)
//! 1001: mov rbp,rsp     depth -8
//! 1004: sub rsp,0x20    depth -8
//! 1008: leave           depth -40
//! 1009: ret             depth 0
//! ```
//!
//! # Rust shape
//!
//! Java's `Function` is the function's entry point and body here: the function is named by its
//! [`FunctionId`] in the program's function store and read once, when the info is built. The
//! per-address depth map is a `BTreeMap`; the propagator is kept so register values can be asked
//! for afterwards ([`get_reg_depth`](CallDepthChangeInfo::get_reg_depth),
//! [`get_reg_value_representation`](CallDepthChangeInfo::get_reg_value_representation)), which is
//! only meaningful when built with `store_depth_at_each_instruction`.
//!
//! # Not ported
//!
//! * The static `getStackDepthChange`/`setStackDepthChange`/`removeStackDepthChange`/
//!   `getStackDepthChanges`: they keep user-set depth changes in the program's user property map
//!   (`getUsrPropertyManager`), which the program does not have.
//! * `getCallChange` and the override map behind `getInstructionStackDepthChange`: Java reads
//!   them but nothing ever writes them, so `getCallChange` always answers
//!   `UNKNOWN_STACK_DEPTH_CHANGE` and no instruction has an override.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::program::database::function::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::{CompilerSpec, ProcessorContextView, Register};
use crate::program::model::listing::function::{INVALID_STACK_DEPTH_CHANGE, UNKNOWN_STACK_DEPTH_CHANGE};
use crate::program::model::listing::{CodeUnit, Instruction, OperandValue};
use crate::program::model::pcode::{OpCode, Varnode, VarnodeTranslator};
use crate::program::model::scalar::Scalar;
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::program::util::symbolic_propogator::SymbolicPropogator;
use crate::program::util::varnode_context::VarnodeContext;
use crate::util::exception::CancelledException;
use crate::util::task::{DummyMonitor, TaskMonitor};

/// Information about how a function changes its stack pointer. Port of `CallDepthChangeInfo`.
pub struct CallDepthChangeInfo {
    program: Arc<ProgramDB>,
    trans: VarnodeTranslator,
    depth_map: BTreeMap<Address, i32>,
    stack_reg: Option<Register>,
    frame_reg: Option<Register>,
    sym_eval: SymbolicPropogator,
    stack_purge: i32,
}

impl CallDepthChangeInfo {
    /// `CallDepthChangeInfo(Function)`: tracks the stack pointer through the function's body
    /// without recording the depth at the start and end of each instruction.
    pub fn new(program: &ProgramDB, function: FunctionId) -> Self {
        Self::with_depth_tracking(program, function, false)
    }

    /// `CallDepthChangeInfo(Function, boolean storeDepthAtEachInstuction)`: with
    /// `store_depth_at_each_instruction`, [`get_reg_depth`](Self::get_reg_depth) and
    /// [`get_reg_value_representation`](Self::get_reg_value_representation) answer for any
    /// instruction of the function.
    pub fn with_depth_tracking(program: &ProgramDB, function: FunctionId, store_depth_at_each_instruction: bool) -> Self {
        let frame_reg = program.basic_compiler_spec().and_then(|spec| spec.get_stack_pointer());
        let body = Self::function_body(program, function);
        Self::build(program, function, body.as_ref(), frame_reg, store_depth_at_each_instruction, &DummyMonitor)
            .unwrap_or_else(|_| unreachable!("a dummy monitor is never cancelled"))
    }

    /// `CallDepthChangeInfo(Function, AddressSetView restrictSet, Register frameReg,
    /// TaskMonitor)`: tracks `frame_reg` (the stack pointer if `None`) within `restrict_set`
    /// (the function's body if `None`), recording the depth at each instruction.
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled.
    pub fn with_monitor(
        program: &ProgramDB,
        function: FunctionId,
        restrict_set: Option<&dyn AddressSetView>,
        frame_reg: Option<Register>,
        monitor: &dyn TaskMonitor,
    ) -> Result<Self, CancelledException> {
        let frame_reg = frame_reg.or_else(|| program.basic_compiler_spec().and_then(|spec| spec.get_stack_pointer()));
        let body = Self::function_body(program, function);
        let restrict = restrict_set.map(AddressSet::from_set).or(body);
        Self::build(program, function, restrict.as_ref(), frame_reg, true, monitor)
    }

    fn function_body(program: &ProgramDB, function: FunctionId) -> Option<AddressSet> {
        let store = program.get_function_store();
        let store = store.read().unwrap_or_else(|p| p.into_inner());
        store.function(function).map(|f| f.body().clone())
    }

    /// `initialize`.
    fn build(
        program: &ProgramDB,
        function: FunctionId,
        restrict_set: Option<&AddressSet>,
        frame_reg: Option<Register>,
        store_depth_at_each_instruction: bool,
        monitor: &dyn TaskMonitor,
    ) -> Result<Self, CancelledException> {
        let shared = Arc::new(program.shared_handle());
        let mut sym_eval = SymbolicPropogator::with_options(shared.clone(), store_depth_at_each_instruction);
        sym_eval.set_param_ref_check(false);
        sym_eval.set_return_ref_check(false);
        sym_eval.set_stored_ref_check(false);
        let mut info = CallDepthChangeInfo {
            trans: VarnodeTranslator::new(program.get_language().clone()),
            program: shared,
            depth_map: BTreeMap::new(),
            stack_reg: None,
            frame_reg,
            sym_eval,
            stack_purge: UNKNOWN_STACK_DEPTH_CHANGE,
        };
        info.follow_flows(program, function, restrict_set, monitor)?;
        Ok(info)
    }

    /// `followFlows`: follow the flows of the subroutine, accumulating information about the
    /// stack pointer and any other register the stack pointer is assigned to.
    fn follow_flows(
        &mut self,
        program: &ProgramDB,
        function: FunctionId,
        restrict_set: Option<&AddressSet>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let Some(frame_reg) = self.frame_reg.clone() else { return Ok(()) };
        let entry = {
            let store = program.get_function_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            let Some(record) = store.function(function) else { return Ok(()) };
            // check if this is thunk function
            if record.is_thunk() {
                return Ok(());
            }
            record.entry().clone()
        };

        // if extrapop has an unknown purge, check for a purge on return instructions
        let purge = program
            .basic_compiler_spec()
            .and_then(|spec| spec.get_default_calling_convention())
            .map_or(UNKNOWN_STACK_DEPTH_CHANGE, |model| i32::from(model.get_extrapop() as i16));
        let possible_purge = purge == -1 || purge > 3200 || purge < -3200;

        // set the stack pointer to be tracked
        let Some(stack_reg) = program.basic_compiler_spec().and_then(|spec| spec.get_stack_pointer()) else {
            return Ok(());
        };
        self.stack_reg = Some(stack_reg.clone());

        let mut evaluator = DepthEvaluator {
            frame_reg,
            possible_purge,
            depth_map: std::mem::take(&mut self.depth_map),
            stack_purge: self.stack_purge,
        };
        // follow all flows building up context; use the context to note the depth at each
        // instruction
        self.sym_eval.set_register(&entry, &stack_reg);
        evaluator.depth_map.insert(entry.clone(), 0);
        let flowed =
            self.sym_eval.flow_constants(&entry, restrict_set.map(|s| s as &dyn AddressSetView), &mut evaluator, true, monitor);
        self.depth_map = evaluator.depth_map;
        self.stack_purge = evaluator.stack_purge;
        flowed.map(|_| ())
    }

    /// `getDepth`: the stack depth recorded at `addr` (before the instruction there), or
    /// `UNKNOWN_STACK_DEPTH_CHANGE`.
    pub fn get_depth(&self, addr: &Address) -> i32 {
        self.depth_map.get(addr).copied().unwrap_or(UNKNOWN_STACK_DEPTH_CHANGE)
    }

    /// `getStackPurge`: the purge found on a `ret` (`UNKNOWN_STACK_DEPTH_CHANGE` when the default
    /// convention's extrapop is known, or no `ret` was reached).
    pub fn get_stack_purge(&self) -> i32 {
        self.stack_purge
    }

    /// `getInstructionStackDepthChange(Instruction)`: how the instruction changes the stack depth,
    /// or `UNKNOWN_STACK_DEPTH_CHANGE` if that cannot be determined.
    pub fn get_instruction_stack_depth_change(&self, instr: &dyn Instruction) -> i32 {
        self.get_instruction_stack_depth_change_in_context(instr, None, 0)
    }

    /// `getInstructionStackDepthChange(Instruction, ProcessorContext, int)`: as
    /// [`get_instruction_stack_depth_change`](Self::get_instruction_stack_depth_change), using
    /// the processor context to find the value a register copied into the stack pointer holds,
    /// and `current_stack_depth` for a stack alignment.
    pub fn get_instruction_stack_depth_change_in_context(
        &self,
        instr: &dyn Instruction,
        proc_context: Option<&dyn ProcessorContextView>,
        mut current_stack_depth: i32,
    ) -> i32 {
        if !self.trans.supports_pcode() {
            return UNKNOWN_STACK_DEPTH_CHANGE;
        }
        let mut depth_change: i32 = 0;
        let mut possible_depth_change: i32 = 0;

        // a call can modify the stack while in progress; what matters here is the stack pointer
        // after execution, which for a call is unchanged
        let flow_type = instr.get_flow_type();
        if flow_type.is_call() {
            return 0;
        }

        let pcode = instr.get_pcode();
        let mut out_varnode: Option<Varnode> = None;
        for op in &pcode {
            let input0 = op.get_input(0);
            let input1 = op.get_input(1);
            let output = op.get_output();
            let offset_of = |v: Option<&Varnode>| v.map_or(0, |v| v.get_offset() as i32);
            let is_out = |v: Option<&Varnode>| v.is_some() && v == out_varnode.as_ref();
            match op.get_opcode() {
                OpCode::IntAdd | OpCode::IntSub => {
                    let sign = if op.get_opcode() == OpCode::IntAdd { 1i32 } else { -1i32 };
                    if self.is_stack_pointer(input0) {
                        possible_depth_change = sign.wrapping_mul(offset_of(input1));
                        out_varnode = output.cloned();
                    } else if is_out(input0) {
                        possible_depth_change = possible_depth_change.wrapping_add(sign.wrapping_mul(offset_of(input1)));
                        out_varnode = output.cloned();
                    } else if self.is_stack_pointer(input1) {
                        possible_depth_change = sign.wrapping_mul(offset_of(input0));
                        out_varnode = output.cloned();
                    } else if is_out(input1) {
                        possible_depth_change = possible_depth_change.wrapping_add(sign.wrapping_mul(offset_of(input0)));
                        out_varnode = output.cloned();
                    }
                }
                // Assume this is a stack alignment and do the and
                OpCode::IntAnd => {
                    if self.is_stack_pointer(input0) {
                        if current_stack_depth != UNKNOWN_STACK_DEPTH_CHANGE {
                            possible_depth_change =
                                ((i64::from(current_stack_depth) & input1.map_or(0, Varnode::get_offset)) as i32).wrapping_sub(current_stack_depth);
                        }
                        out_varnode = output.cloned();
                    } else if is_out(input0) {
                        possible_depth_change = 0;
                        out_varnode = output.cloned();
                    } else if self.is_stack_pointer(input1) {
                        if current_stack_depth != UNKNOWN_STACK_DEPTH_CHANGE {
                            possible_depth_change =
                                ((i64::from(current_stack_depth) & input0.map_or(0, Varnode::get_offset)) as i32).wrapping_sub(current_stack_depth);
                        }
                        out_varnode = output.cloned();
                    } else if is_out(input1) {
                        possible_depth_change = 0;
                        out_varnode = output.cloned();
                    }
                }
                _ => {}
            }

            if !self.is_stack_pointer(output) {
                continue;
            }

            match op.get_opcode() {
                OpCode::IntAdd | OpCode::IntSub | OpCode::IntAnd => {
                    depth_change = depth_change.wrapping_add(possible_depth_change);
                }
                OpCode::Store => {}
                // an OR of a value with itself is a copy; any other OR changes the stack
                // pointer in a way that cannot be followed
                OpCode::IntOr | OpCode::Copy => {
                    if op.get_opcode() == OpCode::IntOr && input0 != input1 {
                        continue;
                    }
                    let Some(input) = input0 else { return UNKNOWN_STACK_DEPTH_CHANGE };
                    // if we know the processor context, find the value
                    if let Some(context) = proc_context {
                        if input.is_register() {
                            if let Some(register) = self.trans.get_register(Some(input)) {
                                if context.has_value(&register) {
                                    if let Some(value) = context.get_value(&register, true) {
                                        depth_change = (value as i64 - i64::from(current_stack_depth)) as i32;
                                        current_stack_depth = current_stack_depth.wrapping_add(depth_change);
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    if Some(input) != out_varnode.as_ref() {
                        return UNKNOWN_STACK_DEPTH_CHANGE;
                    }
                    depth_change = possible_depth_change;
                }
                _ => return UNKNOWN_STACK_DEPTH_CHANGE,
            }
        }

        // the return pops the return address
        if flow_type.is_terminal() {
            let stackshift = self
                .program
                .basic_compiler_spec()
                .and_then(|spec| spec.get_default_calling_convention())
                .map_or(0, |model| model.get_stackshift());
            depth_change = depth_change.wrapping_sub(stackshift);
        }

        // if the current stack depth is still bad, don't return a depth change.
        if current_stack_depth == UNKNOWN_STACK_DEPTH_CHANGE || current_stack_depth == INVALID_STACK_DEPTH_CHANGE {
            return UNKNOWN_STACK_DEPTH_CHANGE;
        }
        depth_change
    }

    /// `isStackPointer`: whether `output` is the stack pointer register.
    fn is_stack_pointer(&self, output: Option<&Varnode>) -> bool {
        let Some(output) = output else { return false };
        match (self.trans.get_register(Some(output)), &self.stack_reg) {
            (Some(register), Some(stack_reg)) => &register == stack_reg,
            _ => false,
        }
    }

    /// `getStackOffset`: the stack offset the operand `op_index` of `cu` refers to: its scalar
    /// plus the depth of the stack-tracking register in it, or `INVALID_STACK_DEPTH_CHANGE`.
    pub fn get_stack_offset(&self, cu: &dyn Instruction, op_index: i32) -> i32 {
        let mut offset: i32 = 0;
        let mut offset_reg: i32 = 0;
        let mut off_reg: Option<Register> = None;
        let mut scalar: Option<Scalar> = None;
        for object in cu.get_op_objects(op_index) {
            if let OperandValue::Scalar(new_scalar) = &object {
                if scalar.is_some() {
                    return INVALID_STACK_DEPTH_CHANGE;
                }
                // choose the biggest value....
                if u64::from(offset.unsigned_abs()) < new_scalar.get_unsigned_value() {
                    offset = new_scalar.get_signed_value() as i32;
                    scalar = Some(*new_scalar);
                }
            }
            // check if any register is the stack pointer; if it is, the stack depth offset for
            // the function is needed
            if let OperandValue::Register(register) = &object {
                let depth = self.get_reg_depth(&cu.get_min_address(), register);
                if depth != INVALID_STACK_DEPTH_CHANGE && depth != UNKNOWN_STACK_DEPTH_CHANGE {
                    off_reg = Some(register.clone());
                    offset_reg = depth;
                }
            }
        }
        // must have a register that has the stack depth in it and a scalar
        if off_reg.is_none() || scalar.is_none() {
            return INVALID_STACK_DEPTH_CHANGE;
        }
        offset.wrapping_add(offset_reg)
    }

    /// `getSPDepth`: the stack pointer's depth at `addr`.
    pub fn get_sp_depth(&self, addr: &Address) -> i32 {
        match &self.stack_reg {
            Some(stack_reg) => self.get_reg_depth(addr, stack_reg),
            None => INVALID_STACK_DEPTH_CHANGE,
        }
    }

    /// `getRegDepth`: the depth of `reg` at `addr`; the function must have been built to store
    /// the depth at each instruction. `INVALID_STACK_DEPTH_CHANGE` when the register holds no
    /// stack-relative value there.
    pub fn get_reg_depth(&self, addr: &Address, reg: &Register) -> i32 {
        let Some(value) = self.sym_eval.get_register_value(addr, reg) else { return INVALID_STACK_DEPTH_CHANGE };
        let relative = value.get_relative_register();
        match &self.stack_reg {
            Some(stack_reg) if reg != stack_reg => {
                if relative.as_ref() != Some(stack_reg) {
                    return INVALID_STACK_DEPTH_CHANGE;
                }
            }
            Some(stack_reg) => {
                if relative.as_ref().is_some_and(|r| r != stack_reg) {
                    return INVALID_STACK_DEPTH_CHANGE;
                }
            }
            None => return INVALID_STACK_DEPTH_CHANGE,
        }
        value.get_value() as i32
    }

    /// `getRegValueRepresentation`: the register's value at `addr` as a printable string, which
    /// can be an equation of register + value.
    pub fn get_reg_value_representation(&self, addr: &Address, reg: &Register) -> String {
        self.sym_eval.get_register_value_representation(addr, reg)
    }
}

/// The anonymous `ContextEvaluatorAdapter` of `followFlows`.
struct DepthEvaluator {
    frame_reg: Register,
    possible_purge: bool,
    depth_map: BTreeMap<Address, i32>,
    stack_purge: i32,
}

impl ContextEvaluator for DepthEvaluator {
    fn evaluate_context_before(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        let stack_reg_varnode = context.get_register_varnode(&self.frame_reg);
        let stack_value = context.get_varnode_value_signed(Some(&stack_reg_varnode), true, Some(self));
        if let Some(value) = stack_value {
            if context.is_symbol(Some(&value)) && context.is_stack_symbolic_space(Some(&value)) {
                let size = value.get_size().clamp(1, 8);
                let shift = (8 * (8 - size)) as u32;
                let depth = (value.get_offset() << shift) >> shift;
                self.depth_map.insert(instr.get_min_address(), depth as i32);
            }
        }
        false
    }

    fn evaluate_context(&mut self, _context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        if self.possible_purge && instr.get_flow_type().is_terminal() {
            let mnemonic = instr.get_mnemonic_string().to_lowercase();
            if mnemonic == "ret" || mnemonic == "retf" {
                // x86 has a scalar operand to purge value from the stack
                self.stack_purge = match instr.get_scalar(0) {
                    Some(scalar) => scalar.get_signed_value() as i32,
                    None => 0,
                };
            }
        }
        false
    }

    fn evaluate_reference(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        _address: &Address,
        _size: i32,
        _data_type: Option<&dyn crate::program::model::data::data_type::DataType>,
        _ref_type: crate::program::model::symbol::RefType,
    ) -> bool {
        false
    }

    fn evaluate_constant(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        _constant: &Address,
        _size: i32,
        _data_type: Option<&dyn crate::program::model::data::data_type::DataType>,
        _ref_type: crate::program::model::symbol::RefType,
    ) -> Option<Address> {
        None
    }

    fn evaluate_destination(&mut self, _context: &mut VarnodeContext, _instruction: &dyn Instruction) -> bool {
        false
    }

    fn evaluate_return(
        &mut self,
        _ret_vn: &Varnode,
        _context: &mut VarnodeContext,
        _instruction: &dyn Instruction,
    ) -> bool {
        false
    }

    fn unknown_value(&mut self, _context: &mut VarnodeContext, _instruction: &dyn Instruction, _node: &Varnode) -> Option<i64> {
        None
    }

    fn follow_false_conditional_branches(&self) -> bool {
        true
    }

    // Java's `evaluateSymbolicReference` only looks for a stack offset and does nothing with it
    fn evaluate_symbolic_reference(&mut self, _context: &mut VarnodeContext, _instr: &dyn Instruction, _address: &Address) -> bool {
        false
    }

    fn allow_access(&mut self, _context: &mut VarnodeContext, _addr: &Address) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
