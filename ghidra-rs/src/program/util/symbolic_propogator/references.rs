//! Reference creation for [`SymbolicPropogator`](super::SymbolicPropogator): `makeReference` and
//! the producers that decide which computed values deserve one (call parameters, returned
//! values, loads/stores, stored constants).

use super::apply_pcode::truncated_address;
use super::*;

use crate::program::database::references::reference_store::ReferenceRecord;
use crate::program::model::data::abstract_integer_data_type::get_unsigned_data_type;
use crate::program::model::data::built_in_data_type_manager::BuiltInDataTypeManager;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::data::default_data_type::DefaultDataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::undefined1_data_type::Undefined1DataType;
use crate::program::model::data::void_data_type::VoidDataType;
use crate::program::model::lang::operand_type::OperandType;
use crate::program::model::lang::PrototypePieces;
use crate::program::model::listing::flow_override::FlowOverride;
use crate::program::model::listing::instruction::OperandValue;
use crate::program::model::listing::variable_storage::VariableStorage;
use crate::program::model::listing::CodeUnit;
use crate::program::model::pcode::Varnode;
use crate::program::model::symbol::{Reference as _, SourceType};

impl SymbolicPropogator {
    /// The references stored from `from`, in the order they were added.
    pub(super) fn references_from(&self, from: &Address) -> Vec<ReferenceRecord> {
        self.program.references_from(from)
    }

    /// The address space with id `space_id`, including the context's symbolic spaces.
    fn space_by_id(&self, v_context: &VarnodeContext, space_id: i32) -> Option<Arc<AddressSpace>> {
        v_context.get_varnode(space_id, 0, 0).map(|v| v.get_address().space().clone())
    }

    /// The address at the addressable word `word_offset` of `space`, or `None` when it is out of
    /// the space's bounds (`AddressSpace.getAddress(long, true)`).
    fn checked_word_address(space: &Arc<AddressSpace>, word_offset: i64) -> Option<Address> {
        space.address_from_word_offset(word_offset).ok()
    }

    /// Whether the program maps a register at `addr`.
    fn has_register_at(&self, addr: &Address) -> bool {
        self.language.get_register_at(addr, 1).is_some()
    }

    fn memory_contains(&self, addr: &Address) -> bool {
        let memory = self.program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        memory.contains(addr)
    }

    // ------------------------------------------------------------------ producers

    /// Put references on any register parameters of a call that hold a pointer-like constant.
    ///
    /// Port of `addParamReferences(Function, Address, Instruction, VarnodeContext, TaskMonitor)`.
    /// A function with a known signature has its parameters (with the storage its calling
    /// convention assigns) checked; with none, `setParamPointerRefCheck(false)` checks the first
    /// eight non-stack argument locations of the calling convention.
    pub(super) fn add_param_references(
        &mut self,
        func: Option<&FunctionRecord>,
        call_target: Option<&Address>,
        instruction: &Arc<dyn Instruction>,
        v_context: &mut VarnodeContext,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
    ) {
        if !self.check_for_param_refs {
            return;
        }

        // find the calling conventions
        // look up any register parameters
        //     get the value of each, as soon as find no value, stop
        //     look back to see when register value was set
        //     add a reference on to the register at that point
        let Some(conv) = self.calling_convention_of(func) else { return };

        let mut extra_param_index: Option<usize> = None;
        let mut known = None;
        let mut parameters = Vec::new();
        if let Some(func) = func {
            let signature = self.known_signature(func);
            parameters = self.known_parameters(&conv, &signature);
            // if function is in a namespace, add an extra param index to check, params could be off
            // by thisCall not being set
            if signature.in_class && conv.get_name().as_deref() != Some(crate::program::model::lang::compiler_spec::CALLING_CONVENTION_THISCALL) {
                extra_param_index = Some(parameters.len());
            }
            known = Some(signature);
        } else if self.check_for_param_pointer_refs {
            // no function can't check for pointer types
            return;
        }

        let call_offset = call_target.map_or(-1, |t| t.offset());

        // If there are params defined or the params were specified (meaning it could be VOID params)
        let trust_signature = known.as_ref().is_some_and(|s| s.signature_assigned) || !parameters.is_empty();
        if trust_signature && !known.as_ref().is_some_and(|s| s.has_var_args) {
            // Loop through defined parameters for a valid address value
            for parameter in &parameters {
                // check if known pointer DT: construct pointer of the right type, given the constant
                let typedef_pointer = self.typedef_pointer_length(&parameter.data_type);
                if !(Self::is_plain_pointer(&parameter.data_type) || typedef_pointer.is_some()) {
                    // wasn't a pointer immediately
                    if self.check_for_param_pointer_refs {
                        continue;
                    }
                    // if undefined, or int could still be pointer
                    if !self.could_hold_pointer(&parameter.data_type) {
                        continue;
                    }
                }
                self.create_variable_storage_reference(
                    instruction,
                    v_context,
                    eval,
                    monitor,
                    Some(&conv),
                    &*parameter.storage,
                    typedef_pointer,
                    call_offset,
                );
            }
            if let Some(index) = extra_param_index {
                // can't trust stack storage if params aren't known
                if let Some(var) = self.arg_location(&conv, index) {
                    if !var.is_stack_storage() {
                        self.create_variable_storage_reference(instruction, v_context, eval, monitor, Some(&conv), &*var, None, call_offset);
                    }
                }
            }
        } else if !self.check_for_param_pointer_refs {
            // loop through potential params, since none defined, to find a potential pointer
            // only check the first seven param locations, if don't have a signature
            for pi in 0..8 {
                let Some(var) = self.arg_location(&conv, pi) else { continue };
                // can't trust stack storage if params aren't known
                if var.is_stack_storage() {
                    continue;
                }
                self.create_variable_storage_reference(instruction, v_context, eval, monitor, Some(&conv), &*var, None, call_offset);
            }
        }
    }

    /// The storage of argument `arg_index` (pointer-sized) of `conv`, the preceding arguments
    /// being one-byte integers and the return type void.
    ///
    /// Port of `PrototypeModel.getArgLocation(int, Parameter[], DataType, Program)` for the
    /// no-parameters case.
    fn arg_location(&self, conv: &PrototypeModel, arg_index: usize) -> Option<Box<dyn VariableStorage>> {
        let dtm: &dyn DataTypeManager = BuiltInDataTypeManager::get_data_type_manager();
        let mut types: Vec<Arc<dyn DataType>> = vec![VoidDataType::data_type()];
        for _ in 0..arg_index {
            types.push(Undefined1DataType::data_type());
        }
        types.push(get_unsigned_data_type(self.pointer_size, None));
        let proto = PrototypePieces::from_old_list(None, &types, None);
        let mut pieces = Vec::new();
        conv.assign_parameter_storage(&proto, dtm, &mut pieces, false);
        let program: &dyn Program = &*self.program;
        pieces.last_mut().map(|piece| piece.get_variable_storage(program))
    }

    /// Put a reference on a returned value that is a pointer.
    ///
    /// Port of `addReturnReferences(Instruction, VarnodeContext, TaskMonitor)`.
    pub(super) fn add_return_references(
        &mut self,
        instruction: &Arc<dyn Instruction>,
        v_context: &mut VarnodeContext,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
    ) {
        if !self.check_for_return_refs {
            return;
        }

        // get the return location
        // see if it has a pointer value in it
        // if it does, then find the last set location, and put a reference there
        let func = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions.function_containing(&instruction.get_min_address()).cloned()
        };
        let Some(return_loc) = self.get_return_location_storage(func.as_ref()) else { return };

        self.create_variable_storage_reference(instruction, v_context, eval, monitor, None, &*return_loc, None, 0);
    }

    /// The return variable storage location for this function (only returns that fit in a
    /// pointer are wanted).
    ///
    /// Port of `getReturnLocationStorage(Function)`; a [`FunctionRecord`] has no return type, so
    /// the pointer-sized check on it is absent.
    fn get_return_location_storage(&self, func: Option<&FunctionRecord>) -> Option<Box<dyn VariableStorage>> {
        let conv = self.calling_convention_of(func)?;
        let dtm: &dyn DataTypeManager = BuiltInDataTypeManager::get_data_type_manager();
        // `new PointerDataType(Undefined.DEFAULT, pointerSize)`
        let pointer_type: Arc<dyn DataType> = Arc::new(
            PointerDataType::new_with(
                Some(DefaultDataType::data_type()),
                self.language.get_default_space().pointer_size(),
                None,
            )
            .expect("a pointer to undefined data is valid"),
        );
        let proto = PrototypePieces::with_out_type(None, Some(pointer_type));
        let mut pieces = Vec::new();
        conv.get_output_params()?.assign_map(&proto, dtm, &mut pieces, false);
        let program: &dyn Program = &*self.program;
        pieces.first_mut().map(|piece| piece.get_variable_storage(program))
    }

    /// Makes a reference for a load or store `ref_location`, or gives the evaluator a chance to
    /// treat a large offset from a symbolic base as an address.
    ///
    /// Port of `addLoadStoreReference(VarnodeContext, Instruction, int, Varnode, Varnode, Varnode, RefType, boolean, TaskMonitor)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn add_load_store_reference(
        &mut self,
        v_context: &mut VarnodeContext,
        instruction: &Arc<dyn Instruction>,
        pcode_type: i32,
        ref_location: Option<&Varnode>,
        target_space_id: &Varnode,
        assigning_varnode: &Varnode,
        reftype: RefType,
        known_reference: bool,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
    ) {
        // no output or load
        let Some(ref_location) = ref_location else { return };

        let op_index = self.find_operand_with_varnode_assignment(instruction, assigning_varnode);

        if instruction.get_flow_type().is_call() {
            self.make_reference(
                v_context,
                instruction,
                op_index,
                ref_location,
                None,
                reftype,
                pcode_type,
                known_reference,
                eval,
                monitor,
            );
            return;
        }

        let space_id = ref_location.get_space_id();
        if v_context.is_symbolic_space_id(space_id) {
            // see if the offset is a large constant offset from the symbolic space
            let offset = ref_location.get_offset();

            if !v_context.is_stack_symbolic_space(Some(ref_location)) {
                let constant = v_context
                    .get_varnode(target_space_id.get_offset() as i32, offset, 0)
                    .map(|v| v.get_address().clone());
                if let Some(constant) = constant {
                    let new_target = eval.evaluate_constant(
                        v_context,
                        &**instruction,
                        pcode_type,
                        &constant,
                        0,
                        None,
                        reftype,
                    );
                    // TODO (Java): This is speculative, should not be doing here; need to check
                    // if there is a memory/label at the other end, or some other corroborating
                    // evidence very late in analysis
                    if let Some(new_target) = new_target {
                        self.make_reference_full(
                            v_context,
                            instruction,
                            RefType::MNEMONIC,
                            i64::from(new_target.space().space_id()),
                            new_target.offset(),
                            0,
                            None,
                            RefType::Data,
                            pcode_type,
                            false,
                            false,
                            eval,
                            monitor,
                        );
                        return;
                    }
                }
            }
        }
        // even if this is symbolic space, give the evaluator a chance to do something with the
        // symbolic value
        self.make_reference(
            v_context,
            instruction,
            op_index,
            ref_location,
            None,
            reftype,
            pcode_type,
            known_reference,
            eval,
            monitor,
        );
    }

    /// Find the operand that is assigning to the varnode which contains the load or store
    /// reference offset, or -1.
    ///
    /// Port of `findOperandWithVarnodeAssignment(Instruction, Varnode)`.
    fn find_operand_with_varnode_assignment(&self, instruction: &Arc<dyn Instruction>, assigning_varnode: &Varnode) -> i32 {
        // only check uniques
        if !assigning_varnode.is_unique() {
            return -1;
        }
        // This may not always work, if the output of the operand is not immediately loaded, and
        // first goes into another unique, or is used in further based constructor pcode before
        // the load or store pcode op.
        for op_index in 0..instruction.get_num_operands() {
            let pcode = instruction.get_pcode_for_operand(op_index);
            for op in pcode.iter().rev() {
                if op.get_output() == Some(assigning_varnode) {
                    return op_index;
                }
            }
        }
        -1
    }

    /// Put a data reference on a stored value that is a constant.
    ///
    /// Port of `addStoredReferences(VarnodeContext, Instruction, Varnode, Varnode, TaskMonitor)`.
    pub(super) fn add_stored_references(
        &mut self,
        v_context: &mut VarnodeContext,
        instruction: &Arc<dyn Instruction>,
        storage_location: Option<&Varnode>,
        value_to_store: &Varnode,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
    ) {
        if !self.check_for_stored_refs {
            return;
        }

        // storing into a register isn't a reference
        if storage_location.is_some_and(|s| s.is_register()) {
            return;
        }

        // if val to be stored is known, check it for a constant ref to memory
        // (this could be a calculated OFFSET reference with a base address)
        if !v_context.is_constant(Some(value_to_store)) {
            return;
        }

        let value_offset = value_to_store.get_offset();

        self.make_reference_full(
            v_context,
            instruction,
            -1,
            -1,
            value_offset,
            0,
            None,
            RefType::Data,
            OpCode::Store as i32,
            false,
            false,
            eval,
            monitor,
        );
    }

    /// Find where the value held in `storage` was set, and make a reference there when the value
    /// looks like a pointer.
    ///
    /// Port of `createVariableStorageReference(Instruction, VarnodeContext, TaskMonitor, PrototypeModel, VariableStorage, DataType, long)`;
    /// no caller has a data type to give, so that argument is absent.
    #[allow(clippy::too_many_arguments)]
    fn create_variable_storage_reference(
        &mut self,
        instruction: &Arc<dyn Instruction>,
        v_context: &mut VarnodeContext,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
        conv: Option<&PrototypeModel>,
        storage: &dyn VariableStorage,
        typedef_pointer: Option<i32>,
        call_offset: i64,
    ) {
        let last_set_addr: Option<Address>;
        let bval: u128;

        // TODO (Java): need to handle memory
        // TODO (Java): need to handle multi-piece variables and re-assemble
        if storage.is_stack_storage() {
            if conv.is_none() {
                return;
            }
            let Some(s_vnode) = storage.get_first_varnode() else { return };

            // translate the variable relative to the current stackpointer symbolic value
            let Some(stack_varnode) = v_context.get_stack_varnode() else { return };
            let Some(stack_val) = v_context.get_varnode_value(Some(&stack_varnode), None) else { return };
            let real_sp_varnode = v_context.create_varnode(
                stack_val.get_offset().wrapping_add(s_vnode.get_offset()),
                stack_val.get_space_id(),
                s_vnode.get_address().space().pointer_size(),
            );

            let Some(value) = v_context.get_varnode_value(Some(&real_sp_varnode), Some(&mut *eval)) else { return };
            if !v_context.is_constant(Some(&value)) {
                return;
            }
            bval = value.get_offset() as u64 as u128;

            last_set_addr = v_context.get_last_set_location_of(&real_sp_varnode);
            // TODO (Java): What if last set location is in a delayslot?
        } else if storage.is_register_storage() {
            // TODO (Java): need to handle compound register storage (e.g., two registers used)
            // (the crate's varnode-list storage does not name its register: look the varnode up)
            let reg = storage
                .get_register()
                .or_else(|| v_context.get_register_for_varnode(storage.get_first_varnode().as_ref()));
            let Some(reg) = reg else { return };

            let Some(rval) = v_context.get_register_value(&reg) else { return };
            if !rval.has_value() {
                return;
            }

            let reg = rval.register();
            let Some(unsigned) = rval.unsigned_value() else { return };
            bval = unsigned;
            let mut last = v_context.get_last_set_location(&reg, Some(bval));
            // if instruction has a delay slot, carefully check the location of the lastSetAddr
            // value to make sure it matches. If it doesn't, use this instruction
            if let Some(last_addr) = &last {
                if instruction.get_prototype().has_delay_slots() {
                    let last_rval = v_context.get_register_value_at(&reg, last_addr);
                    let matches = last_rval
                        .as_ref()
                        .is_some_and(|l| l.has_any_value() && l.unsigned_value() == rval.unsigned_value());
                    if !matches {
                        last = Some(instruction.get_max_address());
                    }
                }
            }
            last_set_addr = last;
        } else {
            return;
        }

        self.make_variable_storage_reference(instruction, v_context, eval, monitor, call_offset, typedef_pointer, last_set_addr, bval);
    }

    /// Makes the reference for a pointer-like value found in a parameter or return location,
    /// placing it on the instruction that last set the value.
    ///
    /// Port of `makeVariableStorageReference(...)`; `typedef_pointer` is the length of the pointer
    /// when the parameter's data type is a typedef of one (its value is then an address, a
    /// known reference).
    #[allow(clippy::too_many_arguments)]
    fn make_variable_storage_reference(
        &mut self,
        instruction: &Arc<dyn Instruction>,
        v_context: &mut VarnodeContext,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
        call_offset: i64,
        typedef_pointer: Option<i32>,
        last_set_addr: Option<Address>,
        bval: u128,
    ) {
        let last_set_addr = last_set_addr.unwrap_or_else(|| instruction.get_max_address());
        // BigInteger.longValue()
        let val = bval as u64 as i64;

        if val == call_offset {
            return;
        }

        // if the data type is known, try to interpret it to an address given the bytes in the
        // storage location: a typedef of a pointer could be re-mapping to another space or
        // interpreting the value
        let mut val = val;
        let mut known_space_id: i64 = -1;
        let mut known_reference = false;
        if let Some(length) = typedef_pointer {
            // `getPointerDataTypeValue`: the value as the pointer's `length` bytes, the address of
            // that offset in the space of the instruction that set it
            let masked = if length >= 8 { bval as u64 } else { (bval as u64) & ((1u64 << (8 * length.max(0))) - 1) };
            if let Some(address) = Self::checked_word_address(last_set_addr.space(), masked as i64) {
                val = address.addressable_word_offset();
                known_space_id = i64::from(address.space().space_id());
                known_reference = true;
            }
        }

        // last setAddr could be in the base instruction
        let instr = if CodeUnit::contains(&**instruction, &last_set_addr) {
            instruction.clone()
        } else {
            match self.get_instruction_containing(&last_set_addr) {
                Some(instr) => instr,
                None => return,
            }
        };
        let from = instr.get_min_address();
        let mut found = false;
        for reference in self.references_from(&from) {
            let ref_addr = reference.to_address();
            let addr = truncated_address(ref_addr.space(), val);
            if reference.reference_type() == RefType::Param && !self.visited_body.contains(&reference.from_address()) {
                // if reference address is not in body yet, this is the first time at this
                // location get rid of the reference, reference could be changed to new
                // AddressSpace or value
                let store = self.program.get_reference_store();
                let mut store = store.write().unwrap_or_else(|p| p.into_inner());
                store.remove_reference(&from, &ref_addr, reference.operand_index());
            } else if ref_addr.offset() == addr.offset() {
                found = true;
            }
        }

        let ref_type = if call_offset == 0 { RefType::Data } else { RefType::Param };
        self.make_reference_full(
            v_context,
            &instr,
            RefType::MNEMONIC,
            known_space_id,
            val,
            0,
            None,
            ref_type,
            OpCode::Unimplemented as i32,
            known_reference,
            found,
            eval,
            monitor,
        );
    }

    // ------------------------------------------------------------------ makeReference

    /// Find the best address space to use for the reference if the space was unknown; -1 when
    /// no speculative reference should be made.
    ///
    /// Port of `getReferenceSpaceID(Instruction, long)`.
    fn get_reference_space_id(&self, instruction: &Arc<dyn Instruction>, offset: i64) -> i32 {
        // TODO (Java): this should be passed to the client callback to make the decision
        if (-1..=4).contains(&offset) {
            return -1; // don't make speculative reference to certain offset values
        }

        let default_space = self.language.get_default_data_space();

        // if only one memory space, no overlays, just return default space
        if self.memory_spaces.len() == 1 {
            return default_space.space_id();
        }

        let mut real_mem_space_cnt: i32 = 0; // count of real memory spaces that could contain the target

        let mut containing_mem_space_cnt = 0; // number of memory blocks that have the target defined
        let mut containing_addr: Option<Address> = None;

        let mut symbol_target_cnt = 0; // number of targets with a primary symbol at the address
        let mut symbol_target: Option<Address> = None; // primary symbol target

        // Find likely preferred target space
        // 1. only non-overlay spaces are defaultSpace of defaultDataSpace
        // 2. presence of destination symbol/reference at only one of many possible targets
        for space in &self.memory_spaces {
            real_mem_space_cnt += 1;

            let addr = truncated_address(space, offset);

            if self.has_register_at(&addr) {
                real_mem_space_cnt -= 1;
                continue; // skip registers
            }

            if self.memory_contains(&addr) {
                containing_mem_space_cnt += 1;
                containing_addr = Some(addr.clone());
            }
            let has_symbol = {
                let symbols = self.program.get_symbol_table();
                let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
                symbols.has_stored_symbol(&addr)
            };
            let has_refs = {
                let references = self.program.get_reference_store();
                let references = references.read().unwrap_or_else(|p| p.into_inner());
                references.has_references_to(&addr)
            };
            if has_refs || has_symbol {
                symbol_target_cnt += 1;
                symbol_target = Some(addr);
            }
        }
        let _ = instruction;

        // if only one memory space held a valid value, use it
        if containing_mem_space_cnt == 1 {
            if let Some(addr) = containing_addr {
                return addr.space().space_id();
            }
        }
        if symbol_target_cnt == 1 {
            if let Some(addr) = symbol_target {
                return addr.space().space_id();
            }
        }

        // nothing to lead to one space or the other, and code/data spaces are not the same
        if real_mem_space_cnt != 1 && !self.default_spaces_are_the_same {
            return -1;
        }
        default_space.space_id()
    }

    /// Make a reference from the instruction to the place described by the varnode `vt`, which
    /// could be a full address or just a constant.
    ///
    /// Returns the address that was marked up, `None` otherwise.
    ///
    /// Port of `makeReference(VarnodeContext, Instruction, int, Varnode, DataType, RefType, int, boolean, TaskMonitor)`.
    #[allow(clippy::too_many_arguments)]
    pub fn make_reference(
        &mut self,
        v_context: &mut VarnodeContext,
        instruction: &Arc<dyn Instruction>,
        op_index: i32,
        vt: &Varnode,
        data_type: Option<&dyn DataType>,
        ref_type: RefType,
        pcodeop: i32,
        known_reference: bool,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
    ) -> Option<Address> {
        if !vt.is_address() && !v_context.is_external_space(vt.get_space_id()) {
            eval.evaluate_symbolic_reference(v_context, &**instruction, vt.get_address());
            return None;
        }

        // offset must be word based to compute the reference correctly
        self.make_reference_full(
            v_context,
            instruction,
            op_index,
            i64::from(vt.get_space_id()),
            vt.get_word_offset(),
            vt.get_size(),
            data_type,
            ref_type,
            pcodeop,
            known_reference,
            false,
            eval,
            monitor,
        )
    }

    /// Make a reference from the instruction to the address based on the space id and offset
    /// passed in. This could make a reference into memory, or to an external address carried
    /// along and finally used (external addresses are OK as long as nothing is done to the
    /// offset).
    ///
    /// `known_space_id` is the target space id, or -1 if only the offset is known;
    /// `word_offset` is the target offset in word addressing; `known_reference` is true if the
    /// reference is known to be real, not speculative.
    ///
    /// Returns the address that was marked up, `None` otherwise.
    ///
    /// Port of `makeReference(VarnodeContext, Instruction, int, long, long, int, DataType, RefType, int, boolean, boolean, TaskMonitor)`.
    #[allow(clippy::too_many_arguments)]
    pub fn make_reference_full(
        &mut self,
        v_context: &mut VarnodeContext,
        instruction: &Arc<dyn Instruction>,
        op_index: i32,
        known_space_id: i64,
        word_offset: i64,
        size: i32,
        data_type: Option<&dyn DataType>,
        ref_type: RefType,
        pcodeop: i32,
        known_reference: bool,
        pre_existing: bool,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
    ) -> Option<Address> {
        let _ = monitor;
        let mut word_offset = word_offset;
        let mut space_id = known_space_id;
        if space_id == -1 {
            // speculative reference - only offset is known
            space_id = i64::from(self.get_reference_space_id(instruction, word_offset));
            if space_id == -1 {
                return None; // don't make speculative reference
            }
        }

        let mut instruction = instruction.clone();
        let space = self.space_by_id(v_context, space_id as i32)?;

        let target: Address;
        if space.space_type() == crate::program::model::address::AddressSpaceType::External {
            target = Self::checked_word_address(&space, word_offset)?;
        } else {
            // do checks that are actual memory, and not fabricated externals
            if !space.is_loaded_memory_space() {
                return None;
            }
            // for now, don't mark up this area of memory. Memory at too low an offset could be
            // from a bad calculation (use of zero or other small number)
            if word_offset == 0 {
                return None;
            }

            // wrap offset within address space
            let wrapped = if word_offset < 0 {
                // offset was sign extended, chop off sign extension
                // Note: this will only work for 64-bit signed extensions like Mips 64/32 hybrid
                truncated_address(&space, word_offset)
            } else {
                // take offset as is, value might not be a valid address
                Self::checked_word_address(&space, word_offset)?
            };

            word_offset = wrapped.addressable_word_offset();

            // don't make references to registers
            if self.has_register_at(&wrapped) {
                return None;
            }
            target = wrapped;

            // if this isn't known to be a good address, check that memory contains it
            if !known_reference && !self.memory_contains(&target) {
                // it could be in a non-allocated memory space
                // TODO (Java): Really at this point it should be a constant, and put on a list to
                // be considered later as a pointer. allow flow references to memory not in
                // program (program could be located in the wrong place, or other flow issues)
                let has_refs = {
                    let references = self.program.get_reference_store();
                    let references = references.read().unwrap_or_else(|p| p.into_inner());
                    references.has_references_to(&target)
                };
                if !ref_type.is_flow() && !has_refs {
                    return None;
                }
            }
        }

        // if the refType is a call, and it isn't computed, we shouldn't be here
        if ref_type.is_call() && !ref_type.is_computed() {
            return None;
        }

        // give evaluator a chance to stop or change the reference
        let target = self.evaluate_reference(
            v_context,
            &instruction,
            known_space_id,
            word_offset,
            size,
            data_type,
            ref_type,
            pcodeop,
            known_reference,
            target,
            eval,
        )?;
        if pre_existing {
            return None;
        }

        // Pure data references need to be scrutinized
        // TODO (Java): This is a speculative type of reference, and should probably be done elsewhere.
        if ref_type.is_data() && !self.evaluate_pure_data_ref(&instruction, word_offset, ref_type, &target) {
            return None;
        }

        if ref_type.is_jump() && ref_type.is_computed() {
            // if there are already some reference, don't do the jump here
            // if there are more than one reference, don't do the jump here
            let flows = self.get_instruction_flows(&instruction);
            if flows.len() > 1 {
                return Some(target);
            }
            if flows.iter().any(|address| *address == target) {
                return Some(target);
            }
        }

        let mut op_index = self.find_op_index_for_ref(v_context, &instruction, op_index, word_offset, ref_type);

        // if didn't get the right opIndex, and has a delayslot, and this instruction is not the
        // right flow for the reference
        if op_index == -1 && instruction.get_prototype().has_delay_slots() && instruction.get_flow_type() != ref_type {
            instruction = match self.get_next_instruction(&instruction) {
                Some(next) => next,
                None => return Some(target),
            };
            op_index = self.find_op_index_for_ref(v_context, &instruction, op_index, word_offset, ref_type);
        }

        let from = instruction.get_min_address();
        if op_index == -1 && (!ref_type.is_flow() || target.is_external_address()) {
            op_index = instruction.get_num_operands() - 1;
            // if it is invisible, don't put anything here. Just put it on the mnemonic
            let visible = op_index >= 0
                && instruction.get_default_operand_representation_list(op_index).is_some_and(|list| !list.is_empty());
            if !visible {
                op_index = -1;
            }
            // if is external, and any refs, just throw the ref on the mnemonic
            if target.is_external_address() && !self.references_from(&from).is_empty() {
                op_index = -1;
            }
        }

        let references = self.program.get_reference_store();
        let mut references = references.write().unwrap_or_else(|p| p.into_inner());
        // (a mnemonic reference is operand index MNEMONIC)
        if references.add_memory_reference(from, target.clone(), ref_type, SourceType::Analysis, op_index).is_err() {
            return None;
        }

        Some(target)
    }

    /// Gives the evaluator a chance to stop (`None`) or redirect the reference.
    ///
    /// Port of `evaluateReference(VarnodeContext, Instruction, long, long, int, DataType, RefType, int, boolean, Address)`.
    #[allow(clippy::too_many_arguments)]
    fn evaluate_reference(
        &self,
        v_context: &mut VarnodeContext,
        instruction: &Arc<dyn Instruction>,
        known_space_id: i64,
        word_offset: i64,
        size: i32,
        data_type: Option<&dyn DataType>,
        ref_type: RefType,
        pcodeop: i32,
        known_reference: bool,
        mut target: Address,
        eval: &mut dyn ContextEvaluator,
    ) -> Option<Address> {
        // if this was a speculative reference, pass to the evaluateConstant
        if known_space_id == -1 || !known_reference {
            let constant = v_context.create_constant_varnode(word_offset, 0).get_address().clone();
            let new_target = eval.evaluate_constant(
                v_context,
                &**instruction,
                pcodeop,
                &constant,
                size,
                data_type,
                ref_type,
            )?;
            if new_target != constant {
                // updated the target, if same, then don't update to constant since the target
                // address was already computed.
                target = new_target;
            }
        }

        // was a known reference, or constant evaluator allowed the reference and didn't handle it
        if !eval.evaluate_reference(v_context, &**instruction, pcodeop, &target, size, data_type, ref_type) {
            return None;
        }

        Some(target)
    }

    /// Evaluate reference type for a pure data reference for valid reference to instructions.
    ///
    /// Returns true if not a pure data ref, or the reference is OK to make.
    ///
    /// Port of `evaluatePureDataRef(Instruction, long, RefType, Address)`.
    fn evaluate_pure_data_ref(
        &mut self,
        instruction: &Arc<dyn Instruction>,
        word_offset: i64,
        ref_type: RefType,
        target: &Address,
    ) -> bool {
        if ref_type.is_read() || ref_type.is_write() {
            return true; // not a pure data ref
        }

        // if target is the fallthrough of this instruction any flow override might be an
        // overridden call/return. This is a sanity check in case a speculative constant matches
        // the fallthru of the instruction we shouldn't make these type of references.
        // Note: it is possible that the reference is to the data right below it by passing a
        // parameter and the call override is referencing right below this function. Would have to
        // check where the value is stored (return address location). So treat as bad ref value if
        // flow-override.
        if instruction.has_fallthrough() || instruction.get_flow_override() != FlowOverride::None {
            let fall_addr_offset = instruction
                .get_min_address()
                .offset()
                .wrapping_add(i64::from(instruction.get_default_fall_through_offset()));
            if fall_addr_offset == word_offset {
                return false;
            }
        }

        // TODO (Java): This should be a speculative constant reference, and then we wouldn't need
        // to check containing, or maybe containing would be checked later
        if self.memory_contains(target) {
            if let Some(target_instr) = self.get_instruction_containing(target) {
                // if not at the top of an instruction, don't do it
                let program: &dyn Program = &*self.program;
                let disassembly_address =
                    crate::app::util::pseudo_disassembler::get_normalized_disassembly_address(program, target.clone());
                if target_instr.get_min_address() != disassembly_address {
                    return false;
                }
                if target_instr.is_in_delay_slot() {
                    return false;
                }

                // if not at the top of an instruction flow, don't do it
                let func_entry = {
                    let functions = self.program.get_function_store();
                    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                    functions.function_containing(target).map(|f| f.entry().clone())
                };
                if func_entry.is_some_and(|entry| entry != disassembly_address) {
                    return false;
                }
            }
        }
        true
    }

    /// Find the operand of `instruction` that the reference to `word_offset` belongs on, or the
    /// `op_index` given (the mnemonic) when none matches.
    ///
    /// Port of `findOpIndexForRef(VarnodeContext, Instruction, int, long, RefType)`.
    /// `InstructionDB.getOperandType(int)`: the prototype's operand type, plus `ADDRESS` when the
    /// operand's primary reference is a stack, external or memory reference.
    ///
    /// The propagator walks the instruction the listing holds, which in Java is an
    /// `InstructionDB` that consults the reference manager. The instruction the Rust propagator
    /// builds is a `PseudoInstruction`, whose operand type ignores references, so a reference
    /// the evaluator just added (the MIPS `jalr t9` operand reference, for one) would be missed
    /// and a second, mnemonic reference made beside it.
    fn operand_type_with_references(instruction: &Arc<dyn Instruction>, op_index: i32) -> u32 {
        let mut op_type = instruction.get_operand_type(op_index) as u32;
        if let Some(reference) = instruction.get_primary_reference(op_index) {
            if reference.is_stack_reference()
                || reference.is_external_reference()
                || reference.to_address().is_memory_address()
            {
                op_type |= OperandType::ADDRESS;
            }
        }
        op_type
    }

    /// `InstructionDB.getAddress(int)`: the operand's primary reference target, else the
    /// prototype's address for an address operand. See [`Self::operand_type_with_references`].
    fn operand_address_with_references(instruction: &Arc<dyn Instruction>, op_index: i32) -> Option<Address> {
        if op_index < 0 || op_index >= instruction.get_num_operands() {
            return None;
        }
        if let Some(reference) = instruction.get_primary_reference(op_index) {
            return Some(reference.to_address());
        }
        if OperandType::is_address(instruction.get_operand_type(op_index) as u32) {
            return CodeUnit::get_address(&**instruction, op_index);
        }
        None
    }

    fn find_op_index_for_ref(
        &self,
        v_context: &VarnodeContext,
        instruction: &Arc<dyn Instruction>,
        op_index: i32,
        word_offset: i64,
        ref_type: RefType,
    ) -> i32 {
        let mut op_index = op_index;
        let num_operands = instruction.get_num_operands();

        for i in 0..num_operands {
            let op_type = Self::operand_type_with_references(instruction, i);

            if op_type & OperandType::ADDRESS != 0 {
                let op_addr = Self::operand_address_with_references(instruction, i);
                if op_addr.is_some_and(|a| a.addressable_word_offset() == word_offset) {
                    op_index = i;
                    break;
                }
            }
            if op_type & OperandType::SCALAR != 0 {
                if let Some(s) = instruction.get_scalar(i) {
                    let val = s.get_unsigned_value() as i64;
                    // sort of a hack, for memory that is not byte addressable
                    if val == word_offset || val == (word_offset >> 1) {
                        op_index = i;
                        break;
                    }
                }
            }

            // Don't check more complicated operands if already found an operand that matches
            // only continue checking for an exact scalar/address operand
            if op_index != RefType::MNEMONIC {
                continue;
            }

            // markup the program counter for any flow
            if op_type & OperandType::REGISTER != 0 {
                let reg = Instruction::get_register(&**instruction, i);
                if let Some(reg) = &reg {
                    if ref_type.is_flow() && reg.is_program_counter() {
                        op_index = i;
                        break;
                    }
                    // value for pointer can differ by 1 bit, which is sometimes ignored for flow
                    if self.check_off_by_one(v_context, Some(reg), word_offset) {
                        op_index = i;
                        if ref_type.is_flow() {
                            break;
                        }
                    }
                    if self.check_off_by_one(v_context, reg.parent_register().as_ref(), word_offset) {
                        op_index = i;
                        if ref_type.is_flow() {
                            break;
                        }
                    }
                }
            }

            if op_type & OperandType::DYNAMIC != 0 {
                let list = instruction.get_default_operand_representation_list(i).unwrap_or_default();
                if !list.is_empty() {
                    let mut base_reg_val: i64 = 0;
                    let mut offset_residue_pos = word_offset; // subtract all register values and add constants, check for zero
                    let mut offset_residue_neg = word_offset; // subtract all registers and subtract constants, check for zero
                    for obj in &list {
                        match obj {
                            OperandValue::Scalar(scalar) => {
                                let val = scalar.get_unsigned_value() as i64;
                                // sort of a hack, for memory that is not byte addressable
                                if val == word_offset
                                    || val == (word_offset >> 1)
                                    || val.wrapping_add(base_reg_val) == word_offset
                                {
                                    op_index = i;
                                    break;
                                }
                                let val = scalar.get_signed_value();
                                offset_residue_neg = offset_residue_neg.wrapping_sub(val);
                                offset_residue_pos = offset_residue_pos.wrapping_add(val);
                            }
                            OperandValue::Register(reg) => {
                                if let Some(val) = v_context.get_value(reg, false) {
                                    base_reg_val = val as i64;
                                    if (base_reg_val & self.pointer_mask) == word_offset {
                                        op_index = i;
                                    }
                                    offset_residue_neg = offset_residue_neg.wrapping_sub(base_reg_val);
                                    offset_residue_pos = offset_residue_pos.wrapping_sub(base_reg_val);
                                }
                            }
                            _ => {}
                        }
                    }
                    if offset_residue_neg == 0 || offset_residue_pos == 0 {
                        op_index = i;
                        break;
                    }
                    if op_index == RefType::MNEMONIC && i == num_operands - 1 {
                        op_index = i;
                    }
                }
            }
        }
        op_index
    }

    /// Check if the current register value and `word_offset` are off by just the low-bit.
    ///
    /// Port of `checkOffByOne(Register, long)`.
    fn check_off_by_one(&self, v_context: &VarnodeContext, reg: Option<&Register>, word_offset: i64) -> bool {
        let Some(reg) = reg else { return false };
        let Some(val) = v_context.get_value(reg, false) else { return false };
        let lval = (val as i64) & self.pointer_mask;
        lval == word_offset || (lval ^ word_offset) == 1
    }
}
