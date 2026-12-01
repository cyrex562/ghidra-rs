//! Port of `ghidra.program.util.ContextEvaluatorAdapter`.
//!
//! The default behavior implementation of [`ContextEvaluator`] passed to
//! [`SymbolicPropogator`](crate::program::util::symbolic_propogator::SymbolicPropogator): it
//! never stops evaluation, accepts no references or constants (so none are created), assumes no
//! values and follows false conditional branches. Java's callers subclass it and override what
//! they need; in Rust, wrap it and forward the methods that keep the default.

use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::Instruction;
use crate::program::model::pcode::Varnode;
use crate::program::model::symbol::RefType;
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::program::util::varnode_context::VarnodeContext;

/// Default behavior implementation of [`ContextEvaluator`].
///
/// Port of `ghidra.program.util.ContextEvaluatorAdapter`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ContextEvaluatorAdapter;

impl ContextEvaluatorAdapter {
    /// An adapter with the default behavior.
    pub fn new() -> Self {
        ContextEvaluatorAdapter
    }
}

impl ContextEvaluator for ContextEvaluatorAdapter {
    fn evaluate_context_before(&mut self, _context: &mut VarnodeContext, _instr: &dyn Instruction) -> bool {
        false
    }

    fn evaluate_context(&mut self, _context: &mut VarnodeContext, _instr: &dyn Instruction) -> bool {
        false
    }

    fn evaluate_reference(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        _address: &Address,
        _size: i32,
        _data_type: Option<&dyn DataType>,
        _ref_type: RefType,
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
        _data_type: Option<&dyn DataType>,
        _ref_type: RefType,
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

    fn unknown_value(
        &mut self,
        _context: &mut VarnodeContext,
        _instruction: &dyn Instruction,
        _node: &Varnode,
    ) -> Option<i64> {
        None
    }

    fn follow_false_conditional_branches(&self) -> bool {
        true
    }

    fn evaluate_symbolic_reference(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _address: &Address,
    ) -> bool {
        false
    }

    fn allow_access(&mut self, _context: &mut VarnodeContext, _addr: &Address) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType};
    use crate::program::model::listing::instruction::tests::mock_instruction;
    use crate::program::util::varnode_context::tests::x86_context;

    fn address(offset: i64) -> Address {
        Address::new(AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1), offset)
    }

    #[test]
    fn adapter_has_the_java_defaults() {
        let Some(mut context) = x86_context() else { return };
        let instr = mock_instruction(address(0x1000), address(0x1000));
        let mut adapter = ContextEvaluatorAdapter::new();
        let evaluator: &mut dyn ContextEvaluator = &mut adapter;
        let target = address(0x2000);

        assert!(!evaluator.evaluate_context_before(&mut context, instr.as_ref()));
        assert!(!evaluator.evaluate_context(&mut context, instr.as_ref()));
        assert!(!evaluator.evaluate_reference(&mut context, instr.as_ref(), 0, &target, 4, None, RefType::Data));
        assert_eq!(evaluator.evaluate_constant(&mut context, instr.as_ref(), 0, &target, 4, None, RefType::Data), None);
        assert!(!evaluator.evaluate_destination(&mut context, instr.as_ref()));
        let node = Varnode::new(address(0), 4);
        assert!(!evaluator.evaluate_return(&node, &mut context, instr.as_ref()));
        assert_eq!(evaluator.unknown_value(&mut context, instr.as_ref(), &node), None);
        assert!(evaluator.follow_false_conditional_branches());
        assert!(!evaluator.evaluate_symbolic_reference(&mut context, instr.as_ref(), &target));
        assert!(!evaluator.allow_access(&mut context, &target));
    }
}
