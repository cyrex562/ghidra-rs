//! A function's stack frame and its stack variables, as plain data on the function's record in the
//! [`FunctionStore`](crate::program::database::function::FunctionStore).
//!
//! # Rust shape
//!
//! Java's `FunctionStackFrame` (the `StackFrame` of a `FunctionDB`) is a *view*: it holds no state
//! of its own, but asks the function for its stack-storage variables, sorts them by stack offset
//! and works the frame's sizes out from the first and last of them and from the calling
//! convention's base stack-parameter offset. The variables themselves (`LocalVariableDB`,
//! `ParameterDB`) are symbol-backed objects that reach back into the function manager.
//!
//! Here a function's stack-storage variables are values ([`StackVariable`]) in a [`FunctionFrame`]
//! that the function's record owns, kept sorted by offset; nothing refers back. The frame's sizes
//! are computed from those values and a [`FrameGeometry`] (the two facts Java reads from the
//! compiler spec and the calling convention), exactly as `FunctionStackFrame.getLocalSize` and
//! `getParameterSize` do.
//!
//! The stack references that tie operands to stack variables (Java's `StackReference`s in the
//! reference manager, which the reference store here does not hold) are recorded on the frame
//! as [`FrameStackReference`]s: they are what makes a variable "referenced" for
//! `NewFunctionStackAnalysisCmd`'s `getReferencesTo(variable)` test.
//!
//! # Not here yet
//!
//! Variable comments and compound storage. (A local variable with register or other
//! non-stack storage and its first-use offset is a [`StorageLocal`], kept on the function's
//! record next to the frame.) A stack variable's
//! data type is either `undefined`/`undefinedN` (what analysis creates) or a named type
//! ([`FrameDataType::Defined`]) that analysis treats as user-chosen and leaves alone.

use crate::program::model::address::Address;
use crate::program::model::listing::function::{DEFAULT_LOCAL_PREFIX, DEFAULT_LOCAL_RESERVED_PREFIX, DEFAULT_PARAM_PREFIX};
use crate::program::model::symbol::SourceType;

/// A local variable whose storage is not in the stack frame (`LocalVariableImpl` with register
/// storage), with the offset from the function's entry at which that storage becomes valid
/// (`Variable.getFirstUseOffset`). `LocalSymbolMap.grabFromFunction` sends it to the decompiler
/// as a name-locked symbol mapped at its storage and used from `entry + first_use_offset`.
///
/// The store keeps one varnode per variable (as it does for committed parameter storage).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageLocal {
    /// The variable's name.
    pub name: String,
    /// The variable's data type.
    pub data_type: FrameDataType,
    /// The variable's storage: the address space by name, the offset in it, and the size.
    pub storage: crate::program::database::function::function_store::StorageVarnode,
    /// `Variable.getFirstUseOffset`: the offset from the function's entry point where the
    /// storage starts to hold the variable.
    pub first_use_offset: i32,
    /// `Variable.getSource`.
    pub source: SourceType,
}

impl StorageLocal {
    /// `Undefined.isUndefined(variable.getDataType())`.
    pub fn is_undefined(&self) -> bool {
        self.data_type == FrameDataType::Undefined
    }

    /// `VariableStorage.intersects`: the two storages share a byte of one space.
    pub fn intersects(&self, space: &str, offset: u64, size: u32) -> bool {
        let (a, b) = (&self.storage, (offset, offset.saturating_add(u64::from(size.max(1))) - 1));
        a.space == space && a.offset <= b.1 && b.0 <= a.offset.saturating_add(u64::from(a.size.max(1))) - 1
    }
}

/// The data type of a stack variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameDataType {
    /// `Undefined.getUndefinedDataType(length)`: `undefined1`..`undefined8`, or an array of
    /// `undefined1` for longer variables.
    Undefined,
    /// A named, defined data type (its path name). Analysis never touches a variable with one.
    Defined(String),
}

/// Whether a stack variable is a local or a parameter (Java's `LocalVariable` vs `Parameter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackVariableKind {
    /// A local variable.
    Local,
    /// A parameter passed on the stack.
    Parameter,
}

/// A variable whose storage is a range of the function's stack frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackVariable {
    offset: i32,
    length: i32,
    data_type: FrameDataType,
    name: Option<String>,
    source: SourceType,
    kind: StackVariableKind,
}

impl StackVariable {
    /// A variable of `length` bytes at stack `offset` with no name (a default name is computed
    /// from its place in the frame: [`FunctionFrame::variable_name`]).
    pub fn new(kind: StackVariableKind, offset: i32, length: i32, data_type: FrameDataType, source: SourceType) -> Self {
        StackVariable { offset, length, data_type, name: None, source, kind }
    }

    /// `Variable.getStackOffset`.
    pub fn offset(&self) -> i32 {
        self.offset
    }

    /// `Variable.getLength`.
    pub fn length(&self) -> i32 {
        self.length
    }

    /// The offset of the last byte of the variable.
    pub fn last_offset(&self) -> i32 {
        self.offset + self.length - 1
    }

    /// `Variable.getDataType`.
    pub fn data_type(&self) -> &FrameDataType {
        &self.data_type
    }

    /// `Undefined.isUndefined(variable.getDataType())`.
    pub fn is_undefined(&self) -> bool {
        self.data_type == FrameDataType::Undefined
    }

    /// The name of the variable's data type, as Ghidra prints it: `undefined4`,
    /// `undefined1[12]`, or the defined type's name.
    pub fn data_type_name(&self) -> String {
        match &self.data_type {
            FrameDataType::Undefined if (1..=8).contains(&self.length) => format!("undefined{}", self.length),
            FrameDataType::Undefined if self.length > 8 => format!("undefined1[{}]", self.length),
            FrameDataType::Undefined => "undefined".to_string(),
            FrameDataType::Defined(name) => name.clone(),
        }
    }

    /// The name the user (or an importer) gave the variable; `None` while it has its default
    /// name.
    pub fn explicit_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// `Variable.getSource`.
    pub fn source(&self) -> SourceType {
        self.source
    }

    /// Whether this is a [`Local`](StackVariableKind::Local) or a
    /// [`Parameter`](StackVariableKind::Parameter).
    pub fn kind(&self) -> StackVariableKind {
        self.kind
    }

    /// `variable instanceof Parameter`.
    pub fn is_parameter(&self) -> bool {
        self.kind == StackVariableKind::Parameter
    }

    /// Whether the stack ranges of two variables share a byte (`VariableStorage.intersects`).
    pub fn intersects(&self, other: &StackVariable) -> bool {
        self.offset <= other.last_offset() && other.offset <= self.last_offset()
    }

    /// Names the variable (an explicit name; `None` returns it to its default).
    pub fn set_name(&mut self, name: Option<String>, source: SourceType) {
        self.name = name;
        self.source = source;
    }
}

/// An operand-to-stack-offset reference (Java's `StackReference`) belonging to a function's
/// frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameStackReference {
    /// The address of the instruction holding the operand.
    pub from: Address,
    /// The operand index.
    pub op_index: i32,
    /// The stack offset the operand refers to.
    pub offset: i32,
}

/// Why a variable could not be added to a frame.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The variable's storage overlaps an existing variable's (Java's
    /// `VariableSizeException`/`DuplicateNameException` on a storage conflict).
    #[error("Variable storage conflicts with {0}")]
    Conflict(String),
    /// A variable needs a positive length.
    #[error("Variable length must be positive")]
    EmptyVariable,
}

/// The two facts a frame's sizes depend on, which Java reads from the program's compiler spec
/// and the function's calling convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameGeometry {
    /// `CompilerSpec.stackGrowsNegative`.
    pub grows_negative: bool,
    /// `VariableUtilities.getBaseStackParamOffset(function)`: the offset of the first stack
    /// parameter, or `None` when the calling convention is unknown.
    pub base_param_offset: Option<i32>,
}

impl FrameGeometry {
    /// `StackFrame.getParameterOffset`: the base parameter offset, or
    /// [`UNKNOWN_PARAM_OFFSET`](crate::program::model::listing::UNKNOWN_PARAM_OFFSET).
    pub fn parameter_offset(&self) -> i32 {
        self.base_param_offset.unwrap_or(crate::program::model::listing::UNKNOWN_PARAM_OFFSET)
    }

    /// `StackFrame.isParameterOffset`: whether `offset` is in the parameter area.
    pub fn is_parameter_offset(&self, offset: i32) -> bool {
        let param_offset = self.parameter_offset();
        if self.grows_negative {
            offset >= param_offset
        } else {
            offset <= param_offset
        }
    }
}

/// A function's stack frame: its stack variables sorted by offset, and the stack references that
/// use them. See the module docs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionFrame {
    variables: Vec<StackVariable>,
    references: Vec<FrameStackReference>,
    return_address_offset: i32,
    leading_parameters: usize,
}

impl FunctionFrame {
    /// An empty frame.
    pub fn new() -> Self {
        Self::default()
    }

    /// The frame's stack variables, by ascending stack offset (`StackFrame.getStackVariables`).
    pub fn variables(&self) -> &[StackVariable] {
        &self.variables
    }

    /// The local variables (`StackFrame.getLocals`), by ascending offset.
    pub fn locals(&self) -> impl Iterator<Item = &StackVariable> + '_ {
        self.variables.iter().filter(|v| !v.is_parameter())
    }

    /// The parameters on the stack (`StackFrame.getParameters`), by ascending offset.
    pub fn parameters(&self) -> impl Iterator<Item = &StackVariable> + '_ {
        self.variables.iter().filter(|v| v.is_parameter())
    }

    /// `StackFrame.getVariableContaining`: the variable whose range contains `offset`.
    pub fn variable_containing(&self, offset: i32) -> Option<&StackVariable> {
        let index = self.variables.partition_point(|v| v.offset <= offset).checked_sub(1)?;
        let variable = &self.variables[index];
        (variable.last_offset() >= offset).then_some(variable)
    }

    /// Adds a variable (`Function.addLocalVariable` for a local; the variable in the parameter
    /// area for a parameter).
    ///
    /// # Errors
    /// [`FrameError::Conflict`] when its storage overlaps an existing variable's;
    /// [`FrameError::EmptyVariable`] for a zero or negative length.
    pub fn add_variable(&mut self, variable: StackVariable) -> Result<(), FrameError> {
        if variable.length <= 0 {
            return Err(FrameError::EmptyVariable);
        }
        if let Some(existing) = self.variables.iter().find(|v| v.intersects(&variable)) {
            return Err(FrameError::Conflict(format!("existing variable at stack offset {}", existing.offset)));
        }
        let index = self.variables.partition_point(|v| v.offset < variable.offset);
        self.variables.insert(index, variable);
        Ok(())
    }

    /// `Function.removeVariable`: removes the variable at exactly `offset`; false if there is
    /// none.
    pub fn remove_variable(&mut self, offset: i32) -> bool {
        match self.variables.iter().position(|v| v.offset == offset) {
            Some(index) => {
                self.variables.remove(index);
                true
            }
            None => false,
        }
    }

    /// Replaces the frame's parameters by `parameters` (sorted by offset), leaving locals alone.
    /// Parameters of the new list that overlap a local are dropped, as the storage cannot be
    /// both. Parameters may overlap each other: a parameter in compound storage (o32's
    /// `Stack[0x10]:8,a3:4,a2:4`) is a variable of its full length at its stack offset
    /// (`VariableStorage.getStackOffset`), and the next parameter starts inside that length.
    pub fn replace_parameters(&mut self, parameters: Vec<StackVariable>) {
        self.variables.retain(|v| !v.is_parameter());
        for parameter in parameters {
            if parameter.length <= 0 || self.variables.iter().any(|v| !v.is_parameter() && v.intersects(&parameter)) {
                continue;
            }
            let index = self.variables.partition_point(|v| v.offset <= parameter.offset);
            self.variables.insert(index, parameter);
        }
    }

    /// The number of the function's parameters that come before its stack parameters, those the
    /// calling convention passes in registers. A parameter's default name is `param_<n>` for its
    /// place among *all* of the function's parameters, so the first stack parameter of a function
    /// with four register parameters is `param_5`. Zero until a signature is committed
    /// ([`set_leading_parameters`](Self::set_leading_parameters)).
    pub fn leading_parameters(&self) -> usize {
        self.leading_parameters
    }

    /// Records [`leading_parameters`](Self::leading_parameters).
    pub fn set_leading_parameters(&mut self, count: usize) {
        self.leading_parameters = count;
    }

    /// The stack references recorded on the frame.
    pub fn references(&self) -> &[FrameStackReference] {
        &self.references
    }

    /// `ReferenceManager.addStackReference`: records the reference, replacing one already there
    /// for the same operand.
    pub fn add_reference(&mut self, reference: FrameStackReference) {
        self.references.retain(|r| !(r.from == reference.from && r.op_index == reference.op_index));
        self.references.push(reference);
    }

    /// The stack reference on the operand `op_index` of the instruction at `from`, if any
    /// (`Instruction.getPrimaryReference` restricted to stack references).
    pub fn reference_at(&self, from: &Address, op_index: i32) -> Option<&FrameStackReference> {
        self.references.iter().find(|r| &r.from == from && r.op_index == op_index)
    }

    /// `ReferenceManager.getReferencedVariable`: the variable the reference's offset falls in.
    pub fn referenced_variable(&self, reference: &FrameStackReference) -> Option<&StackVariable> {
        self.variable_containing(reference.offset)
    }

    /// `getReferencesTo(variable).length != 0`: whether any stack reference lands in the
    /// variable's range.
    pub fn has_references_to(&self, variable: &StackVariable) -> bool {
        self.references.iter().any(|r| r.offset >= variable.offset && r.offset <= variable.last_offset())
    }

    /// The offset of the return address (`Function.getReturnAddressOffset`).
    pub fn return_address_offset(&self) -> i32 {
        self.return_address_offset
    }

    /// `StackFrame.setReturnAddressOffset`.
    pub fn set_return_address_offset(&mut self, offset: i32) {
        self.return_address_offset = offset;
    }

    /// The name of `variable`: its explicit name, else the default name for its place in the
    /// frame: `param_<n>` for the n-th parameter, counting the register parameters before the
    /// stack ones ([`leading_parameters`](Self::leading_parameters)), the stack ones in ascending
    /// offset order for a stack that grows positive, descending for one that grows negative;
    /// `local_<hex>` for a local, with
    /// `local_res` for a local in the reserved area on the parameter side of the frame
    /// (`SymbolUtilities.getDefaultLocalName`).
    pub fn variable_name(&self, variable: &StackVariable, geometry: &FrameGeometry) -> String {
        if let Some(name) = &variable.name {
            return name.clone();
        }
        if variable.is_parameter() {
            let parameters: Vec<&StackVariable> = self.parameters().collect();
            let position = parameters.iter().position(|p| p.offset == variable.offset).unwrap_or(0);
            let ordinal = if geometry.grows_negative { position } else { parameters.len() - 1 - position };
            return format!("{DEFAULT_PARAM_PREFIX}{}", self.leading_parameters + ordinal + 1);
        }
        let reserved = if geometry.grows_negative { variable.offset >= 0 } else { variable.offset < 0 };
        let prefix = if reserved { DEFAULT_LOCAL_RESERVED_PREFIX } else { DEFAULT_LOCAL_PREFIX };
        format!("{prefix}{:x}", variable.offset.unsigned_abs())
    }

    /// `StackFrame.getLocalSize`: the bytes of the frame below the parameters (for a stack that
    /// grows negative), counted from the base parameter offset.
    pub fn local_size(&self, geometry: &FrameGeometry) -> i32 {
        let base_offset = geometry.base_param_offset.unwrap_or(0);
        if geometry.grows_negative {
            return match self.variables.first() {
                Some(first) if !first.is_parameter() => {
                    let offset = first.offset.min(0);
                    base_offset - offset
                }
                _ => base_offset,
            };
        }
        match self.variables.last() {
            None => -base_offset,
            Some(last) if !last.is_parameter() => last.offset.max(0) - base_offset + last.length,
            Some(_) => -base_offset,
        }
    }

    /// `StackFrame.getParameterSize`: the bytes of stack parameters.
    pub fn parameter_size(&self, geometry: &FrameGeometry) -> i32 {
        let base_offset = geometry.base_param_offset.unwrap_or(0);
        if geometry.grows_negative {
            return match self.variables.last() {
                Some(last) if last.is_parameter() => last.offset - base_offset + last.length,
                _ => 0,
            };
        }
        match self.variables.first() {
            Some(first) if first.is_parameter() => base_offset - first.offset,
            _ => 0,
        }
    }

    /// `StackFrame.getFrameSize`.
    pub fn frame_size(&self, geometry: &FrameGeometry) -> i32 {
        self.parameter_size(geometry) + self.local_size(geometry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEGATIVE: FrameGeometry = FrameGeometry { grows_negative: true, base_param_offset: Some(8) };
    const POSITIVE: FrameGeometry = FrameGeometry { grows_negative: false, base_param_offset: Some(4) };

    fn local(offset: i32, length: i32) -> StackVariable {
        StackVariable::new(StackVariableKind::Local, offset, length, FrameDataType::Undefined, SourceType::Default)
    }

    fn param(offset: i32, length: i32) -> StackVariable {
        StackVariable::new(StackVariableKind::Parameter, offset, length, FrameDataType::Undefined, SourceType::Default)
    }

    #[test]
    fn variables_stay_sorted_and_conflicts_are_refused() {
        let mut frame = FunctionFrame::new();
        frame.add_variable(local(-4, 4)).unwrap();
        frame.add_variable(local(-16, 8)).unwrap();
        frame.add_variable(local(-8, 4)).unwrap();
        let offsets: Vec<i32> = frame.variables().iter().map(StackVariable::offset).collect();
        assert_eq!(offsets, vec![-16, -8, -4]);

        assert!(matches!(frame.add_variable(local(-10, 4)), Err(FrameError::Conflict(_))));
        assert_eq!(frame.add_variable(local(0, 0)), Err(FrameError::EmptyVariable));
        assert_eq!(frame.variable_containing(-12).map(StackVariable::offset), Some(-16));
        assert_eq!(frame.variable_containing(-17).map(StackVariable::offset), None);
        assert!(frame.remove_variable(-8));
        assert!(!frame.remove_variable(-8));
    }

    #[test]
    fn local_size_counts_from_the_base_parameter_offset_when_the_stack_grows_negative() {
        let mut frame = FunctionFrame::new();
        // no variables: just the return address and saved area below the parameters
        assert_eq!(frame.local_size(&NEGATIVE), 8);
        assert_eq!(frame.parameter_size(&NEGATIVE), 0);
        frame.add_variable(local(-16, 8)).unwrap();
        frame.add_variable(local(-4, 4)).unwrap();
        assert_eq!(frame.local_size(&NEGATIVE), 24);
        frame.add_variable(param(8, 8)).unwrap();
        assert_eq!(frame.parameter_size(&NEGATIVE), 8);
        assert_eq!(frame.frame_size(&NEGATIVE), 32);
        // a base offset of 0 (the process-entry convention)
        let entry = FrameGeometry { grows_negative: true, base_param_offset: Some(0) };
        assert_eq!(frame.local_size(&entry), 16);
    }

    #[test]
    fn positive_growth_measures_from_the_top_variable() {
        let mut frame = FunctionFrame::new();
        assert_eq!(frame.local_size(&POSITIVE), -4);
        frame.add_variable(local(0, 4)).unwrap();
        frame.add_variable(local(4, 8)).unwrap();
        assert_eq!(frame.local_size(&POSITIVE), 4 - 4 + 8);
        frame.add_variable(param(-8, 4)).unwrap();
        assert_eq!(frame.parameter_size(&POSITIVE), 4 + 8);
    }

    #[test]
    fn default_names_follow_the_frame_layout() {
        let mut frame = FunctionFrame::new();
        frame.add_variable(local(-12, 4)).unwrap();
        frame.add_variable(local(4, 4)).unwrap();
        frame.add_variable(param(8, 4)).unwrap();
        frame.add_variable(param(16, 4)).unwrap();
        let names: Vec<String> = frame.variables().iter().map(|v| frame.variable_name(v, &NEGATIVE)).collect();
        assert_eq!(names, vec!["local_c", "local_res4", "param_1", "param_2"]);
        assert_eq!(frame.variables()[0].data_type_name(), "undefined4");
    }

    #[test]
    fn a_stack_parameter_is_named_after_its_place_among_all_the_parameters() {
        let mut frame = FunctionFrame::new();
        frame.add_variable(param(40, 8)).unwrap();
        frame.add_variable(param(48, 8)).unwrap();
        assert_eq!(frame.leading_parameters(), 0);
        // four parameters in registers come first
        frame.set_leading_parameters(4);
        assert_eq!(frame.leading_parameters(), 4);
        let names: Vec<String> = frame.variables().iter().map(|v| frame.variable_name(v, &NEGATIVE)).collect();
        assert_eq!(names, vec!["param_5", "param_6"]);
        // a name given to a variable is kept
        let mut named = param(56, 8);
        named.set_name(Some("count".to_string()), SourceType::UserDefined);
        frame.add_variable(named).unwrap();
        assert_eq!(frame.variable_name(&frame.variables()[2], &NEGATIVE), "count");
    }

    #[test]
    fn references_replace_by_operand_and_find_their_variable() {
        let space = crate::program::model::address::AddressSpace::new(
            "ram",
            64,
            1,
            crate::program::model::address::AddressSpaceType::Ram,
            0,
        );
        let at = Address::new(space, 0x1000);
        let mut frame = FunctionFrame::new();
        frame.add_variable(local(-8, 8)).unwrap();
        frame.add_reference(FrameStackReference { from: at.clone(), op_index: 0, offset: -8 });
        frame.add_reference(FrameStackReference { from: at.clone(), op_index: 0, offset: -4 });
        assert_eq!(frame.references().len(), 1);
        let reference = frame.reference_at(&at, 0).unwrap().clone();
        assert_eq!(frame.referenced_variable(&reference).map(StackVariable::offset), Some(-8));
        assert!(frame.has_references_to(&frame.variables()[0]));
        assert!(frame.reference_at(&at, 1).is_none());
    }
}
