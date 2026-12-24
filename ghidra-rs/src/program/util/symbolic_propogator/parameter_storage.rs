//! The parameters of a function with a known signature, as `SymbolicPropogator.addParamReferences`
//! reads them: each one's data type (as the signature names it) and the storage the function's
//! calling convention gives it.
//!
//! Java asks the `Function` for `getParameters()` (the formal parameters, with the `this` and
//! hidden-return auto-parameters inserted by the calling convention) and for each `Parameter`'s
//! `getDataType()`/`getVariableStorage()`. Here the signature is the function store's
//! [`StoredSignature`](crate::program::database::function::StoredSignature) and the storage is
//! the calling convention's assignment for the types the signature names
//! (`PrototypeModel.assignParameterStorage`, the same assignment `Function.getParameters` uses
//! for a function that does not keep custom storage).

use std::sync::Arc;

use super::*;

use crate::program::database::function::FunctionRecord;
use crate::program::model::data::abstract_float_data_type::get_float_data_type;
use crate::program::model::data::abstract_integer_data_type::get_unsigned_data_type;
use crate::program::model::data::built_in_data_type_manager::BuiltInDataTypeManager;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::data::default_data_type::DefaultDataType;
use crate::program::model::data::function_definition_value::{NamedTypeDefinition, NamedTypeKind, SignatureDataType};
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::data::undefined::get_undefined_data_type;
use crate::program::model::data::void_data_type::VoidDataType;
use crate::program::model::lang::PrototypePieces;
use crate::program::model::listing::variable_storage::VariableStorage;
use crate::program::model::pcode::Varnode;
use crate::program::model::symbol::{SourceType, SymbolTable as _};
use crate::program::seam_stubs::VarnodeListStorage;

/// How far a typedef chain is followed before it is taken for a cycle.
const MAX_TYPEDEF_DEPTH: usize = 32;

/// What a function's signature says about the function, as the parameter pass reads it.
pub(super) struct KnownSignature {
    /// `getSignatureSource() != SourceType.DEFAULT`.
    pub signature_assigned: bool,
    /// `hasVarArgs()`.
    pub has_var_args: bool,
    /// The function's parent namespace is a class (`parentNamespace instanceof GhidraClass`).
    pub in_class: bool,
    /// `getReturnType()`.
    pub return_type: SignatureDataType,
    /// The formal parameters' types, without the auto-parameters.
    pub formals: Vec<SignatureDataType>,
}

/// One parameter of a function: its type as the signature names it (an auto-parameter is a
/// pointer) and its storage.
pub(super) struct KnownParameter {
    /// The parameter's data type, as `Parameter.getDataType()` is.
    pub data_type: SignatureDataType,
    /// The parameter's storage.
    pub storage: Box<dyn VariableStorage>,
}

impl SymbolicPropogator {
    /// The signature the function store holds for `func`.
    pub(super) fn known_signature(&self, func: &FunctionRecord) -> KnownSignature {
        let in_class = {
            let symbols = self.program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            func.symbol_id()
                .and_then(|id| symbols.get_symbol(id).ok().flatten())
                .and_then(|symbol| symbols.get_symbol(symbol.get_parent_id()).ok().flatten())
                .is_some_and(|parent| parent.get_symbol_type() == crate::program::model::symbol::SymbolType::Class)
        };
        let functions = self.program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let id = func.id();
        let signature = functions.signature(id);
        KnownSignature {
            signature_assigned: functions.signature_source(id) != SourceType::Default,
            has_var_args: signature.is_some_and(|s| s.has_var_args),
            in_class,
            return_type: signature.map_or(SignatureDataType::Default, |s| s.return_type.clone()),
            formals: signature.map(|s| s.parameters.iter().map(|p| p.data_type.clone()).collect()).unwrap_or_default(),
        }
    }

    /// `Function.getParameters()` for the function with `signature` under `conv`: the formal
    /// parameters, with the `this` pointer and the hidden return pointer the convention adds,
    /// each with the storage the convention assigns.
    pub(super) fn known_parameters(&self, conv: &PrototypeModel, signature: &KnownSignature) -> Vec<KnownParameter> {
        let dtm: &dyn DataTypeManager = BuiltInDataTypeManager::get_data_type_manager();

        let mut types: Vec<Arc<dyn DataType>> = vec![self.storage_type_of(&signature.return_type, 0)];
        types.extend(signature.formals.iter().map(|formal| self.storage_type_of(formal, 0)));
        // explicit support for the auto `this` parameter: a pointer must be injected to obtain the
        // storage assignment
        let injected_this: Option<Arc<dyn DataType>> = conv.has_this_pointer().then(|| self.pointer_type());
        let proto = PrototypePieces::from_old_list(None, &types, injected_this);
        let mut pieces = Vec::new();
        conv.assign_parameter_storage(&proto, dtm, &mut pieces, true);

        let mut formals = signature.formals.iter();
        let mut parameters = Vec::new();
        // the first piece is the return value's
        for piece in pieces.into_iter().skip(1) {
            let data_type = if piece.is_this_pointer || piece.hidden_return_ptr {
                SignatureDataType::Pointer { target: None, length: self.pointer_size }
            } else {
                match formals.next() {
                    Some(formal) => formal.clone(),
                    None => SignatureDataType::Default,
                }
            };
            let length = piece.data_type.as_ref().map_or(0, |t| t.get_length());
            let storage: Box<dyn VariableStorage> = match (&piece.join_pieces, &piece.address) {
                (Some(join), _) => Box::new(VarnodeListStorage(join.clone())),
                (None, Some(address)) if length > 0 => Box::new(VarnodeListStorage(vec![Varnode::new(address.clone(), length)])),
                _ => continue,
            };
            parameters.push(KnownParameter { data_type, storage });
        }
        parameters
    }

    /// The storage `conv` assigns a return value of `return_type`
    /// (`Function.getReturn().getVariableStorage()` of a function whose return storage is not custom).
    pub(super) fn dynamic_return_varnodes(&self, conv: &PrototypeModel, return_type: &SignatureDataType) -> Vec<Varnode> {
        let program: &dyn Program = &*self.program;
        let dtm: &dyn DataTypeManager = BuiltInDataTypeManager::get_data_type_manager();
        let proto = PrototypePieces::with_out_type(None, Some(self.storage_type_of(return_type, 0)));
        let mut pieces = Vec::new();
        let Some(output_params) = conv.get_output_params() else { return Vec::new() };
        output_params.assign_map(&proto, dtm, &mut pieces, false);
        pieces
            .first_mut()
            .map(|piece| piece.get_variable_storage(program))
            .filter(|storage| storage.is_valid())
            .map(|storage| storage.get_varnodes())
            .unwrap_or_default()
    }

    /// A pointer to undefined data of the program's pointer size.
    fn pointer_type(&self) -> Arc<dyn DataType> {
        Arc::new(
            PointerDataType::new_with(Some(DefaultDataType::data_type()), self.pointer_size, None)
                .expect("a pointer to undefined data is valid"),
        )
    }

    /// The type of `data_type` as far as the storage assignment sees it: what metatype and size
    /// it has, by the program's data organization.
    fn storage_type_of(&self, data_type: &SignatureDataType, depth: usize) -> Arc<dyn DataType> {
        let Some(org) = self.compiler_spec.as_ref().map(|spec| spec.get_data_organization()) else {
            return get_undefined_data_type(1);
        };
        let integer = |size: i32| get_unsigned_data_type(size, None);
        match data_type {
            SignatureDataType::Default => DefaultDataType::data_type(),
            SignatureDataType::Bad => get_undefined_data_type(1),
            SignatureDataType::Pointer { length, .. } => {
                Arc::new(PointerDataType::new_with(Some(DefaultDataType::data_type()), *length, None).expect("a pointer to undefined data is valid"))
            }
            // an array parameter is passed as a pointer
            SignatureDataType::Array { .. } => self.pointer_type(),
            SignatureDataType::BuiltIn(name) => {
                let name = name.as_str();
                if let Some(size) = Self::sized_suffix(name, "undefined") {
                    return get_undefined_data_type(size);
                }
                if let Some(size) = Self::sized_suffix(name, "float") {
                    return get_float_data_type(size, None);
                }
                if let Some(bits) = Self::sized_suffix(name, "pointer") {
                    return Arc::new(
                        PointerDataType::new_with(Some(DefaultDataType::data_type()), bits / 8, None)
                            .expect("a pointer to undefined data is valid"),
                    );
                }
                match name {
                    "void" => VoidDataType::data_type(),
                    "float" => get_float_data_type(org.get_float_size(), None),
                    "double" => get_float_data_type(org.get_double_size(), None),
                    "longdouble" => get_float_data_type(org.get_long_double_size(), None),
                    "char" | "uchar" | "schar" | "byte" | "sbyte" | "bool" | "undefined" => integer(1),
                    "short" | "ushort" | "word" | "sword" => integer(org.get_short_size()),
                    "int" | "uint" | "dword" | "sdword" => integer(org.get_integer_size()),
                    "long" | "ulong" => integer(org.get_long_size()),
                    "longlong" | "ulonglong" | "qword" | "sqword" => integer(org.get_long_long_size()),
                    "wchar_t" | "wchar16" | "wchar32" => integer(org.get_wide_char_size()),
                    other => BuiltInDataTypeManager::get_data_type_manager()
                        .get_built_in(other)
                        .unwrap_or_else(|| get_undefined_data_type(1)),
                }
            }
            SignatureDataType::Named { kind, category, name } => {
                if depth >= MAX_TYPEDEF_DEPTH {
                    return get_undefined_data_type(1);
                }
                let definitions = self.program.named_type_definitions();
                match (kind, definitions.get(category, name)) {
                    (_, Some(NamedTypeDefinition::Typedef { target, .. })) => self.storage_type_of(target, depth + 1),
                    (_, Some(NamedTypeDefinition::Enum { length, .. })) => integer(*length),
                    (_, Some(NamedTypeDefinition::Structure(value) | NamedTypeDefinition::Union(value))) => {
                        Arc::new(StructureDataType::new(name.clone(), value.length))
                    }
                    (NamedTypeKind::FunctionDefinition, _) => self.pointer_type(),
                    _ => get_undefined_data_type(1),
                }
            }
        }
    }

    /// The size a built-in name such as `float8` or `undefined4` ends in, for `prefix`.
    fn sized_suffix(name: &str, prefix: &str) -> Option<i32> {
        let digits = name.strip_prefix(prefix)?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    }

    /// The type `data_type` stands for with its typedefs taken off (`TypeDef.getBaseDataType`).
    fn base_signature_type(&self, data_type: &SignatureDataType) -> SignatureDataType {
        let mut current = data_type.clone();
        for _ in 0..MAX_TYPEDEF_DEPTH {
            let SignatureDataType::Named { category, name, .. } = &current else { break };
            match self.program.named_type_definitions().get(category, name) {
                Some(NamedTypeDefinition::Typedef { target, .. }) => current = target.clone(),
                _ => break,
            }
        }
        current
    }

    /// `dataType instanceof Pointer`.
    pub(super) fn is_plain_pointer(data_type: &SignatureDataType) -> bool {
        matches!(data_type, SignatureDataType::Pointer { .. })
    }

    /// `dataType instanceof TypeDef && ((TypeDef) dataType).isPointer()`: the length of the
    /// pointer a typedef stands for.
    pub(super) fn typedef_pointer_length(&self, data_type: &SignatureDataType) -> Option<i32> {
        if !matches!(data_type, SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. }) {
            return None;
        }
        match self.base_signature_type(data_type) {
            SignatureDataType::Pointer { length, .. } => Some(length),
            _ => None,
        }
    }

    /// Whether a parameter that is not a pointer could still hold one: it has an undefined type,
    /// or the `int` type (`Undefined.isUndefined(dataType) || dataType instanceof IntegerDataType`
    /// of the type with its typedefs taken off).
    pub(super) fn could_hold_pointer(&self, data_type: &SignatureDataType) -> bool {
        let base = self.base_signature_type(data_type);
        base.is_undefined() || matches!(&base, SignatureDataType::BuiltIn(name) if name == "int")
    }
}
