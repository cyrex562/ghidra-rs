//! The data types a DWARF import places in the program's listing.
//!
//! Java's `DWARFDataTypeManager` converts each DIE to a `DataType` object and commits it to the
//! program's data type manager, and `DWARFFunctionImporter.outputGlobal` creates a global
//! variable's data with that object. Here the importer's types are [`SignatureDataType`] values
//! over a [`NamedTypeStore`] of what each name stands for (see
//! [`DWARFDataTypeManager`](super::dwarf_data_type_manager::DWARFDataTypeManager)), so
//! [`DataTypeRealizer`] builds the `DataType` objects the listing holds from them: the
//! built-in, typedef, pointer, array, structure, union, enum and function definition the value
//! names, with each structure or union carrying its components.
//!
//! A structure reached again while it is being built (a pointer in one of its own members) is
//! left as an empty structure of its name and length, as a pointer to a type only names it; the
//! decompiler is given the full body from the named type store.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::built_in_data_type_manager::BuiltInDataTypeManager;
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::data::default_data_type::DefaultDataType;
use crate::program::model::data::enum_data_type::EnumDataType;
use crate::program::model::data::enum_::Enum;
use crate::program::model::data::function_definition::FunctionDefinition;
use crate::program::model::data::function_definition_data_type::FunctionDefinitionDataType;
use crate::program::model::data::function_definition_value::{
    CompositeValue, FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, SignatureDataType,
};
use crate::program::model::data::named_type_store::NamedTypeStore;
use crate::program::model::data::parameter_definition::ParameterDefinition;
use crate::program::model::data::parameter_definition_impl::ParameterDefinitionImpl;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::structure::Structure;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::data::typedef_data_type::TypedefDataType;
use crate::program::model::data::undefined1_data_type::Undefined1DataType;
use crate::program::model::data::union_data_type::UnionDataType;
use crate::program::model::data::void_data_type::VoidDataType;

/// A data type manager that is only a data organization: what the language dependent built-ins
/// (`long`, `wchar_t`, an unsized pointer) take their length from.
struct OrganizationManager(Arc<DataOrganizationImpl>);

impl DataTypeManager for OrganizationManager {
    fn get_data_organization(&self) -> Arc<DataOrganizationImpl> {
        Arc::clone(&self.0)
    }
}

/// Builds `DataType` objects from the [`SignatureDataType`] values of a DWARF import. See the
/// module docs.
pub struct DataTypeRealizer {
    named: NamedTypeStore,
    manager: OrganizationManager,
    /// The composites built so far, by category path and name.
    built: RefCell<HashMap<(String, String), Arc<dyn DataType>>>,
    /// The composites being built, whose pointers to themselves are left empty.
    building: RefCell<HashSet<(String, String)>>,
}

impl DataTypeRealizer {
    /// A realizer over what the named types of `named` stand for, with the lengths of the data
    /// organization `organization`.
    pub fn new(named: NamedTypeStore, organization: Arc<DataOrganizationImpl>) -> Self {
        DataTypeRealizer {
            named,
            manager: OrganizationManager(organization),
            built: RefCell::new(HashMap::new()),
            building: RefCell::new(HashSet::new()),
        }
    }

    /// The `DataType` the value stands for; `None` when a type it names has no definition or
    /// cannot be made (a typedef of `void`, an unknown built-in).
    pub fn realize(&self, data_type: &SignatureDataType) -> Option<Arc<dyn DataType>> {
        match data_type {
            SignatureDataType::Default | SignatureDataType::Bad => Some(DefaultDataType::data_type()),
            SignatureDataType::BuiltIn(name) => self.built_in(name),
            SignatureDataType::Pointer { target, length } => {
                let target = match target {
                    Some(target) => Some(self.realize(target)?),
                    None => None,
                };
                // an unsized pointer takes the pointer size of its data organization
                let length = if *length == self.manager.0.get_pointer_size() { -1 } else { *length };
                PointerDataType::new_with(target, length, None).ok().map(|p| Arc::new(p) as Arc<dyn DataType>)
            }
            SignatureDataType::Array { element, count } => {
                let element = self.realize(element)?;
                ArrayDataType::new(element, *count).ok().map(|a| Arc::new(a) as Arc<dyn DataType>)
            }
            SignatureDataType::Named { kind, category, name } => self.named_type(*kind, category, name),
        }
    }

    /// A built-in by the name the DWARF types use (`undefinedN` of more than 8 bytes is an array
    /// of `undefined1`).
    fn built_in(&self, name: &str) -> Option<Arc<dyn DataType>> {
        if name == "void" {
            return Some(VoidDataType::data_type());
        }
        if let Some(built_in) = BuiltInDataTypeManager::get_data_type_manager().get_built_in(name) {
            return Some(if built_in.has_language_dependant_length() {
                Arc::from(built_in.clone_data_type(&self.manager))
            } else {
                built_in
            });
        }
        let length: i32 = name.strip_prefix("undefined")?.parse().ok()?;
        ArrayDataType::new(Undefined1DataType::data_type(), length).ok().map(|a| Arc::new(a) as Arc<dyn DataType>)
    }

    fn category(category: &str) -> CategoryPath {
        if category.is_empty() || category == "/" {
            ROOT.clone()
        } else {
            CategoryPath::parse(category).unwrap_or_else(|_| ROOT.clone())
        }
    }

    fn named_type(&self, kind: NamedTypeKind, category: &str, name: &str) -> Option<Arc<dyn DataType>> {
        let key = (category.to_string(), name.to_string());
        if let Some(done) = self.built.borrow().get(&key) {
            return Some(Arc::clone(done));
        }
        let Some(definition) = self.named.get_or_by_name(category, name).cloned() else {
            // a type only declared (`struct S;`) is a structure or union with no components
            return match kind {
                NamedTypeKind::Structure | NamedTypeKind::Union => {
                    let empty = CompositeValue { length: 0, alignment: 1, components: Vec::new() };
                    let definition = if kind == NamedTypeKind::Union {
                        NamedTypeDefinition::Union(empty)
                    } else {
                        NamedTypeDefinition::Structure(empty)
                    };
                    self.empty_composite(kind, &definition, category, name)
                }
                _ => None,
            };
        };
        let is_composite = matches!(definition, NamedTypeDefinition::Structure(_) | NamedTypeDefinition::Union(_));
        if is_composite && self.building.borrow().contains(&key) {
            return self.empty_composite(kind, &definition, category, name);
        }
        if is_composite {
            self.building.borrow_mut().insert(key.clone());
        }
        let built = self.build(&definition, category, name);
        if is_composite {
            self.building.borrow_mut().remove(&key);
        }
        let built = built?;
        self.built.borrow_mut().insert(key, Arc::clone(&built));
        Some(built)
    }

    fn build(&self, definition: &NamedTypeDefinition, category: &str, name: &str) -> Option<Arc<dyn DataType>> {
        let path = Self::category(category);
        match definition {
            NamedTypeDefinition::Typedef { target, .. } => {
                let target = self.realize(target)?;
                TypedefDataType::new(path, name, target).ok().map(|t| Arc::new(t) as Arc<dyn DataType>)
            }
            NamedTypeDefinition::FunctionDefinition(value) => self.function_definition(value, path),
            NamedTypeDefinition::Structure(value) => Some(Arc::new(self.structure(value, path, name)?)),
            NamedTypeDefinition::Union(value) => Some(Arc::new(self.union(value, path, name)?)),
            NamedTypeDefinition::Enum { length, signed, values } => {
                Some(Arc::new(Self::enumeration(*length, *signed, values, path, name)?))
            }
        }
    }

    /// The structure or union of the name with no components, of its length.
    fn empty_composite(
        &self,
        kind: NamedTypeKind,
        definition: &NamedTypeDefinition,
        category: &str,
        name: &str,
    ) -> Option<Arc<dyn DataType>> {
        let path = Self::category(category);
        let length = match definition {
            NamedTypeDefinition::Structure(value) | NamedTypeDefinition::Union(value) => value.length,
            _ => 0,
        };
        if kind == NamedTypeKind::Union {
            Some(Arc::new(UnionDataType::new_in_category(path, name)))
        } else {
            Some(Arc::new(StructureDataType::new_in_category(path, name, length)))
        }
    }

    fn structure(&self, value: &CompositeValue, path: CategoryPath, name: &str) -> Option<StructureDataType> {
        let mut structure = StructureDataType::new_in_category(path, name, value.length);
        for component in &value.components {
            let field_name = component.field_name.clone();
            let Some(data_type) = self.realize(&component.data_type) else { continue };
            let placed = match component.bit_field {
                Some(bits) => structure.insert_bit_field_at(
                    component.offset,
                    component.length,
                    bits.bit_offset,
                    data_type.clone_data_type(&self.manager),
                    bits.bit_size,
                    field_name,
                    None,
                ),
                None => structure.replace_at_offset(
                    component.offset,
                    data_type.clone_data_type(&self.manager),
                    component.length,
                    field_name,
                    None,
                ),
            };
            // a component that does not fit is left out, as the decompiler's `decodeFields` does
            let _ = placed;
        }
        Some(structure)
    }

    fn union(&self, value: &CompositeValue, path: CategoryPath, name: &str) -> Option<UnionDataType> {
        let mut union = UnionDataType::new_in_category(path, name);
        for component in &value.components {
            let Some(data_type) = self.realize(&component.data_type) else { continue };
            let _ = union.add_with_length_and_name(
                data_type.clone_data_type(&self.manager),
                component.length,
                component.field_name.clone(),
                None,
            );
        }
        Some(union)
    }

    fn enumeration(
        length: i32,
        _signed: bool,
        values: &[(String, i64)],
        path: CategoryPath,
        name: &str,
    ) -> Option<EnumDataType> {
        if !(1..=8).contains(&length) {
            return None;
        }
        let mut enumeration = EnumDataType::new_in_category(path, name, length);
        let bits = length * 8;
        for (value_name, value) in values {
            let fits = bits >= 64 || (*value >= -(1i64 << (bits - 1)) && *value < (1i64 << bits));
            if fits && !enumeration.contains_name(value_name) {
                enumeration.add(value_name, *value);
            }
        }
        Some(enumeration)
    }

    fn function_definition(&self, value: &FunctionDefinitionValue, path: CategoryPath) -> Option<Arc<dyn DataType>> {
        let mut definition = FunctionDefinitionDataType::new(path, value.name.clone(), None);
        if let Some(return_type) = self.realize(&value.return_type) {
            let _ = definition.set_return_type(return_type.clone_data_type(&self.manager));
        }
        let mut parameters: Vec<Box<dyn ParameterDefinition>> = Vec::new();
        for parameter in &value.parameters {
            let data_type = self.realize(&parameter.data_type).map(|dt| dt.clone_data_type(&self.manager));
            if let Ok(parameter) =
                ParameterDefinitionImpl::new(Some(parameter.name.clone()), data_type, parameter.comment.clone())
            {
                parameters.push(Box::new(parameter));
            }
        }
        definition.set_arguments(parameters);
        definition.set_var_args(value.has_var_args);
        definition.set_no_return(value.has_no_return);
        Some(Arc::new(definition))
    }
}
