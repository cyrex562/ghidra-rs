//! The layout of the members of a PDB structure or union: `CompositeTypeApplier.applyBasic` and
//! `CppCompositeType.createMembersOnlyClassLayout`, which hand the data members to
//! `DefaultCompositeMember.applyDataTypeMembers`
//! ([`apply_data_type_members`](crate::format::pdb::default_composite_member::apply_data_type_members)).
//!
//! The members that overlap a PDB lists (an empty base class at the offset of the first member, the arms of
//! a union in a `libc++` string, ...) come out as the anonymous structures and unions the reconstruction nests
//! (`<type>_s_<offset>`, `<type>_u_<ordinal>`), each recorded as a definition of its own.

use std::collections::HashMap;
use std::sync::Arc;

use super::{ConvertedType, PdbTypeConverter, TypeDefinitionRow};
use crate::format::dwarf::dwarf_data_type_realizer::DataTypeRealizer;
use crate::format::pdb::default_composite_member::{
    apply_data_type_members, Composite_, PdbMemberDataType, PdbMemberSpec, ReconstructedComposite,
};
use crate::format::pdb::pdb_bit_field::PdbBitField;
use crate::format::pdb2::pdbreader::pdb_type_records::{CompositeKind, FieldListEntry, MsType};
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::data::function_definition_value::{
    BitFieldValue, ComponentValue, CompositeValue, NamedTypeDefinition, NamedTypeKind, SignatureDataType,
};
use crate::program::model::data::named_type_store::NamedTypeStore;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::structure::Structure;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::data::union_data_type::UnionDataType;
use crate::program::seam_stubs::share_data_type;

/// A data type manager that is only a data organization.
struct OrganizationManager(Arc<DataOrganizationImpl>);

impl DataTypeManager for OrganizationManager {
    fn get_data_organization(&self) -> Arc<DataOrganizationImpl> {
        Arc::clone(&self.0)
    }
}

/// How a data type the layout made is named by the converted types it came from.
type SignatureTable = HashMap<(String, i32), SignatureDataType>;

fn category_path_of(category: &str) -> CategoryPath {
    if category.is_empty() || category == "/" {
        ROOT.clone()
    } else {
        CategoryPath::parse(category).unwrap_or_else(|_| ROOT.clone())
    }
}

impl<'a> PdbTypeConverter<'a> {
    fn manager(&self) -> OrganizationManager {
        OrganizationManager(Arc::clone(&self.organization))
    }

    /// The definition of the structure or union `category`/`name`, if one was made.
    fn composite_definition(&self, category: &str, name: &str) -> Option<&CompositeValue> {
        match self.definitions.iter().find(|(c, n, _)| c == category && n == name).map(|(_, _, d)| d) {
            Some(NamedTypeDefinition::Structure(v)) | Some(NamedTypeDefinition::Union(v)) => Some(v),
            _ => None,
        }
    }

    /// The `DataType` of a member's type: structures and unions with their components and alignment (what
    /// packing a structure that holds one depends on), pointers to them with no components.
    fn realize_member(&self, data_type: &SignatureDataType, shallow: bool) -> Option<Arc<dyn DataType>> {
        let manager = self.manager();
        match data_type {
            SignatureDataType::Pointer { target, length } => {
                let target = match target {
                    Some(target) => Some(self.realize_member(target, true)?),
                    None => None,
                };
                // an unsized pointer takes the pointer size of its data organization
                let length = if *length == self.organization.get_pointer_size() { -1 } else { *length };
                PointerDataType::new_with(target, length, Some(&manager)).ok().map(|p| Arc::new(p) as Arc<dyn DataType>)
            }
            SignatureDataType::Array { element, count } => {
                let element = self.realize_member(element, shallow)?;
                ArrayDataType::new(element, *count).ok().map(|a| Arc::new(a) as Arc<dyn DataType>)
            }
            SignatureDataType::Named { kind: kind @ (NamedTypeKind::Structure | NamedTypeKind::Union), category, name } => {
                self.realize_composite(*kind, category, name, shallow)
            }
            _ => {
                // the types the realizer builds from definitions: built-ins, typedefs, enums, function definitions
                let mut store = NamedTypeStore::new();
                self.collect_leaf_definitions(data_type, &mut store, 0);
                DataTypeRealizer::new(store, Arc::clone(&self.organization)).realize(data_type)
            }
        }
    }

    fn collect_leaf_definitions(&self, data_type: &SignatureDataType, store: &mut NamedTypeStore, depth: usize) {
        if depth > 16 {
            return;
        }
        match data_type {
            SignatureDataType::Pointer { target: Some(target), .. } => self.collect_leaf_definitions(target, store, depth + 1),
            SignatureDataType::Array { element, .. } => self.collect_leaf_definitions(element, store, depth + 1),
            SignatureDataType::Named { kind, category, name } if !matches!(kind, NamedTypeKind::Structure | NamedTypeKind::Union) => {
                if let Some((_, _, definition)) = self.definitions.iter().find(|(c, n, _)| c == category && n == name) {
                    store.insert(category, name, definition.clone());
                    match definition {
                        NamedTypeDefinition::Typedef { target, .. } => self.collect_leaf_definitions(target, store, depth + 1),
                        NamedTypeDefinition::FunctionDefinition(value) => {
                            self.collect_leaf_definitions(&value.return_type, store, depth + 1);
                            for parameter in &value.parameters {
                                self.collect_leaf_definitions(&parameter.data_type, store, depth + 1);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    /// A structure or union of a definition: its components, and its alignment. A type no definition was made of, or
    /// one asked for by a pointer (`shallow`), has the length but no components.
    fn realize_composite(&self, kind: NamedTypeKind, category: &str, name: &str, shallow: bool) -> Option<Arc<dyn DataType>> {
        let manager = self.manager();
        let path = category_path_of(category);
        let definition = self.composite_definition(category, name);
        let length = definition.map_or(0, |v| v.length);
        if kind == NamedTypeKind::Union {
            let mut union = UnionDataType::with_manager(path, name, Some(&manager));
            if let (Some(value), false) = (definition, shallow) {
                for component in &value.components {
                    let Some(data_type) = self.realize_member(&component.data_type, false) else { continue };
                    let _ = Composite::add_with_length_and_name(
                        &mut union,
                        share_data_type(&data_type),
                        component.length,
                        component.field_name.clone(),
                        None,
                    );
                }
                if value.alignment > 1 {
                    let _ = Composite::align(&mut union, value.alignment);
                }
            }
            return Some(Arc::new(union));
        }
        let mut structure = StructureDataType::with_manager(path, name, length, Some(&manager));
        if let (Some(value), false) = (definition, shallow) {
            for component in &value.components {
                let Some(data_type) = self.realize_member(&component.data_type, false) else { continue };
                let field_name = component.field_name.clone();
                let _ = match component.bit_field {
                    Some(bits) => Structure::insert_bit_field_at(
                        &mut structure,
                        component.offset,
                        component.length,
                        bits.bit_offset,
                        share_data_type(&data_type),
                        bits.bit_size,
                        field_name,
                        None,
                    )
                    .map(|_| ()),
                    None => Structure::replace_at_offset(
                        &mut structure,
                        component.offset,
                        share_data_type(&data_type),
                        component.length,
                        field_name,
                        None,
                    )
                    .map(|_| ()),
                };
            }
            if value.alignment > 1 {
                let _ = Composite::align(&mut structure, value.alignment);
            }
        }
        Some(Arc::new(structure))
    }

    /// The components of a structure or union: the data members (`MEMBERS_ONLY`), reconstructed where they
    /// overlap. A composite whose members cannot be added is left empty, with its size. The anonymous composites
    /// of the reconstruction come back as definitions to record, outermost first.
    pub(super) fn composite_value(
        &mut self,
        kind: CompositeKind,
        field_list: u32,
        length: i32,
        category: &str,
        name: &str,
    ) -> (CompositeValue, Vec<TypeDefinitionRow>) {
        let empty = || CompositeValue { length, alignment: 1, components: Vec::new() };
        let entries = match self.pdb.types.record(field_list) {
            Some(MsType::FieldList { entries }) => entries.clone(),
            _ => return (empty(), Vec::new()),
        };
        if name.trim().is_empty() || name.chars().any(|c| c.is_control()) {
            return (empty(), Vec::new());
        }
        let is_union = kind == CompositeKind::Union;
        let mut specs: Vec<PdbMemberSpec> = Vec::new();
        let mut table: SignatureTable = HashMap::new();
        for entry in entries {
            let FieldListEntry::Member { type_index, offset, name: member_name, .. } = entry else { continue };
            let Ok(offset) = i32::try_from(offset) else { return (empty(), Vec::new()) };
            let record = self.pdb.types.record(type_index).cloned();
            let Some(member) = self.convert(type_index) else {
                self.log.push(format!("PDB Warning: no type for member {member_name} of a structure"));
                return (empty(), Vec::new());
            };
            let Some(realized) = self.realize_member(&member.data_type, false) else {
                self.log.push(format!("PDB Warning: no data type for member {member_name} of a structure"));
                return (empty(), Vec::new());
            };
            table.insert((realized.get_name(), realized.get_length()), member.data_type.clone());
            let (data_type, is_zero_length_array) = match record {
                Some(MsType::BitField { length, position, .. }) => {
                    let Ok(bit_field) = PdbBitField::new(realized, i32::from(length), i32::from(position)) else {
                        return (empty(), Vec::new());
                    };
                    (PdbMemberDataType::BitField(bit_field), false)
                }
                Some(MsType::Array { size: 0, .. }) => (PdbMemberDataType::Plain(realized), true),
                _ => (PdbMemberDataType::Plain(realized), false),
            };
            specs.push(PdbMemberSpec { name: member_name, data_type, offset, comment: None, is_zero_length_array });
        }

        let manager = self.manager();
        let path = category_path_of(category);
        let shell = if is_union {
            Composite_::Union(UnionDataType::with_manager(path, name, Some(&manager)))
        } else {
            // `clearComponents` has emptied the structure the applicator made at the PDB's size
            Composite_::Structure(StructureDataType::with_manager(path, name, 0, Some(&manager)))
        };
        let mut messages: Vec<String> = Vec::new();
        let reconstructed = apply_data_type_members(
            shell,
            false,
            // `CppCompositeType.createMembersOnlyClassLayout` passes false: a class's alignment failures are reported
            false,
            length,
            &specs,
            Arc::clone(&self.organization),
            &mut |message: &str| messages.push(message.to_string()),
        );
        self.log.extend(messages);
        let Some(reconstructed) = reconstructed else { return (empty(), Vec::new()) };
        let mut nested = Vec::new();
        let value = self.reconstructed_value(&reconstructed, length, category, name, &table, &mut nested);
        (value, nested)
    }

    /// The value of the reconstructed composite and, in `nested`, the definitions of its anonymous composites.
    fn reconstructed_value(
        &self,
        reconstructed: &ReconstructedComposite,
        length: i32,
        category: &str,
        name: &str,
        table: &SignatureTable,
        nested: &mut Vec<TypeDefinitionRow>,
    ) -> CompositeValue {
        self.composite_to_value(&reconstructed.root, Some(length), category, name, reconstructed, table, nested)
    }

    #[allow(clippy::too_many_arguments)]
    fn composite_to_value(
        &self,
        composite: &Composite_,
        length: Option<i32>,
        category: &str,
        name: &str,
        reconstructed: &ReconstructedComposite,
        table: &SignatureTable,
        nested: &mut Vec<TypeDefinitionRow>,
    ) -> CompositeValue {
        let data_type = composite.as_data_type();
        let value_length = match length {
            Some(length) if data_type.is_not_yet_defined() => length,
            _ if data_type.is_not_yet_defined() => 0,
            _ => data_type.get_length(),
        };
        let child_category = format!("{category}/{name}");
        let mut components = Vec::new();
        for (ordinal, component) in composite.as_composite().get_defined_components().iter().enumerate() {
            let component_type = component.get_data_type();
            let (data_type, bit_field) = if component.is_bit_field_component() {
                let Some(bit_field) = component_type.as_bit_field_data_type() else { continue };
                let base = bit_field.get_base_data_type();
                let signature = self.signature_of(&*base, table);
                (signature, Some(BitFieldValue { bit_offset: bit_field.get_bit_offset(), bit_size: bit_field.get_bit_size() }))
            } else if let Some(child) =
                reconstructed.nested.iter().find(|c| c.as_data_type().get_data_type_path() == component_type.get_data_type_path())
            {
                let child_name = child.as_data_type().get_name();
                let child_value = self.composite_to_value(child, None, &child_category, &child_name, reconstructed, table, nested);
                let kind = if child.as_union().is_some() { NamedTypeKind::Union } else { NamedTypeKind::Structure };
                let composite_kind = if kind == NamedTypeKind::Union { CompositeKind::Union } else { CompositeKind::Structure };
                // a type of the name the program has already is renamed, or replaces an empty one, as the
                // data type manager's conflict handler does
                let this = ConvertedType {
                    data_type: SignatureDataType::Named { kind, category: child_category.clone(), name: child_name },
                    length: child_value.length,
                    signed: false,
                };
                let (this, keep_existing) = self.resolve_conflict(this, composite_kind, &child_value);
                if let SignatureDataType::Named { category, name, .. } = &this.data_type {
                    if !keep_existing {
                        let definition = if kind == NamedTypeKind::Union {
                            NamedTypeDefinition::Union(child_value)
                        } else {
                            NamedTypeDefinition::Structure(child_value)
                        };
                        nested.push((category.clone(), name.clone(), definition));
                    }
                }
                (this.data_type, None)
            } else {
                (self.signature_of(&*component_type, table), None)
            };
            components.push(ComponentValue {
                ordinal: ordinal as i32,
                offset: component.get_offset(),
                field_name: component.get_field_name(),
                data_type,
                length: component.get_length(),
                bit_field,
            });
        }
        CompositeValue { length: value_length, alignment: data_type.get_alignment().max(1), components }
    }

    /// The signature type a component's data type was made from.
    fn signature_of(&self, data_type: &dyn DataType, table: &SignatureTable) -> SignatureDataType {
        match table.get(&(data_type.get_name(), data_type.get_length())) {
            Some(found) => found.clone(),
            // padding, made by the reconstruction
            None => SignatureDataType::BuiltIn(data_type.get_name()),
        }
    }
}
