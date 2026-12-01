//! Port of `ghidra.app.util.bin.format.dwarf.DWARFTag`: the identifier/purpose of a DWARF DIE
//! record.
//!
//! Java declares an `enum` whose constants carry the tag's numeric id and ends with a fake
//! `DW_TAG_UNKNOWN(-1)` constant that every unrecognized id maps to ([`DWARFTag::of`]); users of
//! the type are meant to tolerate unknown ids, which is why [`DWARFAbbreviation`]
//! (crate::format::dwarf::dwarf_abbreviation::DWARFAbbreviation) also keeps the raw id.

use std::fmt;

use crate::program::model::symbol::SymbolType;

macro_rules! dwarf_tags {
    ($($variant:ident = $id:expr, $name:expr;)*) => {
        /// Identifier/purpose of a DWARF DIE record. See the module docs.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum DWARFTag {
            $(
                #[doc = $name]
                $variant,
            )*
            /// The fake `DW_TAG_UNKNOWN` tag every unrecognized id maps to.
            DwTagUnknown,
        }

        impl DWARFTag {
            /// `DWARFTag.of(int)`: the tag with that id, or [`DWARFTag::DwTagUnknown`].
            pub fn of(tag_id: i32) -> DWARFTag {
                match tag_id {
                    $($id => DWARFTag::$variant,)*
                    _ => DWARFTag::DwTagUnknown,
                }
            }

            /// `DWARFTag.getId()`; the fake unknown tag's id is -1.
            pub fn get_id(&self) -> i32 {
                match self {
                    $(DWARFTag::$variant => $id,)*
                    DWARFTag::DwTagUnknown => -1,
                }
            }

            /// The Java constant's name, such as `DW_TAG_subprogram`.
            fn constant_name(&self) -> &'static str {
                match self {
                    $(DWARFTag::$variant => $name,)*
                    DWARFTag::DwTagUnknown => "DW_TAG_UNKNOWN",
                }
            }
        }
    };
}

dwarf_tags! {
    DwTagArrayType = 0x1, "DW_TAG_array_type";
    DwTagClassType = 0x2, "DW_TAG_class_type";
    DwTagEntryPoint = 0x3, "DW_TAG_entry_point";
    DwTagEnumerationType = 0x4, "DW_TAG_enumeration_type";
    DwTagFormalParameter = 0x5, "DW_TAG_formal_parameter";
    DwTagImportedDeclaration = 0x8, "DW_TAG_imported_declaration";
    DwTagLabel = 0xa, "DW_TAG_label";
    DwTagLexicalBlock = 0xb, "DW_TAG_lexical_block";
    DwTagMember = 0xd, "DW_TAG_member";
    DwTagPointerType = 0xf, "DW_TAG_pointer_type";
    DwTagReferenceType = 0x10, "DW_TAG_reference_type";
    DwTagCompileUnit = 0x11, "DW_TAG_compile_unit";
    DwTagStringType = 0x12, "DW_TAG_string_type";
    DwTagStructureType = 0x13, "DW_TAG_structure_type";
    DwTagSubroutineType = 0x15, "DW_TAG_subroutine_type";
    DwTagTypedef = 0x16, "DW_TAG_typedef";
    DwTagUnionType = 0x17, "DW_TAG_union_type";
    DwTagUnspecifiedParameters = 0x18, "DW_TAG_unspecified_parameters";
    DwTagVariant = 0x19, "DW_TAG_variant";
    DwTagCommonBlock = 0x1a, "DW_TAG_common_block";
    DwTagCommonInclusion = 0x1b, "DW_TAG_common_inclusion";
    DwTagInheritance = 0x1c, "DW_TAG_inheritance";
    DwTagInlinedSubroutine = 0x1d, "DW_TAG_inlined_subroutine";
    DwTagModule = 0x1e, "DW_TAG_module";
    DwTagPtrToMemberType = 0x1f, "DW_TAG_ptr_to_member_type";
    DwTagSetType = 0x20, "DW_TAG_set_type";
    DwTagSubrangeType = 0x21, "DW_TAG_subrange_type";
    DwTagWithStmt = 0x22, "DW_TAG_with_stmt";
    DwTagAccessDeclaration = 0x23, "DW_TAG_access_declaration";
    DwTagBaseType = 0x24, "DW_TAG_base_type";
    DwTagCatchBlock = 0x25, "DW_TAG_catch_block";
    DwTagConstType = 0x26, "DW_TAG_const_type";
    DwTagConstant = 0x27, "DW_TAG_constant";
    DwTagEnumerator = 0x28, "DW_TAG_enumerator";
    DwTagFileType = 0x29, "DW_TAG_file_type";
    DwTagFriend = 0x2a, "DW_TAG_friend";
    DwTagNamelist = 0x2b, "DW_TAG_namelist";
    DwTagNamelistItem = 0x2c, "DW_TAG_namelist_item";
    DwTagPackedType = 0x2d, "DW_TAG_packed_type";
    DwTagSubprogram = 0x2e, "DW_TAG_subprogram";
    DwTagTemplateTypeParam = 0x2f, "DW_TAG_template_type_param";
    DwTagTemplateValueParam = 0x30, "DW_TAG_template_value_param";
    DwTagThrownType = 0x31, "DW_TAG_thrown_type";
    DwTagTryBlock = 0x32, "DW_TAG_try_block";
    DwTagVariantPart = 0x33, "DW_TAG_variant_part";
    DwTagVariable = 0x34, "DW_TAG_variable";
    DwTagVolatileType = 0x35, "DW_TAG_volatile_type";
    DwTagDwarfProcedure = 0x36, "DW_TAG_dwarf_procedure";
    DwTagRestrictType = 0x37, "DW_TAG_restrict_type";
    DwTagInterfaceType = 0x38, "DW_TAG_interface_type";
    DwTagNamespace = 0x39, "DW_TAG_namespace";
    DwTagImportedModule = 0x3a, "DW_TAG_imported_module";
    DwTagUnspecifiedType = 0x3b, "DW_TAG_unspecified_type";
    DwTagPartialUnit = 0x3c, "DW_TAG_partial_unit";
    DwTagImportedUnit = 0x3d, "DW_TAG_imported_unit";
    DwTagMutableType = 0x3e, "DW_TAG_mutable_type";
    DwTagCondition = 0x3f, "DW_TAG_condition";
    DwTagSharedType = 0x40, "DW_TAG_shared_type";
    DwTagTypeUnit = 0x41, "DW_TAG_type_unit";
    DwTagRvalueReferenceType = 0x42, "DW_TAG_rvalue_reference_type";
    DwTagTemplateAlias = 0x43, "DW_TAG_template_alias";
    DwTagCoarrayType = 0x44, "DW_TAG_coarray_type";
    DwTagGenericSubrange = 0x45, "DW_TAG_generic_subrange";
    DwTagDynamicType = 0x46, "DW_TAG_dynamic_type";
    DwTagAtomicType = 0x47, "DW_TAG_atomic_type";
    DwTagCallSite = 0x48, "DW_TAG_call_site";
    DwTagCallSiteParameter = 0x49, "DW_TAG_call_site_parameter";
    DwTagSkeletonUnit = 0x4a, "DW_TAG_skeleton_unit";
    DwTagImmutableType = 0x4b, "DW_TAG_immutable_type";
    DwTagLoUser = 0x4080, "DW_TAG_lo_user";
    DwTagMipsLoop = 0x4081, "DW_TAG_MIPS_loop";
    DwTagHpArrayDescriptor = 0x4090, "DW_TAG_HP_array_descriptor";
    DwTagHpBlissField = 0x4091, "DW_TAG_HP_Bliss_field";
    DwTagHpBlissFieldSet = 0x4092, "DW_TAG_HP_Bliss_field_set";
    DwTagFormatLabel = 0x4101, "DW_TAG_format_label";
    DwTagFunctionTemplate = 0x4102, "DW_TAG_function_template";
    DwTagClassTemplate = 0x4103, "DW_TAG_class_template";
    DwTagGnuBincl = 0x4104, "DW_TAG_GNU_BINCL";
    DwTagGnuEincl = 0x4105, "DW_TAG_GNU_EINCL";
    DwTagGnuTemplateTemplateParam = 0x4106, "DW_TAG_GNU_template_template_param";
    DwTagGnuTemplateParameterPack = 0x4107, "DW_TAG_GNU_template_parameter_pack";
    DwTagGnuFormalParameterPack = 0x4108, "DW_TAG_GNU_formal_parameter_pack";
    DwTagGnuCallSite = 0x4109, "DW_TAG_gnu_call_site";
    DwTagGnuCallSiteParameter = 0x410a, "DW_TAG_gnu_call_site_parameter";
    DwTagApplePtrauthType = 0x4300, "DW_TAG_APPLE_ptrauth_type";
    DwTagHiUser = 0xffff, "DW_TAG_hi_user";
}

impl DWARFTag {
    /// `DWARFTag.name(int)`: the constant's name, falling back to the raw tag id for the unknown
    /// tag, which stands for every id that has no constant.
    pub fn name(&self, raw_tag_id: i32) -> String {
        if *self != DWARFTag::DwTagUnknown {
            self.constant_name().to_string()
        } else {
            format!("DW_TAG_??? {0} (0x{0:x})", raw_tag_id)
        }
    }

    /// `DWARFTag.isType()`: whether the tag defines a data type.
    pub fn is_type(&self) -> bool {
        matches!(
            self,
            DWARFTag::DwTagBaseType
                | DWARFTag::DwTagArrayType
                | DWARFTag::DwTagTypedef
                | DWARFTag::DwTagClassType
                | DWARFTag::DwTagInterfaceType
                | DWARFTag::DwTagStructureType
                | DWARFTag::DwTagUnionType
                | DWARFTag::DwTagEnumerationType
                | DWARFTag::DwTagPointerType
                | DWARFTag::DwTagReferenceType
                | DWARFTag::DwTagRvalueReferenceType
                | DWARFTag::DwTagConstType
                | DWARFTag::DwTagVolatileType
                | DWARFTag::DwTagPtrToMemberType
                | DWARFTag::DwTagUnspecifiedType
                | DWARFTag::DwTagSubroutineType
        )
    }

    /// `DWARFTag.isNamedType()`.
    pub fn is_named_type(&self) -> bool {
        matches!(
            self,
            DWARFTag::DwTagBaseType
                | DWARFTag::DwTagTypedef
                | DWARFTag::DwTagNamespace
                | DWARFTag::DwTagSubprogram
                | DWARFTag::DwTagClassType
                | DWARFTag::DwTagInterfaceType
                | DWARFTag::DwTagStructureType
                | DWARFTag::DwTagUnionType
                | DWARFTag::DwTagEnumerationType
                | DWARFTag::DwTagSubroutineType
                | DWARFTag::DwTagUnspecifiedType
        )
    }

    /// `DWARFTag.isNameSpaceContainer()`: whether the children of a DIE with this tag are within
    /// a new namespace.
    pub fn is_name_space_container(&self) -> bool {
        matches!(
            self,
            DWARFTag::DwTagNamespace
                | DWARFTag::DwTagSubprogram
                | DWARFTag::DwTagLexicalBlock
                | DWARFTag::DwTagClassType
                | DWARFTag::DwTagInterfaceType
                | DWARFTag::DwTagStructureType
                | DWARFTag::DwTagUnionType
                | DWARFTag::DwTagEnumerationType
        )
    }

    /// `DWARFTag.isStructureType()`: class, struct, interface or union.
    pub fn is_structure_type(&self) -> bool {
        matches!(
            self,
            DWARFTag::DwTagClassType
                | DWARFTag::DwTagInterfaceType
                | DWARFTag::DwTagStructureType
                | DWARFTag::DwTagUnionType
        )
    }

    /// `DWARFTag.isFuncDefType()`.
    pub fn is_func_def_type(&self) -> bool {
        matches!(self, DWARFTag::DwTagSubprogram | DWARFTag::DwTagSubroutineType)
    }

    /// `DWARFTag.getContainerTypeName()`: what kind of object the tag describes, used to name
    /// anonymous types.
    pub fn get_container_type_name(&self) -> &'static str {
        match self {
            DWARFTag::DwTagStructureType => "struct",
            DWARFTag::DwTagClassType => "class",
            DWARFTag::DwTagEnumerationType => "enum",
            DWARFTag::DwTagUnionType => "union",
            DWARFTag::DwTagLexicalBlock => "lexical_block",
            DWARFTag::DwTagSubprogram => "subprogram",
            DWARFTag::DwTagSubroutineType => "subr",
            DWARFTag::DwTagVariable => "var",
            _ => "unknown",
        }
    }

    /// `DWARFTag.getSymbolType()`: the symbol type that corresponds to the tag (not exact: there
    /// is none for a DWARF static variable, so `LocalVar` is used). `None` where Java returns
    /// null.
    pub fn get_symbol_type(&self) -> Option<SymbolType> {
        match self {
            DWARFTag::DwTagSubprogram => Some(SymbolType::Function),
            DWARFTag::DwTagStructureType
            | DWARFTag::DwTagInterfaceType
            | DWARFTag::DwTagClassType
            | DWARFTag::DwTagUnionType
            | DWARFTag::DwTagEnumerationType => Some(SymbolType::Class),
            DWARFTag::DwTagNamespace => Some(SymbolType::Namespace),
            DWARFTag::DwTagFormalParameter => Some(SymbolType::Parameter),
            DWARFTag::DwTagVariable => Some(SymbolType::LocalVar),
            _ => None,
        }
    }
}

impl fmt::Display for DWARFTag {
    /// Java's `Enum.toString()`: the constant's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.constant_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn of_maps_known_ids_to_their_constants_and_everything_else_to_unknown() {
        assert_eq!(DWARFTag::of(0x2e), DWARFTag::DwTagSubprogram);
        assert_eq!(DWARFTag::of(0x4109), DWARFTag::DwTagGnuCallSite);
        assert_eq!(DWARFTag::of(0x9999), DWARFTag::DwTagUnknown);
        assert_eq!(DWARFTag::of(-1), DWARFTag::DwTagUnknown);
        assert_eq!(DWARFTag::DwTagSubprogram.get_id(), 0x2e);
        assert_eq!(DWARFTag::DwTagUnknown.get_id(), -1);
    }

    #[test]
    fn names_fall_back_to_the_raw_id_only_for_the_unknown_tag() {
        assert_eq!(DWARFTag::DwTagBaseType.name(0x24), "DW_TAG_base_type");
        assert_eq!(DWARFTag::DwTagUnknown.name(0x99), "DW_TAG_??? 153 (0x99)");
        assert_eq!(DWARFTag::DwTagFormalParameter.to_string(), "DW_TAG_formal_parameter");
    }

    #[test]
    fn classification_predicates_match_the_java_enum() {
        assert!(DWARFTag::DwTagTypedef.is_type());
        assert!(!DWARFTag::DwTagSubprogram.is_type());
        assert!(DWARFTag::DwTagSubprogram.is_named_type());
        assert!(!DWARFTag::DwTagPointerType.is_named_type());
        assert!(DWARFTag::DwTagLexicalBlock.is_name_space_container());
        assert!(!DWARFTag::DwTagTypedef.is_name_space_container());
        assert!(DWARFTag::DwTagUnionType.is_structure_type());
        assert!(!DWARFTag::DwTagEnumerationType.is_structure_type());
        assert!(DWARFTag::DwTagSubroutineType.is_func_def_type());
        assert_eq!(DWARFTag::DwTagStructureType.get_container_type_name(), "struct");
        assert_eq!(DWARFTag::DwTagTypedef.get_container_type_name(), "unknown");
        assert_eq!(DWARFTag::DwTagSubprogram.get_symbol_type(), Some(SymbolType::Function));
        assert_eq!(DWARFTag::DwTagVariable.get_symbol_type(), Some(SymbolType::LocalVar));
        assert_eq!(DWARFTag::DwTagBaseType.get_symbol_type(), None);
    }

    #[test]
    fn every_id_round_trips() {
        for id in 0..=0xffff {
            let tag = DWARFTag::of(id);
            if tag != DWARFTag::DwTagUnknown {
                assert_eq!(tag.get_id(), id);
            }
        }
    }
}
