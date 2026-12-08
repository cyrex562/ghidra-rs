//! `mdemangler.naming.MDNameModifier`.
//!
//! The Java interface has a single method, `getModifier()`, and exactly one implementer family:
//! `MDTypeInfo` and its subclasses (dispatch rule P2 of `scripts/dyn_rules.py`: an interface with
//! one concrete implementer is Java's header-file idiom). The Rust port therefore stores the
//! modifier as an optional `ItemId` of a `TypeInfo` node in `BasicName::name_modifier` and the
//! modifier text is computed by `MdMang::type_info_get_modifier`; there is no trait here.
