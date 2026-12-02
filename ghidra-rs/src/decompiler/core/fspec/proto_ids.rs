//! Marshalling attributes of `<prototype>` that the shared id table does not declare
//! (`ATTRIB_CUSTOM`, `ATTRIB_DOTDOTDOT`, `ATTRIB_INLINE`, `ATTRIB_MODEL`, `ATTRIB_MODELLOCK`,
//! `ATTRIB_NORETURN`, `ATTRIB_DESTRUCTOR` of `fspec.cc` / `marshal.cc`).
//!
//! Numbered locally, above the other ids this layer adds (`1000`, `1100`-`1102`), like the
//! non-wire-compatible ids of the shared table.

use crate::program::model::pcode::ids::AttributeId;

/// `ATTRIB_CUSTOM` (`custom`): the prototype's parameter storage is custom.
pub const ATTRIB_CUSTOM: AttributeId = AttributeId::new("custom", 1200);
/// `ATTRIB_DOTDOTDOT` (`dotdotdot`): the prototype takes variable arguments.
pub const ATTRIB_DOTDOTDOT: AttributeId = AttributeId::new("dotdotdot", 1201);
/// `ATTRIB_INLINE` (`inline`): the function is inlined.
pub const ATTRIB_INLINE: AttributeId = AttributeId::new("inline", 1202);
/// `ATTRIB_MODEL` (`model`): the name of the prototype model.
pub const ATTRIB_MODEL: AttributeId = AttributeId::new("model", 1203);
/// `ATTRIB_MODELLOCK` (`modellock`): the prototype model is locked.
pub const ATTRIB_MODELLOCK: AttributeId = AttributeId::new("modellock", 1204);
/// `ATTRIB_NORETURN` (`noreturn`): the function does not return.
pub const ATTRIB_NORETURN: AttributeId = AttributeId::new("noreturn", 1205);
/// `ATTRIB_DESTRUCTOR` (`destructor`): the function is a destructor.
pub const ATTRIB_DESTRUCTOR: AttributeId = AttributeId::new("destructor", 1206);
