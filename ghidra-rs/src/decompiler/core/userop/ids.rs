//! Marshalling attributes of `<volatile>` that the shared id table does not declare
//! (`ATTRIB_INPUTOP`, `ATTRIB_OUTPUTOP` of `userop.cc`).
//!
//! Numbered locally, like the other ids this layer adds.

use crate::program::model::pcode::ids::AttributeId;

/// `ATTRIB_INPUTOP` (`inputop`): the name of the op that reads volatile memory.
pub const ATTRIB_INPUTOP: AttributeId = AttributeId::new("inputop", 1300);
/// `ATTRIB_OUTPUTOP` (`outputop`): the name of the op that writes volatile memory.
pub const ATTRIB_OUTPUTOP: AttributeId = AttributeId::new("outputop", 1301);
