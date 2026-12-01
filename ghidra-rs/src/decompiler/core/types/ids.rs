//! Marshalling ids used by the data-type layer that the shared `program::model::pcode::ids` table
//! does not declare.
//!
//! Like the ids D1 declares for the space layer these follow the table's local, non
//! wire-compatible numbering scheme: any value that does not collide with an existing attribute.

use crate::program::model::pcode::ids::AttributeId;

/// `ATTRIB_CORE` (`core`): marks a data-type as a core type.
pub const ATTRIB_CORE: AttributeId = AttributeId::new("core", 1100);
