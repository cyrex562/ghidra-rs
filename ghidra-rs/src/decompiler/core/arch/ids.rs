//! Marshalling attributes the processor-specification seam adds to the shared id table.
//!
//! Numbered locally, like the other ids the decompiler layer adds.

use crate::program::model::pcode::ids::AttributeId;

/// `ATTRIB_VECTOR_LANE_SIZES` (`vector_lane_sizes`): the comma separated lane sizes, in bytes, a
/// vector register may be split into.
pub const ATTRIB_VECTOR_LANE_SIZES: AttributeId = AttributeId::new("vector_lane_sizes", 1400);
