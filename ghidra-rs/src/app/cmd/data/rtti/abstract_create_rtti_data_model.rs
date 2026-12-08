//! Port of `ghidra.app.cmd.data.rtti.AbstractCreateRttiDataModel`: a data type model for one of
//! the RTTI structures, which can say whether it refers to a given type descriptor (RTTI0).
//!
//! Java's class adds only the abstract `refersToRtti0` to `AbstractCreateDataTypeModel`, so it is
//! a trait extending [`CreateDataTypeModel`].

use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::program::model::address::Address;

/// A model of an RTTI structure that leads to a type descriptor.
pub trait CreateRttiDataModel: CreateDataTypeModel {
    /// `refersToRtti0(Address)`: whether this structure (validly) refers to the type descriptor
    /// at `rtti0_address`.
    fn refers_to_rtti0(&mut self, rtti0_address: &Address) -> bool;
}
