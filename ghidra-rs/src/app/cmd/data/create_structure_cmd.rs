//! Port of `ghidra.app.cmd.data.CreateStructureCmd` for a structure the caller supplies
//! (`CreateStructureCmd(Structure, Address)`).
//!
//! # Rust shape
//!
//! The command applies to the [`ProgramDB`] whose listing it defines the structure in; it does
//! what `AbstractCreateStructureCmd.applyTo` and `CreateStructureCmd.initializeStructureData`
//! do together for a structure that is given, rather than made from the undefined bytes at the
//! address.
//!
//! # Not ported
//!
//! * `CreateStructureCmd(Address, int)` and `CreateStructureCmd(String, Address, int)`, which make
//!   the structure from the undefined bytes at the address (`StructureFactory`).
//! * [`AbstractCreateStructureCmd`](super::AbstractCreateStructureCmd) is not the base here: it is
//!   written over `dyn Program` and `Structure` trait objects the database program cannot yet
//!   serve.

use std::sync::Arc;

use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::symbol::{Reference, SourceType};

/// Command for creating a structure at an address, clearing what is in the way.
///
/// Port of `ghidra.app.cmd.data.CreateStructureCmd`.
pub struct CreateStructureCmd {
    structure: Arc<dyn DataType>,
    structure_address: Address,
    structure_data_length: i32,
    status_message: Option<String>,
}

impl CreateStructureCmd {
    /// Creates a new structure by using the provided structure and attaching it to the program
    /// passed to [`apply`](Self::apply): `CreateStructureCmd(Structure, Address)`.
    pub fn new(structure: Arc<dyn DataType>, address: Address) -> Self {
        let structure_data_length = structure.get_length();
        CreateStructureCmd { structure, structure_address: address, structure_data_length, status_message: None }
    }

    /// Port of `getName()`.
    pub fn get_name(&self) -> &'static str {
        "Create Structure"
    }

    /// Port of `getStatusMsg()`: why the last [`apply`](Self::apply) failed.
    pub fn get_status_msg(&self) -> Option<&str> {
        self.status_message.as_deref()
    }

    /// Port of `applyTo(Program)`: clears the code units the structure covers, defines the
    /// structure there and keeps the references that were from the covered range (the defaults
    /// the new data makes are dropped).
    pub fn apply(&mut self, program: &ProgramDB) -> bool {
        match self.initialize_structure_data(program) {
            Ok(()) => true,
            Err(message) => {
                self.status_message = Some(message);
                false
            }
        }
    }

    /// Port of `initializeStructureData`; an `Err` is Java's `IllegalArgumentException`.
    fn initialize_structure_data(&self, program: &ProgramDB) -> Result<(), String> {
        let start = &self.structure_address;
        let end = start.add_no_wrap(i64::from(self.structure_data_length) - 1).map_err(|_| {
            format!("Can't create structure because length exceeds address space{}", self.structure_data_length)
        })?;

        let existing_refs = {
            let references = program.get_reference_store();
            let references = references.read().unwrap_or_else(|p| p.into_inner());
            let sources: Vec<Address> = references.source_addresses(start, &end).cloned().collect();
            sources.iter().flat_map(|address| references.references_from(address)).collect::<Vec<_>>()
        };
        program.get_listing_store().write().unwrap_or_else(|p| p.into_inner()).clear_code_units(start, &end);

        program
            .create_data_with_length(start, Arc::clone(&self.structure), self.structure_data_length)
            .map_err(|e| e.message().to_string())?;

        let references = program.get_reference_store();
        let mut references = references.write().unwrap_or_else(|p| p.into_inner());
        references.remove_all_references_from_range(start, &end);
        for reference in existing_refs {
            let _ = references.add_memory_reference(
                reference.from_address(),
                reference.to_address(),
                reference.reference_type(),
                reference.source(),
                reference.operand_index(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::program::model::data::byte_data_type::ByteDataType;
    use crate::program::model::data::composite::Composite;
    use crate::program::model::data::dword_data_type::DWordDataType;
    use crate::program::model::data::structure_data_type::StructureDataType;
    use crate::program::model::symbol::RefType;

    fn pair() -> Arc<dyn DataType> {
        let mut structure = StructureDataType::new("pair", 0);
        Composite::add_with_name(&mut structure, Box::new(DWordDataType::new(None)), Some("a".into()), None).unwrap();
        Composite::add_with_name(&mut structure, Box::new(DWordDataType::new(None)), Some("b".into()), None).unwrap();
        Arc::new(structure)
    }

    #[test]
    fn defines_the_structure_over_what_was_there() {
        let Some(p) = x86_program("defines_the_structure_over_what_was_there", &[Block { name: ".d", start: 0x1000, bytes: &[0; 16], execute: false }]) else {
            return;
        };
        p.create_data(&at(&p, 0x1004), ByteDataType::data_type()).unwrap();
        let mut cmd = CreateStructureCmd::new(pair(), at(&p, 0x1000));
        assert_eq!(cmd.get_name(), "Create Structure");
        assert!(cmd.apply(&p), "{:?}", cmd.get_status_msg());
        let data = p.defined_data_at(&at(&p, 0x1000)).unwrap();
        assert_eq!((data.length(), data.data_type().get_name().as_str()), (8, "pair"));
        assert!(p.defined_data_at(&at(&p, 0x1004)).is_none());
    }

    #[test]
    fn references_from_the_range_survive() {
        let Some(p) = x86_program("references_from_the_range_survive", &[Block { name: ".d", start: 0x1000, bytes: &[0; 16], execute: false }]) else {
            return;
        };
        crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::add_memory_reference(&p, &at(&p, 0x1004), &at(&p, 0x1008), RefType::Data);
        assert!(CreateStructureCmd::new(pair(), at(&p, 0x1000)).apply(&p));
        let kept = p.references_from(&at(&p, 0x1004));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].to_address(), at(&p, 0x1008));
        assert_eq!(kept[0].reference_type(), RefType::Data);
        assert_eq!(kept[0].source(), SourceType::Analysis);
    }

    #[test]
    fn a_structure_past_the_end_of_memory_fails_with_a_message() {
        let Some(p) = x86_program("a_structure_past_the_end_of_memory_fails_with_a_message", &[Block { name: ".d", start: 0x1000, bytes: &[0; 4], execute: false }]) else {
            return;
        };
        let mut cmd = CreateStructureCmd::new(pair(), at(&p, 0x1000));
        assert!(!cmd.apply(&p));
        assert!(cmd.get_status_msg().is_some());
        assert!(p.defined_data_at(&at(&p, 0x1000)).is_none());
    }
}
