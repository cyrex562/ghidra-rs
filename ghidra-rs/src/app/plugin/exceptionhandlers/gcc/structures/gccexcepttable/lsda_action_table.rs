//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable.LSDAActionTable`.
//!
//! The table of action records of an LSDA: the actions the runtime takes when an exception
//! unwinds through a call site, each naming the filter that selects the type of exceptions it
//! catches and a link to the next action to consider.

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::EhResult;
use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::ExceptionHandlerFrameException;
use crate::app::plugin::exceptionhandlers::gcc::structures::gccexcepttable::LSDAActionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::listing::CommentType;
use crate::util::task::TaskMonitor;

/// The action records of an LSDA.
///
/// Port of `LSDAActionTable`.
#[derive(Debug, Clone, Default)]
pub struct LSDAActionTable {
    table_address: Option<Address>,
    next_address: Option<Address>,
    records: Vec<LSDAActionRecord>,
}

impl LSDAActionTable {
    /// Constructor for an action table.
    ///
    /// Note: [`create`](Self::create) must be called after constructing an `LSDAActionTable` to
    /// associate it with an address before any of its getters are called.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an LSDA Action Table from the bytes at `address` up to the record that starts at or
    /// before `max_address`.
    ///
    /// Note: this method must get called before any of the getters. A cancelled monitor creates
    /// nothing.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if a record
    /// can't be read.
    pub fn create(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor, address: &Address, max_address: &Address) -> EhResult<()> {
        if monitor.is_cancelled() {
            return Ok(());
        }

        self.table_address = Some(address.clone());

        monitor.set_message("Creating LSDA Action Table");

        let mut address = address.clone();
        while address <= *max_address {
            let mut rec = LSDAActionRecord::new();
            rec.create(program, monitor, &address)?;
            let next = rec.get_next_address().cloned();
            self.records.push(rec);

            let Some(next) = next else {
                return Err(ExceptionHandlerFrameException::with_message("an action record was not created").into());
            };
            address = next;
        }

        self.next_address = Some(address);

        SetCommentCmd::new(self.table_address.clone().expect("set above"), CommentType::Plate, Some("(LSDA) Action Table")).apply(program);
        Ok(())
    }

    /// Gets the base address (minimum address) indicating the start of this action table, or
    /// `None` if it hasn't been created at any address yet.
    pub fn get_address(&self) -> Option<&Address> {
        self.table_address.as_ref()
    }

    /// Gets the next address indicating the address after this action table, or `None` if it
    /// hasn't been created at any address yet.
    pub fn get_next_address(&self) -> Option<&Address> {
        self.next_address.as_ref()
    }

    /// Gets all of the action records in this action table (empty if no address has been
    /// established for this table).
    pub fn get_action_records(&self) -> &[LSDAActionRecord] {
        &self.records
    }

    /// Gets the action record from the table by its (1 based) index, or `None` if the index is
    /// not positive or past the records.
    pub fn get_action_record(&self, action_index: i32) -> Option<&LSDAActionRecord> {
        let index = action_index.checked_sub(1)?;
        usize::try_from(index).ok().and_then(|index| self.records.get(index))
    }

    /// Gets the action record from the table for the indicated byte offset into the table.
    pub fn get_action_record_at_offset(&self, action_offset: i32) -> Option<&LSDAActionRecord> {
        // "records" is a list of action table records that were added in order min to max.
        let mut current_offset = 0;
        for record in &self.records {
            let size = record.get_size();
            let next_offset = current_offset + size;
            if action_offset >= current_offset && action_offset < next_offset {
                return Some(record);
            }
            current_offset = next_offset;
        }
        None // didn't find it.
    }

    /// Gets the record for the next action that the catch should fall to if the type isn't the one
    /// for `record`: `LSDAActionRecord.getNextAction()`. `None` if there isn't another specific
    /// type of exception for this try.
    ///
    /// # Errors
    /// [`ExceptionHandlerFrameException`] if the next action's address is not that of a record of
    /// this table (Java's `IllegalArgumentException`).
    pub fn get_next_action(&self, record: &LSDAActionRecord) -> Result<Option<&LSDAActionRecord>, ExceptionHandlerFrameException> {
        let Some(rec_addr) = record.get_next_action_address() else {
            return Ok(None);
        };
        if self.table_address.as_ref() == Some(rec_addr) {
            return Ok(None);
        }
        match self.records.iter().find(|candidate| candidate.get_address() == Some(rec_addr)) {
            Some(next) => Ok(Some(next)),
            None => Err(ExceptionHandlerFrameException::with_message("Invalid action table record address")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor};
    use crate::util::task::DummyMonitor;

    /// Records at 0x1000 (filter 2, next +2 = the record at 0x1002), 0x1002 (filter 1, no next)
    /// and 0x1004 (filter 3, none).
    fn program(test: &str) -> Option<ProgramDB> {
        x86_program(test, &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0x02, 0x01, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00], execute: false }])
    }

    #[test]
    fn records_are_created_until_the_max_address() {
        let Some(p) = program("records_are_created_until_the_max_address") else { return };
        let mut table = LSDAActionTable::new();
        table.create(&p, &DummyMonitor, &at(&p, 0x1000), &at(&p, 0x1002)).unwrap();
        assert_eq!(table.get_action_records().len(), 2);
        assert_eq!(table.get_address(), Some(&at(&p, 0x1000)));
        assert_eq!(table.get_next_address(), Some(&at(&p, 0x1004)));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("(LSDA) Action Table"));
        assert_eq!(table.get_action_records().iter().map(LSDAActionRecord::get_action_type_filter).collect::<Vec<_>>(), [2, 1]);
    }

    #[test]
    fn records_are_found_by_index_and_by_byte_offset() {
        let Some(p) = program("records_are_found_by_index_and_by_byte_offset") else { return };
        let mut table = LSDAActionTable::new();
        table.create(&p, &DummyMonitor, &at(&p, 0x1000), &at(&p, 0x1004)).unwrap();
        assert_eq!(table.get_action_records().len(), 3);

        assert!(table.get_action_record(0).is_none());
        assert!(table.get_action_record(-1).is_none());
        assert_eq!(table.get_action_record(1).unwrap().get_action_type_filter(), 2);
        assert_eq!(table.get_action_record(3).unwrap().get_action_type_filter(), 3);
        assert!(table.get_action_record(4).is_none());

        // each record is two bytes
        assert_eq!(table.get_action_record_at_offset(0).unwrap().get_action_type_filter(), 2);
        assert_eq!(table.get_action_record_at_offset(1).unwrap().get_action_type_filter(), 2);
        assert_eq!(table.get_action_record_at_offset(2).unwrap().get_action_type_filter(), 1);
        assert_eq!(table.get_action_record_at_offset(5).unwrap().get_action_type_filter(), 3);
        assert!(table.get_action_record_at_offset(6).is_none());
        assert!(table.get_action_record_at_offset(-1).is_none());
    }

    #[test]
    fn the_next_action_follows_the_displacement() {
        let Some(p) = program("the_next_action_follows_the_displacement") else { return };
        let mut table = LSDAActionTable::new();
        table.create(&p, &DummyMonitor, &at(&p, 0x1000), &at(&p, 0x1004)).unwrap();
        let first = &table.get_action_records()[0];
        let next = table.get_next_action(first).unwrap().unwrap();
        assert_eq!(next.get_address(), Some(&at(&p, 0x1002)));
        // no displacement: no next action
        assert!(table.get_next_action(next).unwrap().is_none());

        // a displacement to an address that starts no record is an error
        let mut broken = LSDAActionTable::new();
        broken.create(&p, &DummyMonitor, &at(&p, 0x1001), &at(&p, 0x1001)).unwrap();
        // the record at 0x1001 reads filter 1, next +1 (0x1002 holds 0x01) -> 0x1003 is no record
        let error = broken.get_next_action(&broken.get_action_records()[0]).unwrap_err();
        assert_eq!(error.to_string(), "Invalid action table record address");
    }

    #[test]
    fn a_cancelled_monitor_creates_nothing() {
        let Some(p) = program("a_cancelled_monitor_creates_nothing") else { return };
        let mut table = LSDAActionTable::new();
        table.create(&p, &CancelledMonitor, &at(&p, 0x1000), &at(&p, 0x1004)).unwrap();
        assert!(table.get_address().is_none());
        assert!(table.get_action_records().is_empty());
    }
}
