//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable.LSDAActionRecord`.
//!
//! A record that associates the type info with a catch action.
//!
//! # Divergences from the Java
//!
//! * `getNextAction()` asks the action table that holds the record, and the record does not hold
//!   the table (a record is owned by its table). It is
//!   [`LSDAActionTable::get_next_action`](super::lsda_action_table::LSDAActionTable::get_next_action),
//!   which takes the record.
//! * `Address.NO_ADDRESS` (no next action) is `None`.
//! * The unused `RegionDescriptor` constructor parameter is dropped.

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::create_and_comment_data;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_utils::read_sleb128_info;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::signed_leb128_data_type::SignedLeb128DataType;
use crate::program::model::listing::CommentType;
use crate::util::task::TaskMonitor;

/// A record that associates the type info with a catch action.
///
/// Port of `class LSDAActionRecord extends GccAnalysisClass`.
#[derive(Debug, Clone, Default)]
pub struct LSDAActionRecord {
    record_address: Option<Address>,
    next_address: Option<Address>,

    type_filter: i32,
    displacement_to_next: i32,
    next_action_address: Option<Address>,
    size: i32,
}

impl LSDAActionRecord {
    /// Port of `LSDAActionRecord.NO_ACTION`.
    pub const NO_ACTION: i64 = 0;

    /// Constructor for an action record.
    ///
    /// Note: [`create`](Self::create) must be called after constructing an `LSDAActionRecord` to
    /// associate it with an address before any of its getters are called.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates data for an action record at the indicated address and creates a comment to
    /// identify it as an action record.
    ///
    /// Note: this method must get called before any of the getters. A cancelled monitor creates
    /// nothing.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if the
    /// record can't be read.
    pub fn create(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor, address: &Address) -> EhResult<()> {
        if monitor.is_cancelled() {
            return Ok(());
        }
        self.record_address = Some(address.clone());

        self.size = 0;

        let mut addr = self.create_type_filter(program, address)?;
        addr = self.create_next_action_ref(program, &addr)?;

        SetCommentCmd::new(address.clone(), CommentType::Plate, Some("(LSDA) Action Record")).apply(program);

        self.next_address = Some(addr);
        Ok(())
    }

    fn create_type_filter(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let sleb128 = read_sleb128_info(program, addr)?;

        self.type_filter = sleb128.as_long() as i32;

        create_and_comment_data(program, addr, SignedLeb128DataType::data_type(), "(LSDA Action Table) Type Filter", CommentType::Eol);

        self.size += sleb128.get_length();

        address_add(addr, i64::from(sleb128.get_length()))
    }

    fn create_next_action_ref(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let sleb128 = read_sleb128_info(program, addr)?;

        self.displacement_to_next = sleb128.as_long() as i32;

        self.next_action_address = if self.displacement_to_next == 0 {
            None
        } else {
            Some(address_add(addr, i64::from(self.displacement_to_next))?)
        };

        create_and_comment_data(program, addr, SignedLeb128DataType::data_type(), "(LSDA Action Table) Next-Action Reference", CommentType::Eol);

        self.size += sleb128.get_length();

        address_add(addr, i64::from(sleb128.get_length()))
    }

    /// Gets the filter value indicating which type is associated with this action record.
    pub fn get_action_type_filter(&self) -> i32 {
        self.type_filter
    }

    /// Gets the base address of the next action record to consider in the action table, or
    /// `None` where there is none.
    pub fn get_next_action_address(&self) -> Option<&Address> {
        self.next_action_address.as_ref()
    }

    /// Gets the next address indicating the address after this action record, or `None` if this
    /// action record hasn't been created at any address yet.
    pub fn get_next_address(&self) -> Option<&Address> {
        self.next_address.as_ref()
    }

    /// Gets the base address (minimum address) indicating the start of this action record, or
    /// `None` if it hasn't been created at any address yet.
    pub fn get_address(&self) -> Option<&Address> {
        self.record_address.as_ref()
    }

    /// Gets the size of the action record or 0 if this action record hasn't been created at any
    /// address yet.
    pub fn get_size(&self) -> i32 {
        self.size
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor};
    use crate::util::task::DummyMonitor;

    #[test]
    fn a_record_is_two_sleb128_fields() {
        // type filter 1, next action 0 (none); then type filter 2, next action -2 (back to the first)
        let Some(p) = x86_program("a_record_is_two_sleb128_fields", &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0x01, 0x00, 0x02, 0x7e], execute: false }]) else {
            return;
        };
        let mut first = LSDAActionRecord::new();
        first.create(&p, &DummyMonitor, &at(&p, 0x1000)).unwrap();
        assert_eq!(first.get_action_type_filter(), 1);
        assert_eq!(first.get_next_action_address(), None);
        assert_eq!(first.get_size(), 2);
        assert_eq!(first.get_address(), Some(&at(&p, 0x1000)));
        assert_eq!(first.get_next_address(), Some(&at(&p, 0x1002)));
        for offset in [0x1000, 0x1001] {
            let data = p.defined_data_at(&at(&p, offset)).unwrap();
            assert_eq!((data.length(), data.data_type().get_name().as_str()), (1, "sleb128"));
        }
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("(LSDA) Action Record"));
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x1001)).as_deref(), Some("(LSDA Action Table) Next-Action Reference"));

        let mut second = LSDAActionRecord::new();
        second.create(&p, &DummyMonitor, &at(&p, 0x1002)).unwrap();
        assert_eq!(second.get_action_type_filter(), 2);
        // the displacement is from the next-action field, at 0x1003
        assert_eq!(second.get_next_action_address(), Some(&at(&p, 0x1001)));
    }

    #[test]
    fn a_cancelled_monitor_creates_nothing() {
        let Some(p) = x86_program("a_cancelled_monitor_creates_nothing", &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0x01, 0x00], execute: false }]) else {
            return;
        };
        let mut record = LSDAActionRecord::new();
        record.create(&p, &CancelledMonitor, &at(&p, 0x1000)).unwrap();
        assert!(record.get_address().is_none());
        assert_eq!(record.get_size(), 0);
        assert!(p.defined_data_at(&at(&p, 0x1000)).is_none());
        assert_eq!(LSDAActionRecord::NO_ACTION, 0);
    }
}
