//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable.LSDATypeTable`.
//!
//! Stores addresses of `__type_info` structures for thrown values. Used by the Unwind routines to
//! determine if a given catch block appropriately handles a given exception-of-type.

use std::sync::Arc;

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::{add_memory_reference, create_and_comment_data};
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::DwarfDecodeContext;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::CommentType;
use crate::program::model::symbol::RefType;
use crate::util::task::TaskMonitor;

/// The type references of an LSDA, which the call sites' catch actions name by index.
///
/// Port of `class LSDATypeTable extends GccAnalysisClass`.
#[derive(Debug, Clone, Default)]
pub struct LSDATypeTable {
    next_address: Option<Address>,
    type_info_addrs: Vec<Address>,
}

impl LSDATypeTable {
    /// Constructor for a table of references to types that are associated with catch actions.
    ///
    /// Note: [`create`](Self::create) must be called after constructing an `LSDATypeTable` to
    /// associate it with an address before any of its getters are called.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a LSDA Type Table from the bytes between `bottom` and `top`, decoded as
    /// `ttype_encoding` says. This table is built from bottom-to-top.
    ///
    /// Note: this method must get called before any of the getters. A cancelled monitor creates
    /// nothing.
    ///
    /// # Errors
    /// [`ExceptionHandlerFrameException`](crate::app::plugin::exceptionhandlers::gcc::ExceptionHandlerFrameException)
    /// if the encoding has no data type.
    pub fn create(
        &mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        ttype_encoding: i32,
        bottom: &Address,
        top: Option<&Address>,
    ) -> EhResult<()> {
        let Some(top) = top else {
            return Ok(());
        };
        if monitor.is_cancelled() {
            return Ok(());
        }

        monitor.set_message("Creating LSDA Type Table");

        let decoder = get_decoder(ttype_encoding);

        let encoded_dt = decoder.get_data_type(program)?;
        let stride = i64::from(decoder.get_decode_size(program));

        let comment = "Type Reference";

        let top = Self::align4(program, top)?;

        let mut addr = address_add(bottom, -(stride - 1))?;

        while addr >= top {
            let mut ctx = DwarfDecodeContext::new(program, addr.clone());

            match decoder.decode_address(&mut ctx) {
                Ok(type_ref) => {
                    self.type_info_addrs.push(type_ref.clone());

                    create_and_comment_data(program, &addr, Arc::clone(&encoded_dt), comment, CommentType::Eol);

                    if type_ref.offset() != 0 {
                        add_memory_reference(program, &addr, &type_ref, RefType::Data);
                    }
                }
                Err(_) => {
                    SetCommentCmd::new(addr.clone(), CommentType::Eol, Some("Unable to resolve pointer")).apply(program);
                }
            }

            addr = address_add(&addr, -stride)?;
        }

        SetCommentCmd::new(top, CommentType::Plate, Some("(LSDA) Type Table")).apply(program);

        self.next_address = Some(address_add(bottom, 1)?);
        Ok(())
    }

    /// Aligns `addr` up to a multiple of four, laying a byte array over the padding.
    fn align4(program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let incr = 4 - (addr.offset() & 0x3) as i32;
        if incr == 4 {
            return Ok(addr.clone());
        }

        let padding: Arc<dyn DataType> = Arc::new(
            ArrayDataType::with_element_length(ByteDataType::data_type(), incr, 1)
                .map_err(crate::app::plugin::exceptionhandlers::gcc::ExceptionHandlerFrameException::with_message)?,
        );
        create_and_comment_data(program, addr, padding, " -- alignment pad", CommentType::Eol);

        address_add(addr, i64::from(incr))
    }

    /// Gets the address of the type information from the reference record at the specified
    /// (1-based) index in the table, or `None` (Java's `Address.NO_ADDRESS`) for an index outside
    /// the table.
    pub fn get_type_info_address(&self, index: i32) -> Option<&Address> {
        if index <= 0 || index as usize > self.type_info_addrs.len() {
            return None;
        }
        self.type_info_addrs.get(index as usize - 1) // Adjust since the array is 0 based.
    }

    /// Gets the address after this type table, or `None` if it hasn't been created at any address
    /// yet.
    pub fn get_next_address(&self) -> Option<&Address> {
        self.next_address.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor};
    use crate::program::model::symbol::Reference;
    use crate::util::task::DummyMonitor;

    /// `.gcc_except_table` at 0x1000 holding 0x1000..0x1020; the type table is built from the
    /// udata4 entries at 0x1018 (type 1), 0x1014 (type 2) and 0x1010 (type 3), the last of which is
    /// 0 (a catch-all).
    fn program(test: &str) -> Option<ProgramDB> {
        let mut bytes = vec![0u8; 0x20];
        bytes[0x18..0x1c].copy_from_slice(&0x3000u32.to_le_bytes());
        bytes[0x14..0x18].copy_from_slice(&0x3100u32.to_le_bytes());
        x86_program(
            test,
            &[
                Block { name: ".gcc_except_table", start: 0x1000, bytes: &bytes, execute: false },
                Block { name: ".data", start: 0x3000, bytes: &[0; 0x200], execute: false },
            ],
        )
    }

    #[test]
    fn entries_are_built_from_the_bottom_up_and_looked_up_by_index() {
        let Some(p) = program("entries_are_built_from_the_bottom_up_and_looked_up_by_index") else { return };
        let mut table = LSDATypeTable::new();
        // the table's top is 0x1010 (aligned) and its base (last byte) 0x101b
        table.create(&p, &DummyMonitor, 0x03, &at(&p, 0x101b), Some(&at(&p, 0x1010))).unwrap();

        // stride 4: entries at 0x1018, 0x1014, 0x1010
        assert_eq!(table.get_type_info_address(1), Some(&at(&p, 0x3000)));
        assert_eq!(table.get_type_info_address(2), Some(&at(&p, 0x3100)));
        assert_eq!(table.get_type_info_address(3), Some(&at(&p, 0)));
        assert_eq!(table.get_type_info_address(0), None);
        assert_eq!(table.get_type_info_address(4), None);
        assert_eq!(table.get_next_address(), Some(&at(&p, 0x101c)));

        for offset in [0x1010, 0x1014, 0x1018] {
            let data = p.defined_data_at(&at(&p, offset)).unwrap();
            assert_eq!((data.length(), data.data_type().get_name().as_str()), (4, "dword"), "{offset:#x}");
            assert_eq!(p.get_comment(CommentType::Eol, &at(&p, offset)).as_deref(), Some("Type Reference"));
        }
        assert_eq!(p.references_from(&at(&p, 0x1018))[0].to_address(), at(&p, 0x3000));
        assert!(p.references_from(&at(&p, 0x1010)).is_empty(), "a null type reference is not a reference");
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1010)).as_deref(), Some("(LSDA) Type Table"));
    }

    #[test]
    fn an_unaligned_top_is_padded_to_four_bytes() {
        let Some(p) = program("an_unaligned_top_is_padded_to_four_bytes") else { return };
        let mut table = LSDATypeTable::new();
        table.create(&p, &DummyMonitor, 0x03, &at(&p, 0x101b), Some(&at(&p, 0x100d))).unwrap();
        let pad = p.defined_data_at(&at(&p, 0x100d)).unwrap();
        assert_eq!((pad.length(), pad.data_type().get_name().as_str()), (3, "byte[3]"));
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x100d)).as_deref(), Some(" -- alignment pad"));
        // the entries still start at the aligned top
        assert!(p.defined_data_at(&at(&p, 0x1010)).is_some());
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1010)).as_deref(), Some("(LSDA) Type Table"));
    }

    #[test]
    fn no_top_or_a_cancelled_monitor_creates_nothing() {
        let Some(p) = program("no_top_or_a_cancelled_monitor_creates_nothing") else { return };
        let mut table = LSDATypeTable::new();
        table.create(&p, &DummyMonitor, 0x03, &at(&p, 0x101b), None).unwrap();
        table.create(&p, &CancelledMonitor, 0x03, &at(&p, 0x101b), Some(&at(&p, 0x1010))).unwrap();
        assert!(table.get_next_address().is_none());
        assert!(p.defined_data_at(&at(&p, 0x1018)).is_none());
    }
}
