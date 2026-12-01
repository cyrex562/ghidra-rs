//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable.LSDAHeader`.
//!
//! Defines the bounds of exception unwinding support, within a function, and unwind procedures:
//!
//! * `lpStartAddr` is the program address where support begins, encoded according to the
//!   LPStart encoding.
//! * `ttypeAddr` is the location-relative program address, encoded per the TType encoding, of
//!   the associated C++ types table (types of thrown values).
//!
//! # Divergences from the Java
//!
//! * `Address.NO_ADDRESS` (no type table) is `None`.
//! * The encoding bytes are read with `readByte`, a signed byte, and kept as `int`s, so an
//!   omitted encoding (`0xFF`) is `-1` here as in Java, and `ttypeEncoding != OMITTED_ENCODING_TYPE`
//!   (`0xFF`) holds for it too: a header with no type table still gets a type table base address
//!   (the header's own address, as its offset is 0). That is kept.

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::datatype::DwarfEncodingModeDataType;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_eh_decoder::default_space;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::{address_to_string, create_and_comment_data, label_address};
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_utils::{read_byte, read_uleb128_info};
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, CieSourceError, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::{DwarfDecodeContext, DwarfEhDataDecodeFormat, RegionDescriptor};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressRange};
use crate::program::model::data::unsigned_leb128_data_type::UnsignedLeb128DataType;
use crate::program::model::listing::CommentType;
use crate::util::task::TaskMonitor;

const BYTE_LEN: i32 = 1;
const LPSTART_PTR_TYPETABLE_FLAG: i64 = 0x01;

/// The LSDA header, which indicates the encoding for the LSDA tables.
///
/// Port of `class LSDAHeader extends GccAnalysisClass`.
#[derive(Debug, Clone)]
pub struct LSDAHeader {
    lp_start_encoding: i32,
    lp_start_addr: Option<Address>,

    has_type_table: bool,
    ttype_encoding: i32,
    ttype_offset: i64,
    ttype_addr: Option<Address>,

    call_site_table_encoding: i32,
    call_site_table_length: i32,

    header_size: i64,
    table_bounds: Option<AddressRange>,

    next_address: Option<Address>,

    cur_size: i32,
    call_site_table_header_size: i64,
}

impl LSDAHeader {
    /// `OMITTED_ENCODING_TYPE`.
    pub const OMITTED_ENCODING_TYPE: i32 = 0xFF;

    /// Constructor for the LSDA header which indicates encoding for the LSDA tables.
    ///
    /// Note: [`create`](Self::create) must be called after constructing an `LSDAHeader` to
    /// associate it with an address before any of its getters are called.
    pub fn new() -> Self {
        LSDAHeader {
            lp_start_encoding: 0xFF,
            lp_start_addr: None,
            has_type_table: false,
            ttype_encoding: Self::OMITTED_ENCODING_TYPE,
            ttype_offset: 0,
            ttype_addr: None,
            call_site_table_encoding: 0xFF_u8 as i8 as i32,
            call_site_table_length: 0,
            header_size: 0,
            table_bounds: None,
            next_address: None,
            cur_size: 0,
            call_site_table_header_size: 0,
        }
    }

    fn create_lp_start_encoding(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        create_and_comment_data(program, addr, DwarfEncodingModeDataType::data_type(), "(LSDA) LPStart Encoding", CommentType::Eol);
        self.lp_start_encoding = i32::from(read_byte(program, addr)?);

        self.cur_size += BYTE_LEN;
        address_add(addr, i64::from(BYTE_LEN))
    }

    /// `makeAddress`: the address of `offset` in the default space.
    fn make_address(program: &ProgramDB, offset: i64) -> EhResult<Address> {
        let ram = default_space(program).ok_or_else(|| CieSourceError::AddressOutOfBounds("program has no default address space".to_string()))?;
        Ok(Address::new(ram, offset))
    }

    fn create_lp_start_pointer(&mut self, program: &ProgramDB, addr: &Address, region: &RegionDescriptor) -> EhResult<Address> {
        let decoder = get_decoder(self.lp_start_encoding);
        if decoder.get_data_format() == DwarfEhDataDecodeFormat::Omit {
            self.lp_start_addr = region.get_range_start();
            return Ok(addr.clone());
        }

        let range_start = region
            .get_range_start()
            .ok_or_else(|| CieSourceError::AddressOutOfBounds("the region has no address range".to_string()))?;
        let mut ctx = DwarfDecodeContext::with_entry_point(program, addr.clone(), range_start);

        let mut raw = decoder.decode(&mut ctx)?;

        // the bottom 4 bits are *not* part of the pointer
        let controls = raw & 0x0F;
        raw |= 0xF;
        self.lp_start_addr = Some(Self::make_address(program, raw)?);

        self.has_type_table = (controls & LPSTART_PTR_TYPETABLE_FLAG) == LPSTART_PTR_TYPETABLE_FLAG;

        let encoded_len = ctx.get_encoded_length();

        let encoded_dt = decoder.get_data_type(program)?;

        create_and_comment_data(program, addr, encoded_dt, "(LSDA) LPStart Offset", CommentType::Eol);

        self.cur_size += encoded_len;
        address_add(addr, i64::from(encoded_len))
    }

    fn create_ttype_encoding(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        self.ttype_encoding = i32::from(read_byte(program, addr)?);

        create_and_comment_data(program, addr, DwarfEncodingModeDataType::data_type(), "(LSDA) TType Encoding", CommentType::Eol);

        self.cur_size += BYTE_LEN;
        address_add(addr, i64::from(BYTE_LEN))
    }

    fn create_ttype_offset(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let decoder = get_decoder(self.ttype_encoding);
        if decoder.get_data_format() == DwarfEhDataDecodeFormat::Omit {
            self.ttype_offset = 0;
            return Ok(addr.clone());
        }

        let uleb128 = read_uleb128_info(program, addr)?;

        // this offset it based from *here*..
        self.ttype_offset = uleb128.as_long() + i64::from(self.cur_size);

        create_and_comment_data(program, addr, UnsignedLeb128DataType::data_type(), "(LSDA) TType Offset", CommentType::Eol);

        address_add(addr, i64::from(uleb128.get_length()))
    }

    fn create_call_site_table_encoding(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        self.call_site_table_encoding = i32::from(read_byte(program, addr)?);

        create_and_comment_data(program, addr, DwarfEncodingModeDataType::data_type(), "(LSDA) Call Site Table Encoding", CommentType::Eol);

        self.cur_size += BYTE_LEN;
        address_add(addr, i64::from(BYTE_LEN))
    }

    fn create_call_site_table_length(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let uleb128 = read_uleb128_info(program, addr)?;

        self.call_site_table_length = uleb128.as_long() as i32;

        create_and_comment_data(program, addr, UnsignedLeb128DataType::data_type(), "(LSDA) Call Site Table Length", CommentType::Eol);

        self.cur_size += uleb128.get_length();
        address_add(addr, i64::from(uleb128.get_length()))
    }

    /// Create a LSDA Header from the bytes at `addr`.
    ///
    /// Note: this method must get called before any of the getters. A cancelled monitor creates
    /// nothing.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory for
    /// the header couldn't be read.
    pub fn create(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor, region: &RegionDescriptor, addr: &Address) -> EhResult<()> {
        if monitor.is_cancelled() {
            return Ok(());
        }

        monitor.set_message("Creating GCC Exception Table Header");
        let base_addr = addr.clone();

        let mut addr = self.create_lp_start_encoding(program, addr)?;

        addr = self.create_lp_start_pointer(program, &addr, region)?;

        addr = self.create_ttype_encoding(program, &addr)?;

        addr = self.create_ttype_offset(program, &addr)?;

        let call_site_table_start = addr.clone();
        addr = self.create_call_site_table_encoding(program, &addr)?;

        addr = self.create_call_site_table_length(program, &addr)?;

        self.header_size = addr.subtract(&base_addr);
        self.call_site_table_header_size = addr.subtract(&call_site_table_start);

        let mut extent = address_add(&addr, i64::from(self.get_call_site_table_length()) - 1)?;

        if self.ttype_encoding != Self::OMITTED_ENCODING_TYPE {
            let ttype_addr = address_add(&base_addr, self.ttype_offset)?;
            extent = ttype_addr.clone();
            self.ttype_addr = Some(ttype_addr);
        }

        self.table_bounds = Some(AddressRange::new(base_addr.clone(), extent));

        let table_label = format!("lsda_exception_table_{}", address_to_string(program, &base_addr));
        // the label is a convenience: a refusal is ignored
        let _ = label_address(program, &base_addr, &table_label);

        SetCommentCmd::new(base_addr, CommentType::Plate, Some("(LSDA) Exception Table")).apply(program);

        self.next_address = Some(addr);
        Ok(())
    }

    /// Gets the next address indicating the address after this LSDA header, or `None` if it
    /// hasn't been created at any address yet.
    pub fn get_next_address(&self) -> Option<&Address> {
        self.next_address.as_ref()
    }

    /// Gets the address range containing the LSDA header.
    pub fn get_body(&self) -> Option<&AddressRange> {
        self.table_bounds.as_ref()
    }

    /// Gets the size of this LSDA header.
    pub fn get_header_size(&self) -> i64 {
        self.header_size
    }

    /// Gets the indicator of the encoding used for the landing pad start.
    pub fn get_lp_start_encoding(&self) -> i32 {
        self.lp_start_encoding
    }

    /// Gets the landing pad start address.
    pub fn get_lp_start_address(&self) -> Option<&Address> {
        self.lp_start_addr.as_ref()
    }

    /// Determines if this LSDA has a type table.
    pub fn has_type_table(&self) -> bool {
        self.has_type_table && self.ttype_addr.is_some()
    }

    /// Gets the encoding used for the type table.
    pub fn get_ttype_encoding(&self) -> i32 {
        self.ttype_encoding
    }

    /// The offset from the type offset field to get to the base address of the type table.
    pub fn get_ttype_offset(&self) -> i32 {
        self.ttype_offset as i32
    }

    /// Gets the base address of the type table. The base address is the last byte (maximum
    /// address) of the type table. The type table is ordered in reverse. `None` is Java's
    /// `Address.NO_ADDRESS`.
    pub fn get_ttype_base_address(&self) -> Option<&Address> {
        self.ttype_addr.as_ref()
    }

    /// Gets the dwarf encoding used for the call site table.
    pub fn get_call_site_table_encoding(&self) -> i32 {
        self.call_site_table_encoding
    }

    /// Gets the length of the call site table.
    pub fn get_call_site_table_length(&self) -> i32 {
        self.call_site_table_length
    }

    /// Get the size of the header in the call site table.
    pub fn get_call_site_table_header_size(&self) -> i32 {
        self.call_site_table_header_size as i32
    }
}

impl Default for LSDAHeader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor};
    use crate::program::model::symbol::Symbol;
    use crate::util::task::DummyMonitor;

    /// A region whose function starts at 0x2000.
    fn region(p: &ProgramDB) -> RegionDescriptor {
        let mut region = RegionDescriptor::new(at(p, 0x1000));
        region.set_ip_range(AddressRange::new(at(p, 0x2000), at(p, 0x20ff)));
        region
    }

    #[test]
    fn a_header_without_a_type_table() {
        // LPStart omitted (0xff), TType omitted (0xff), call site encoding uleb128 (0x01), length 4
        let Some(p) = x86_program("a_header_without_a_type_table", &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0xff, 0xff, 0x01, 0x04, 0, 0, 0, 0, 0, 0], execute: false }]) else {
            return;
        };
        let mut header = LSDAHeader::new();
        header.create(&p, &DummyMonitor, &region(&p), &at(&p, 0x1000)).unwrap();
        assert_eq!(header.get_lp_start_address(), Some(&at(&p, 0x2000)));
        assert_eq!(header.get_call_site_table_length(), 4);
        assert_eq!(header.get_call_site_table_encoding(), 1);
        assert_eq!(header.get_header_size(), 4);
        assert_eq!(header.get_call_site_table_header_size(), 2);
        assert_eq!(header.get_next_address(), Some(&at(&p, 0x1004)));
        assert_eq!(header.get_lp_start_encoding(), -1);
        assert_eq!(header.get_ttype_encoding(), -1);
        // an omitted TType encoding reads as -1, which is not the 0xFF Java compares it with:
        // the base address is the header's own address
        assert_eq!(header.get_ttype_base_address(), Some(&at(&p, 0x1000)));
        assert!(!header.has_type_table());
        assert_eq!(header.get_ttype_offset(), 0);

        // the fields
        for (offset, length, name) in [(0x1000, 1, "dwfenc"), (0x1001, 1, "dwfenc"), (0x1002, 1, "dwfenc"), (0x1003, 1, "uleb128")] {
            let data = p.defined_data_at(&at(&p, offset)).unwrap();
            assert_eq!((data.length(), data.data_type().get_name().as_str()), (length, name), "{offset:#x}");
        }
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("(LSDA) Exception Table"));
        let symbols = p.get_symbol_table();
        let symbols = symbols.read().unwrap();
        assert_eq!(symbols.stored_primary_symbol(&at(&p, 0x1000)).unwrap().unwrap().get_name(), "lsda_exception_table_00001000");
    }

    #[test]
    fn a_header_with_an_lpstart_and_a_type_table() {
        // LPStart udata4 (0x03) = 0x2000 (low bits 0), TType udata4 (0x03), TType offset 0x10,
        // call site encoding uleb128 (0x01), length 3
        let bytes = [0x03, 0x00, 0x20, 0x00, 0x00, 0x03, 0x10, 0x01, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let Some(p) = x86_program("a_header_with_an_lpstart_and_a_type_table", &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &bytes, execute: false }]) else {
            return;
        };
        let mut header = LSDAHeader::new();
        header.create(&p, &DummyMonitor, &region(&p), &at(&p, 0x1000)).unwrap();
        // the bottom four bits are not part of the pointer: they are set in the address
        assert_eq!(header.get_lp_start_address(), Some(&at(&p, 0x200f)));
        assert!(!header.has_type_table(), "the bottom bit (0) says there is no type table");
        assert_eq!(header.get_ttype_encoding(), 3);
        // offset 0x10 plus the 6 bytes of header before the field (LPStart enc 1, pointer 4, TType enc 1)
        assert_eq!(header.get_ttype_offset(), 0x10 + 6);
        assert_eq!(header.get_ttype_base_address(), Some(&at(&p, 0x1016)));
        assert_eq!(header.get_body(), Some(&AddressRange::new(at(&p, 0x1000), at(&p, 0x1016))));
        assert_eq!(header.get_next_address(), Some(&at(&p, 0x1009)));
        assert_eq!(p.defined_data_at(&at(&p, 0x1001)).unwrap().data_type().get_name(), "dword");
    }

    #[test]
    fn a_cancelled_monitor_creates_nothing() {
        let Some(p) = x86_program("a_cancelled_monitor_creates_nothing", &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0xff, 0xff, 0x01, 0x04], execute: false }]) else {
            return;
        };
        let mut header = LSDAHeader::new();
        header.create(&p, &CancelledMonitor, &region(&p), &at(&p, 0x1000)).unwrap();
        assert!(header.get_next_address().is_none());
        assert!(p.defined_data_at(&at(&p, 0x1000)).is_none());
    }
}
