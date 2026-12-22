use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;

/// A COFF line number entry (`CoffLineNumber`): the address (or, for the first entry of a
/// function, the function's symbol index) and the line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoffLineNumber {
    l_addr: i32,
    l_lnno: i16,
}

/// `CoffLineNumber.SIZEOF`.
pub const SIZEOF: usize = 4 + 2;

impl CoffLineNumber {
    /// Reads a line number entry at the reader's position.
    pub fn read(reader: &mut BinaryReader) -> io::Result<Self> {
        Ok(Self { l_addr: reader.read_next_int()?, l_lnno: reader.read_next_short()? })
    }

    /// `getAddress()`.
    pub fn address(&self) -> i32 {
        self.l_addr
    }

    /// `getFunctionNameSymbolIndex()`.
    pub fn function_name_symbol_index(&self) -> i64 {
        i64::from(self.l_addr)
    }

    /// `getLineNumber()`.
    pub fn line_number(&self) -> i16 {
        self.l_lnno
    }
}

impl StructConverter for CoffLineNumber {
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct("CoffLineNumber");
        tb::add(&mut s, tb::dword(), "l_addr", None)?;
        tb::add(&mut s, tb::word(), "l_lnno", None)?;
        Ok(Box::new(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_address_and_line() {
        let mut reader = BinaryReader::from_bytes(vec![0x10, 0, 0, 0, 0x2a, 0], true);
        let line = CoffLineNumber::read(&mut reader).unwrap();
        assert_eq!((line.address(), line.line_number()), (0x10, 42));
        assert_eq!(line.function_name_symbol_index(), 0x10);
    }
}
