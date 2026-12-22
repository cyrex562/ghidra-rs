use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::coff::coff_machine_type::{TICOFF1MAGIC, TICOFF2MAGIC};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;

/// A COFF relocation entry (`CoffRelocation`).
///
/// `r_exa` exists only in TI COFF2 files; `ti_coff` records whether this entry came from a TI
/// COFF1/COFF2 file (Java asks its `CoffFileHeader` for the magic each time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoffRelocation {
    r_vaddr: i32,
    r_symndx: i32,
    r_exa: i16,
    r_type: i16,
    ti_coff: bool,
}

impl CoffRelocation {
    /// Reads a relocation of a file with `magic` at the reader's position.
    pub fn read(reader: &mut BinaryReader, magic: i16) -> io::Result<Self> {
        let r_vaddr = reader.read_next_int()?;
        let r_symndx = reader.read_next_int()?;
        let r_exa = if magic as u16 == TICOFF2MAGIC { reader.read_next_short()? } else { 0 };
        let r_type = reader.read_next_short()?;
        let ti_coff = matches!(magic as u16, TICOFF1MAGIC | TICOFF2MAGIC);
        Ok(Self { r_vaddr, r_symndx, r_exa, r_type, ti_coff })
    }

    /// `sizeof()`.
    pub fn sizeof(&self) -> i32 {
        if self.ti_coff {
            4 + 4 + 2 + 2
        } else {
            4 + 4 + 2
        }
    }

    /// `getAddress()`: where the relocation is performed.
    pub fn address(&self) -> i64 {
        i64::from(self.r_vaddr)
    }

    /// `getSymbolIndex()`: the symbol being relocated.
    pub fn symbol_index(&self) -> i64 {
        i64::from(self.r_symndx)
    }

    /// `getExtendedAddress()`: COFF2 only.
    pub fn extended_address(&self) -> i16 {
        self.r_exa
    }

    /// `getType()`.
    pub fn relocation_type(&self) -> i16 {
        self.r_type
    }

    /// Builds a relocation from its fields (for the relocation handlers' unit tests).
    pub fn new(address: i32, symbol_index: i32, relocation_type: i16) -> Self {
        Self { r_vaddr: address, r_symndx: symbol_index, r_exa: 0, r_type: relocation_type, ti_coff: false }
    }
}

impl StructConverter for CoffRelocation {
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct("CoffRelocation");
        tb::add(&mut s, tb::dword(), "r_vaddr", None)?;
        tb::add(&mut s, tb::dword(), "r_symndx", None)?;
        if self.ti_coff {
            tb::add(&mut s, tb::word(), "r_exa", None)?;
        }
        tb::add(&mut s, tb::word(), "r_type", None)?;
        Ok(Box::new(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_ten_byte_ms_relocation() {
        let bytes = vec![0x10, 0, 0, 0, 0x03, 0, 0, 0, 0x04, 0];
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let r = CoffRelocation::read(&mut reader, 0x8664u16 as i16).unwrap();
        assert_eq!((r.address(), r.symbol_index(), r.relocation_type(), r.sizeof()), (0x10, 3, 4, 10));
        assert_eq!(r.to_data_type().unwrap().get_length(), 10);
    }

    #[test]
    fn ti_coff2_has_an_extended_address() {
        let bytes = vec![1, 0, 0, 0, 2, 0, 0, 0, 7, 0, 9, 0];
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let r = CoffRelocation::read(&mut reader, TICOFF2MAGIC as i16).unwrap();
        assert_eq!((r.extended_address(), r.relocation_type(), r.sizeof()), (7, 9, 12));
    }
}
