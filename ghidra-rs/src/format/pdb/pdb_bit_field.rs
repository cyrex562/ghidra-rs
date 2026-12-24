//! The bit-field data type of a PDB member.
//!
//! Port of `ghidra.app.util.bin.format.pdb.PdbBitField`.
//!
//! # Rust shape
//!
//! Java's `PdbBitField extends BitFieldDataType` only to carry one more fact, the bit offset a PDB
//! gives within the full base type (`bitOffsetWithinBaseType`); the data type manager never sees
//! it. Here it is a value that holds the base type, the declared size and that offset, and makes the
//! [`BitFieldDataType`] a structure or union holds (at the minimal bit offset) when asked.

use std::sync::Arc;

use crate::program::model::data::bit_field_data_type::BitFieldDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::seam_stubs::share_data_type;

/// A bit-field of a PDB member: its base type, its size in bits and its bit offset within the base type.
#[derive(Clone)]
pub struct PdbBitField {
    bit_field: Arc<BitFieldDataType>,
    base_data_type: Arc<dyn DataType>,
    bit_offset_within_base_type: i32,
}

impl PdbBitField {
    /// A PDB bit-field (`PdbBitField(DataType, int, int)`).
    ///
    /// `bit_offset_within_base_type` is the offset of the field's least significant bit within the base type, or -1
    /// when unknown.
    ///
    /// # Errors
    /// `InvalidDataTypeException` for a base type a bit-field cannot have, a size below 1 or an offset below -1.
    pub fn new(
        base_data_type: Arc<dyn DataType>,
        bit_size: i32,
        bit_offset_within_base_type: i32,
    ) -> Result<Self, InvalidDataTypeException> {
        let bit_field = BitFieldDataType::new(
            share_data_type(&base_data_type),
            bit_size,
            Self::minimal_bit_offset(bit_offset_within_base_type),
        )?;
        if bit_size < 1 {
            return Err(InvalidDataTypeException::with_message(format!("invalid PDB bit size: {bit_size}")));
        }
        if bit_offset_within_base_type < -1 {
            return Err(InvalidDataTypeException::with_message(format!(
                "invalid PDB bit offset: {bit_offset_within_base_type}"
            )));
        }
        Ok(PdbBitField { bit_field: Arc::new(bit_field), base_data_type, bit_offset_within_base_type })
    }

    /// `getMinimalBitOffset`: little endian packing (least significant bit first).
    fn minimal_bit_offset(bit_offset_within_base_type: i32) -> i32 {
        if bit_offset_within_base_type < 0 {
            return 0;
        }
        bit_offset_within_base_type % 8
    }

    /// The bit offset within the full base type, -1 when unknown (`getBitOffsetWithinBase`).
    pub fn get_bit_offset_within_base(&self) -> i32 {
        self.bit_offset_within_base_type
    }

    /// The bit-field data type a structure holds (`BitFieldDataType`, at the minimal bit offset).
    pub fn bit_field_data_type(&self) -> &Arc<BitFieldDataType> {
        &self.bit_field
    }

    /// The base data type (`getBaseDataType`).
    pub fn get_base_data_type(&self) -> &Arc<dyn DataType> {
        &self.base_data_type
    }

    /// The size of the base type in bytes (`getBaseTypeSize`).
    pub fn get_base_type_size(&self) -> i32 {
        self.bit_field.get_base_type_size()
    }

    /// The bit size, as the base type allows it (`getBitSize`).
    pub fn get_bit_size(&self) -> i32 {
        self.bit_field.get_bit_size()
    }

    /// The bit size as declared (`getDeclaredBitSize`).
    pub fn get_declared_bit_size(&self) -> i32 {
        self.bit_field.get_declared_bit_size()
    }

    /// The bit offset in the storage unit (`getBitOffset`): the offset within the base type modulo 8.
    pub fn get_bit_offset(&self) -> i32 {
        self.bit_field.get_bit_offset()
    }

    /// The size in bytes of the storage unit (`getStorageSize`).
    pub fn get_storage_size(&self) -> i32 {
        self.bit_field.get_storage_size()
    }
}

impl std::fmt::Display for PdbBitField {
    /// `PdbBitField.toString`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}(baseSize:{},bitOffsetInBase:{})",
            self.bit_field.get_display_name(),
            self.get_base_type_size(),
            self.bit_offset_within_base_type
        )
    }
}

impl std::fmt::Debug for PdbBitField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::data::integer_data_type::IntegerDataType;

    fn int() -> Arc<dyn DataType> {
        Arc::new(IntegerDataType::new(None))
    }

    #[test]
    fn the_minimal_offset_is_the_offset_within_the_base_type_modulo_eight() {
        let field = PdbBitField::new(int(), 3, 11).unwrap();
        assert_eq!(field.get_bit_offset_within_base(), 11);
        assert_eq!(field.get_bit_offset(), 3);
        assert_eq!(field.get_declared_bit_size(), 3);
        assert_eq!(field.get_base_type_size(), 4);
        assert_eq!(field.get_storage_size(), 1);
    }

    #[test]
    fn an_unknown_offset_is_zero_in_the_storage_unit() {
        let field = PdbBitField::new(int(), 5, -1).unwrap();
        assert_eq!(field.get_bit_offset_within_base(), -1);
        assert_eq!(field.get_bit_offset(), 0);
    }

    #[test]
    fn a_size_below_one_and_an_offset_below_minus_one_are_invalid() {
        assert!(PdbBitField::new(int(), 0, 0).is_err());
        assert!(PdbBitField::new(int(), 3, -2).is_err());
    }

    #[test]
    fn it_prints_with_its_base_size_and_offset() {
        let field = PdbBitField::new(int(), 3, 2).unwrap();
        assert_eq!(field.to_string(), "int:3(baseSize:4,bitOffsetInBase:2)");
    }
}
