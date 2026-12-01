//! Port of `ghidra.app.util.bin.format.dwarf.expression.DWARFExpressionInstruction`: an immutable
//! representation of a single [`DWARFExpression`](super::dwarf_expression::DWARFExpression)
//! instruction and its operands.
//!
//! An instruction can take 0, 1, or 2 operands; only the last can be a blob.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::leb128_info::LEB128Info;
use crate::format::dwarf::expression::dwarf_expression_opcode::DWARFExpressionOpCode;
use crate::format::dwarf::expression::dwarf_expression_operand_type::DWARFExpressionOperandType;

/// A single DWARF expression instruction. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DWARFExpressionInstruction {
    /// Mirrors the `protected final` field the evaluator reads directly as `instr.opcode`.
    pub opcode: DWARFExpressionOpCode,
    offset: i32,
    operand_types: Vec<DWARFExpressionOperandType>,
    operands: Vec<i64>,
    blob: Option<Vec<u8>>,
}

fn read_sized_blob_operand(reader: &mut BinaryReader, blob_size: i64) -> io::Result<Vec<u8>> {
    let size = usize::try_from(blob_size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("Invalid blob size {blob_size}")))?;
    reader.read_next_byte_array(size)
}

fn read_operand_value(
    operand_type: DWARFExpressionOperandType,
    reader: &mut BinaryReader,
    addr_size: i8,
    int_size: i32,
) -> io::Result<i64> {
    use DWARFExpressionOperandType::*;
    Ok(match operand_type {
        Addr => reader.read_next_unsigned_value(addr_size as usize)? as i64,
        SByte => reader.read_next_byte()? as i8 as i64,
        SShort => reader.read_next_short()? as i64,
        SInt => reader.read_next_int()? as i64,
        SLong => reader.read_next_long()?,
        UByte => reader.read_next_unsigned_byte()? as i64,
        UShort => reader.read_next_unsigned_short()? as i64,
        UInt => reader.read_next_unsigned_int()? as i64,
        // there is no mask for ulong
        ULong => reader.read_next_long()?,
        SLeb128 => LEB128Info::signed(reader)?.as_long(),
        ULeb128 => LEB128Info::unsigned(reader)?.as_long(),
        SizedBlob => return Err(io::Error::new(io::ErrorKind::InvalidData, "Can't read SIZED_BLOB as a Long value")),
        DwarfInt => reader.read_next_unsigned_value(int_size as usize)? as i64,
    })
}

impl DWARFExpressionInstruction {
    /// Reads a single instruction from the stream.
    ///
    /// `addr_size` is the size of pointers and `int_size` the size of ints. The result is never
    /// absent: a problematic instruction has the opcode `DW_OP_unknown_opcode` and holds the
    /// remainder of the stream as its blob operand.
    ///
    /// # Errors
    /// An error reading a primitive value from the stream.
    pub fn read(reader: &mut BinaryReader, addr_size: i8, int_size: i32) -> io::Result<DWARFExpressionInstruction> {
        let opcode_offset = reader.get_pointer_index();
        let opcode = reader.read_next_unsigned_byte()? as i32;
        match DWARFExpressionOpCode::parse(opcode) {
            None => {
                // back up so the raw opcode byte is included and consume the remainder of the
                // bytes in the expression because we've hit an invalid/unknown opcode and can
                // not proceed any further.
                reader.set_pointer_index(opcode_offset);
                let bytes_left = reader.length()? - reader.get_pointer_index();
                let remaining = read_sized_blob_operand(reader, bytes_left as i64)?;
                Ok(DWARFExpressionInstruction {
                    opcode: DWARFExpressionOpCode::DW_OP_unknown_opcode,
                    offset: opcode_offset as i32,
                    operand_types: vec![DWARFExpressionOperandType::SizedBlob],
                    operands: Vec::new(),
                    blob: Some(remaining),
                })
            }
            Some(op) => {
                let operand_types = op.get_operand_types();
                let mut operand_values = vec![0i64; operand_types.len()];
                let mut blob = None;
                for (i, operand_type) in operand_types.iter().enumerate() {
                    if *operand_type == DWARFExpressionOperandType::SizedBlob {
                        blob = Some(read_sized_blob_operand(reader, operand_values[i - 1])?);
                    } else {
                        operand_values[i] = read_operand_value(*operand_type, reader, addr_size, int_size)?;
                    }
                }
                Ok(DWARFExpressionInstruction {
                    opcode: op,
                    offset: opcode_offset as i32,
                    operand_types: operand_types.to_vec(),
                    operands: operand_values,
                    blob,
                })
            }
        }
    }

    /// Creates an instruction (the public constructor): `operands` are the operand values
    /// pre-converted into longs, with the operand types the opcode expects.
    pub fn new(opcode: DWARFExpressionOpCode, operands: Vec<i64>, offset: i32) -> Self {
        DWARFExpressionInstruction {
            opcode,
            offset,
            operand_types: opcode.get_operand_types().to_vec(),
            operands,
            blob: None,
        }
    }

    /// As [`Self::new`], with a blob operand (for `DW_OP_implicit_value` and the like).
    pub fn with_blob(opcode: DWARFExpressionOpCode, operands: Vec<i64>, blob: Vec<u8>, offset: i32) -> Self {
        DWARFExpressionInstruction { blob: Some(blob), ..Self::new(opcode, operands, offset) }
    }

    /// `getOperandValue(int)`: the value of the operand; not valid for a blob operand.
    ///
    /// # Panics
    /// If `opindex` is out of range, as Java's array access throws.
    pub fn get_operand_value(&self, opindex: usize) -> i64 {
        self.operands[opindex]
    }

    /// `getOperandCount()`: the number of values operands this instruction has.
    pub fn get_operand_count(&self) -> usize {
        self.operands.len()
    }

    /// `getBlob()`: the bytes of the blob operand.
    pub fn get_blob(&self) -> Option<&[u8]> {
        self.blob.as_deref()
    }

    /// `getOffset()`: the offset of this opcode, relative to the start of the expression.
    pub fn get_offset(&self) -> i32 {
        self.offset
    }

    /// `toGenericForm()`: a copy of this instruction with all its operands removed (and, as in
    /// Java, its offset reset to 0).
    pub fn to_generic_form(&self) -> Self {
        DWARFExpressionInstruction {
            opcode: self.opcode,
            offset: 0,
            operand_types: DWARFExpressionOpCode::DW_OP_unknown_opcode.get_operand_types().to_vec(),
            operands: Vec::new(),
            blob: None,
        }
    }

    /// `getOperandRepresentation(int)`: the operand formatted like `readelf` does.
    pub fn get_operand_representation(&self, op_index: usize) -> String {
        use DWARFExpressionOperandType::*;
        let value = self.operands.get(op_index).copied().unwrap_or(0);
        match self.operand_types[op_index] {
            Addr => format!("{value:x}"),
            SByte | SShort | SInt | SLong | SLeb128 => {
                // force a leading "+" for positive
                format!("{}{value}", if value > 0 { "+" } else { "" })
            }
            UByte | UShort | UInt | ULong | ULeb128 | DwarfInt => (value as u64).to_string(),
            SizedBlob => self
                .blob
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }
}

impl std::fmt::Display for DWARFExpressionInstruction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.opcode)?;
        if !self.operands.is_empty() {
            let operands: Vec<String> = self.operands.iter().map(|o| o.to_string()).collect();
            write!(f, " [{}]", operands.join(", "))?;
        }
        if let Some(blob) = &self.blob {
            let hex: Vec<String> = blob.iter().map(|b| format!("{b:02X}")).collect();
            write!(f, " blob: [{}]", hex.join(""))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DWARFExpressionOpCode::*;

    fn read_all(bytes: Vec<u8>, addr_size: i8) -> Vec<DWARFExpressionInstruction> {
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let mut result = Vec::new();
        while reader.has_next() {
            result.push(DWARFExpressionInstruction::read(&mut reader, addr_size, 4).unwrap());
        }
        result
    }

    #[test]
    fn frame_base_relative_operands_are_signed_leb128() {
        // DW_OP_fbreg -20
        let instrs = read_all(vec![0x91, 0x6c], 8);
        assert_eq!(instrs.len(), 1);
        assert_eq!(instrs[0].opcode, DW_OP_fbreg);
        assert_eq!(instrs[0].get_operand_count(), 1);
        assert_eq!(instrs[0].get_operand_value(0), -20);
        assert_eq!(instrs[0].get_offset(), 0);
        assert_eq!(instrs[0].get_operand_representation(0), "-20");
    }

    #[test]
    fn instructions_carry_their_offset_and_fixed_size_operands() {
        // DW_OP_call_frame_cfa; DW_OP_addr 0x401000; DW_OP_const2u 0x1234; DW_OP_const1s -1
        let bytes = vec![0x9c, 0x03, 0x00, 0x10, 0x40, 0, 0, 0, 0, 0, 0x0a, 0x34, 0x12, 0x09, 0xff];
        let instrs = read_all(bytes, 8);
        assert_eq!(instrs.iter().map(|i| i.opcode).collect::<Vec<_>>(), vec![DW_OP_call_frame_cfa, DW_OP_addr, DW_OP_const2u, DW_OP_const1s]);
        assert_eq!(instrs[1].get_offset(), 1);
        assert_eq!(instrs[1].get_operand_value(0), 0x401000);
        assert_eq!(instrs[1].get_operand_representation(0), "401000");
        assert_eq!(instrs[2].get_operand_value(0), 0x1234);
        assert_eq!(instrs[3].get_operand_value(0), -1);
        assert_eq!(instrs[0].get_operand_count(), 0);
    }

    #[test]
    fn address_operands_use_the_unit_pointer_size() {
        let instrs = read_all(vec![0x03, 0x00, 0x10, 0x40, 0x00], 4);
        assert_eq!(instrs.len(), 1); // the opcode and a 4 byte address
        assert_eq!(instrs[0].get_operand_value(0), 0x401000);
    }

    #[test]
    fn an_unknown_opcode_swallows_the_rest_of_the_stream_as_a_blob() {
        let instrs = read_all(vec![0x91, 0x6c, 0x01, 0x02, 0x03], 8);
        assert_eq!(instrs.len(), 2);
        assert_eq!(instrs[1].opcode, DW_OP_unknown_opcode);
        assert_eq!(instrs[1].get_blob(), Some(&[1u8, 2, 3][..]));
        assert_eq!(instrs[1].get_offset(), 2);
        assert_eq!(instrs[1].get_operand_count(), 0);
    }

    #[test]
    fn a_truncated_operand_is_an_error() {
        let mut reader = BinaryReader::from_bytes(vec![0x0a, 0x34], true);
        assert!(DWARFExpressionInstruction::read(&mut reader, 8, 4).is_err());
    }

    #[test]
    fn generic_form_drops_operands_and_resets_the_offset() {
        let instr = DWARFExpressionInstruction::new(DW_OP_fbreg, vec![-8], 5);
        let generic = instr.to_generic_form();
        assert_eq!(generic.opcode, DW_OP_fbreg);
        assert_eq!(generic.get_offset(), 0);
        assert_eq!(generic.get_operand_count(), 0);
        assert_eq!(instr.to_string(), "DW_OP_fbreg [-8]");
    }

    #[test]
    fn implicit_value_reads_its_sized_blob() {
        // DW_OP_implicit_value size 2: aa bb
        let instrs = read_all(vec![0x9e, 0x02, 0xaa, 0xbb], 8);
        assert_eq!(instrs[0].opcode, DW_OP_implicit_value);
        assert_eq!(instrs[0].get_blob(), Some(&[0xaa, 0xbb][..]));
        assert_eq!(instrs[0].to_string(), "DW_OP_implicit_value [2, 0] blob: [AABB]");
    }
}
