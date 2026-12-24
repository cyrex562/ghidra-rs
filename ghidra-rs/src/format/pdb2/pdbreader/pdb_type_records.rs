//! The type records of a PDB's TPI stream (`TypeProgramInterface` with the `AbstractMsType` hierarchy of
//! `ghidra.app.util.bin.format.pdb2.pdbreader.type`), for the records C and C++ programs use.
//!
//! # Rust shape
//!
//! Java has a class per record kind (about 140), each with `PDB_ID` and a deserializing constructor, found by
//! `TypeParser`'s switch. A closed set of record kinds is an `enum`, so the kinds a compiler emits for
//! C code are the variants of [`MsType`] and any other kind is [`MsType::Other`] with its leaf number, which
//! the applier reports as unsupported as Java reports a type it has no applier for.
//!
//! # Not ported
//!
//! The 16-bit-era `*16t`/`*St` record layouts, the member-function, method-list, virtual-table, base-class
//! and bit-field-in-class kinds C++ needs beyond what the fixtures carry (they parse as [`MsType::Other`]), and
//! the item (IPI) records.

use crate::format::pdb2::pdbreader::pdb_exception::PdbException;

/// `LF_MODIFIER`.
pub const LF_MODIFIER: u16 = 0x1001;
/// `LF_POINTER`.
pub const LF_POINTER: u16 = 0x1002;
/// `LF_PROCEDURE`.
pub const LF_PROCEDURE: u16 = 0x1008;
/// `LF_MFUNCTION`.
pub const LF_MFUNCTION: u16 = 0x1009;
/// `LF_ARGLIST`.
pub const LF_ARGLIST: u16 = 0x1201;
/// `LF_FIELDLIST`.
pub const LF_FIELDLIST: u16 = 0x1203;
/// `LF_BITFIELD`.
pub const LF_BITFIELD: u16 = 0x1205;
/// `LF_ARRAY`.
pub const LF_ARRAY: u16 = 0x1503;
/// `LF_CLASS`.
pub const LF_CLASS: u16 = 0x1504;
/// `LF_STRUCTURE`.
pub const LF_STRUCTURE: u16 = 0x1505;
/// `LF_UNION`.
pub const LF_UNION: u16 = 0x1506;
/// `LF_ENUM`.
pub const LF_ENUM: u16 = 0x1507;

const LF_BCLASS: u16 = 0x1400;
const LF_VFUNCTAB: u16 = 0x1409;
const LF_ENUMERATE: u16 = 0x1502;
const LF_MEMBER: u16 = 0x150d;
const LF_STMEMBER: u16 = 0x150e;
const LF_METHOD: u16 = 0x150f;
const LF_NESTTYPE: u16 = 0x1510;
const LF_ONEMETHOD: u16 = 0x1511;

/// The data types below `0x1000` are the primitives (`PrimitiveMsType`); the first record is this number.
pub const FIRST_RECORD_NUMBER: u32 = 0x1000;

/// `MsTypeField` of a field list (`AbstractMemberMsType` and the other `*MsType` leaves that only occur inside an
/// `LF_FIELDLIST`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldListEntry {
    /// `LF_MEMBER`: a non-static data member.
    Member {
        /// The member's `ClassFieldMsAttributes` bits.
        attributes: u16,
        /// The member's type.
        type_index: u32,
        /// The member's byte offset in its aggregate.
        offset: u64,
        /// The member's name.
        name: String,
    },
    /// `LF_ENUMERATE`: a named value of an enum.
    Enumerate {
        /// The attribute bits.
        attributes: u16,
        /// The value (sign-extended from its numeric leaf).
        value: i64,
        /// The name.
        name: String,
    },
    /// `LF_STMEMBER`: a static data member.
    StaticMember {
        /// The attribute bits.
        attributes: u16,
        /// The member's type.
        type_index: u32,
        /// The name.
        name: String,
    },
    /// `LF_NESTTYPE`: a type nested in the aggregate.
    NestedType {
        /// The nested type.
        type_index: u32,
        /// The name.
        name: String,
    },
    /// `LF_BCLASS`: a direct non-virtual base class.
    BaseClass {
        /// The attribute bits.
        attributes: u16,
        /// The base class.
        type_index: u32,
        /// The base's offset.
        offset: u64,
    },
    /// `LF_VFUNCTAB`: the virtual function table pointer.
    VirtualFunctionTablePointer {
        /// The pointer's type.
        type_index: u32,
    },
    /// `LF_METHOD` or `LF_ONEMETHOD`: a member function (the applier needs only that there is one).
    Method {
        /// The method's name.
        name: String,
    },
}

/// The `ClassFieldMsAttributes`-independent `MsProperty` bits a composite records.
pub mod property {
    /// The aggregate is a forward reference (`isForwardReference`).
    pub const FORWARD_REFERENCE: u16 = 0x0080;
    /// The aggregate has a unique (mangled) name after its name (`hasUniqueName`).
    pub const HAS_UNIQUE_NAME: u16 = 0x0200;
    /// The aggregate is sealed.
    pub const SEALED: u16 = 0x0400;
    /// The aggregate is a scoped definition (`isScoped`, nested in another).
    pub const SCOPED: u16 = 0x0100;
}

/// `PointerMsType`: how the pointer is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerAttributes {
    /// The `ptrtype` field: `0x0a` near32, `0x0c` near64, ...
    pub kind: u8,
    /// The `ptrmode` field: `0` pointer, `1` lvalue reference, `2` member data pointer, `3` member function
    /// pointer, `4` rvalue reference.
    pub mode: u8,
    /// The pointer's size in bytes.
    pub size: u8,
    /// The `isflat32`, `volatile`, `const`, `unaligned` and `restrict` bits (bits 0 to 4 here).
    pub flags: u32,
    /// For a member pointer (modes 2 and 3), the class containing the member
    /// (`getMemberPointerContainingClassRecordNumber`); 0 otherwise.
    pub containing_class: u32,
    /// For a member pointer, the `MemberPointerType` value (`pdm16_nonvirt` is 0 ...); 0 otherwise.
    pub member_pointer_type: u16,
}

/// One type record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsType {
    /// `LF_MODIFIER`: a `const`/`volatile`/`unaligned` view of another type.
    Modifier {
        /// The underlying type.
        underlying: u32,
        /// The `const` bit.
        is_const: bool,
        /// The `volatile` bit.
        is_volatile: bool,
        /// The `unaligned` bit.
        is_unaligned: bool,
    },
    /// `LF_POINTER`.
    Pointer {
        /// The pointed-to type.
        underlying: u32,
        /// The pointer's attributes.
        attributes: PointerAttributes,
    },
    /// `LF_PROCEDURE`.
    Procedure {
        /// The return type.
        return_type: u32,
        /// The `CallingConvention` byte.
        calling_convention: u8,
        /// The function attribute byte (`FunctionMsAttributes`: bit 0 C++ return UDT, bit 1 constructor).
        attributes: u8,
        /// The number of parameters the record declares.
        parameter_count: u16,
        /// The `LF_ARGLIST` of the parameters.
        argument_list: u32,
    },
    /// `LF_MFUNCTION` (`AbstractMemberFunctionMsType`): a member function of a class.
    MemberFunction {
        /// The return type.
        return_type: u32,
        /// The class the function is a member of.
        containing_class: u32,
        /// The type of the `this` pointer (`T_NOTYPE`, 0, for a static member function).
        this_pointer: u32,
        /// The `CallingConvention` byte.
        calling_convention: u8,
        /// The function attribute byte (`FunctionMsAttributes`: bit 0 C++ return UDT, bit 1 constructor).
        attributes: u8,
        /// The number of parameters the record declares.
        parameter_count: u16,
        /// The `LF_ARGLIST` of the parameters (not counting `this`).
        argument_list: u32,
        /// The `this` adjuster (`getThisAdjuster`).
        this_adjuster: i32,
    },
    /// `LF_ARGLIST`.
    ArgumentList {
        /// The parameters' types.
        arguments: Vec<u32>,
    },
    /// `LF_FIELDLIST`.
    FieldList {
        /// The entries, in order.
        entries: Vec<FieldListEntry>,
    },
    /// `LF_STRUCTURE`, `LF_CLASS` or `LF_UNION`.
    Composite {
        /// Which of the three.
        kind: CompositeKind,
        /// The member count the record declares.
        count: u16,
        /// The `MsProperty` word.
        property: u16,
        /// The `LF_FIELDLIST` of the members (0 for none).
        field_list: u32,
        /// The size in bytes.
        size: u64,
        /// The name.
        name: String,
        /// The unique (mangled) name, when `property` says there is one.
        unique_name: Option<String>,
    },
    /// `LF_ENUM`.
    Enum {
        /// The member count the record declares.
        count: u16,
        /// The `MsProperty` word.
        property: u16,
        /// The underlying integer type.
        underlying: u32,
        /// The `LF_FIELDLIST` of the enumerates.
        field_list: u32,
        /// The name.
        name: String,
        /// The unique (mangled) name.
        unique_name: Option<String>,
    },
    /// `LF_ARRAY`.
    Array {
        /// The element type.
        element: u32,
        /// The index type.
        index: u32,
        /// The array's size in bytes.
        size: u64,
        /// The name (usually empty).
        name: String,
    },
    /// `LF_BITFIELD`.
    BitField {
        /// The type of the container.
        base: u32,
        /// The number of bits.
        length: u8,
        /// The position of the least significant bit.
        position: u8,
    },
    /// A record kind the reader does not parse (`UnknownMsType`/a type the applier has no use for).
    Other {
        /// The leaf number.
        kind: u16,
    },
}

/// Whether an aggregate is a `struct`, a `class` or a `union`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeKind {
    /// `LF_STRUCTURE` (`AbstractStructureMsType`).
    Structure,
    /// `LF_CLASS` (`AbstractClassMsType`).
    Class,
    /// `LF_UNION` (`AbstractUnionMsType`).
    Union,
}

/// A cursor over the bytes of a record (`PdbByteReader`).
pub struct RecordReader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> RecordReader<'a> {
    /// A reader at the start of `data`.
    pub fn new(data: &'a [u8]) -> Self {
        RecordReader { data, at: 0 }
    }

    /// The reader's offset.
    pub fn position(&self) -> usize {
        self.at
    }

    /// Whether bytes remain.
    pub fn has_more(&self) -> bool {
        self.at < self.data.len()
    }

    /// `parseUnsignedByteVal`.
    pub fn u8(&mut self) -> Result<u8, PdbException> {
        let b = *self.data.get(self.at).ok_or_else(|| PdbException::new("PDB: record ends early"))?;
        self.at += 1;
        Ok(b)
    }

    /// `parseUnsignedShortVal`.
    pub fn u16(&mut self) -> Result<u16, PdbException> {
        let b = self.data.get(self.at..self.at + 2).ok_or_else(|| PdbException::new("PDB: record ends early"))?;
        self.at += 2;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    /// `parseUnsignedIntVal`.
    pub fn u32(&mut self) -> Result<u32, PdbException> {
        let b = self.data.get(self.at..self.at + 4).ok_or_else(|| PdbException::new("PDB: record ends early"))?;
        self.at += 4;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Skips `n` bytes.
    pub fn skip(&mut self, n: usize) -> Result<(), PdbException> {
        if self.at + n > self.data.len() {
            return Err(PdbException::new("PDB: record ends early"));
        }
        self.at += n;
        Ok(())
    }

    /// `parseNumeric` (`Numeric`): a value below `0x8000` is itself, else the leaf says its width and
    /// signedness. The result is the value as a 64-bit number (a `u64` leaf keeps its bits).
    pub fn numeric(&mut self) -> Result<i64, PdbException> {
        let leaf = self.u16()?;
        if leaf < 0x8000 {
            return Ok(i64::from(leaf));
        }
        Ok(match leaf {
            0x8000 => i64::from(self.u8()? as i8),
            0x8001 => i64::from(self.u16()? as i16),
            0x8002 => i64::from(self.u16()?),
            0x8003 => i64::from(self.u32()? as i32),
            0x8004 => i64::from(self.u32()?),
            0x8009 | 0x800a => {
                let lo = u64::from(self.u32()?);
                let hi = u64::from(self.u32()?);
                (lo | (hi << 32)) as i64
            }
            other => return Err(PdbException::new(format!("PDB: unsupported numeric leaf {other:#06x}"))),
        })
    }

    /// `parseString` of a null-terminated UTF-8 name.
    pub fn cstring(&mut self) -> Result<String, PdbException> {
        let rest = &self.data[self.at.min(self.data.len())..];
        let end = rest.iter().position(|&b| b == 0).ok_or_else(|| PdbException::new("PDB: unterminated name"))?;
        let name = String::from_utf8_lossy(&rest[..end]).into_owned();
        self.at += end + 1;
        Ok(name)
    }

    /// Skips the `LF_PAD` bytes (`0xf0`..`0xff`) that align the entries of a field list.
    fn skip_padding(&mut self) {
        while let Some(&b) = self.data.get(self.at) {
            if b < 0xf0 {
                break;
            }
            self.at += usize::from(b & 0x0f).max(1);
        }
    }
}

fn parse_field_list(body: &[u8]) -> Vec<FieldListEntry> {
    let mut reader = RecordReader::new(body);
    let mut entries = Vec::new();
    while reader.has_more() {
        reader.skip_padding();
        if !reader.has_more() {
            break;
        }
        let entry = (|| -> Result<Option<FieldListEntry>, PdbException> {
            let leaf = reader.u16()?;
            Ok(Some(match leaf {
                LF_MEMBER => {
                    let attributes = reader.u16()?;
                    let type_index = reader.u32()?;
                    let offset = reader.numeric()? as u64;
                    FieldListEntry::Member { attributes, type_index, offset, name: reader.cstring()? }
                }
                LF_ENUMERATE => {
                    let attributes = reader.u16()?;
                    let value = reader.numeric()?;
                    FieldListEntry::Enumerate { attributes, value, name: reader.cstring()? }
                }
                LF_STMEMBER => {
                    let attributes = reader.u16()?;
                    let type_index = reader.u32()?;
                    FieldListEntry::StaticMember { attributes, type_index, name: reader.cstring()? }
                }
                LF_NESTTYPE => {
                    reader.skip(2)?;
                    let type_index = reader.u32()?;
                    FieldListEntry::NestedType { type_index, name: reader.cstring()? }
                }
                LF_BCLASS => {
                    let attributes = reader.u16()?;
                    let type_index = reader.u32()?;
                    FieldListEntry::BaseClass { attributes, type_index, offset: reader.numeric()? as u64 }
                }
                LF_VFUNCTAB => {
                    reader.skip(2)?;
                    FieldListEntry::VirtualFunctionTablePointer { type_index: reader.u32()? }
                }
                LF_METHOD => {
                    reader.skip(6)?;
                    FieldListEntry::Method { name: reader.cstring()? }
                }
                LF_ONEMETHOD => {
                    let attributes = reader.u16()?;
                    reader.skip(4)?;
                    // an introducing virtual method (`mprop` 4 or 6 in bits 2..4) carries its vtable offset
                    if matches!((attributes >> 2) & 7, 4 | 6) {
                        reader.skip(4)?;
                    }
                    FieldListEntry::Method { name: reader.cstring()? }
                }
                // an entry the reader does not know cannot be skipped: the rest of the list is lost
                _ => return Ok(None),
            }))
        })();
        match entry {
            Ok(Some(entry)) => entries.push(entry),
            _ => break,
        }
    }
    entries
}

impl MsType {
    /// `TypeParser.parse`: the type record of leaf number `kind` whose body (after the length and leaf fields) is
    /// `body`.
    ///
    /// # Errors
    /// [`PdbException`] if a record this reader parses ends before its fields do.
    pub fn parse(kind: u16, body: &[u8]) -> Result<MsType, PdbException> {
        let mut r = RecordReader::new(body);
        Ok(match kind {
            LF_MODIFIER => {
                let underlying = r.u32()?;
                let modifiers = r.u16()?;
                MsType::Modifier { underlying, is_const: modifiers & 1 != 0, is_volatile: modifiers & 2 != 0, is_unaligned: modifiers & 4 != 0 }
            }
            LF_POINTER => {
                let underlying = r.u32()?;
                let word = r.u32()?;
                let mode = ((word >> 5) & 7) as u8;
                // `parseExtendedPointerInfo`: a member pointer names its class and the kind of member pointer
                let (containing_class, member_pointer_type) = if mode == 2 || mode == 3 {
                    (r.u32().unwrap_or(0), r.u16().unwrap_or(0))
                } else {
                    (0, 0)
                };
                MsType::Pointer {
                    underlying,
                    attributes: PointerAttributes {
                        kind: (word & 0x1f) as u8,
                        mode,
                        size: ((word >> 13) & 0x3f) as u8,
                        flags: (word >> 8) & 0x1f,
                        containing_class,
                        member_pointer_type,
                    },
                }
            }
            LF_PROCEDURE => {
                let return_type = r.u32()?;
                let calling_convention = r.u8()?;
                let attributes = r.u8()?;
                let parameter_count = r.u16()?;
                MsType::Procedure { return_type, calling_convention, attributes, parameter_count, argument_list: r.u32()? }
            }
            LF_MFUNCTION => {
                let return_type = r.u32()?;
                let containing_class = r.u32()?;
                let this_pointer = r.u32()?;
                let calling_convention = r.u8()?;
                let attributes = r.u8()?;
                let parameter_count = r.u16()?;
                let argument_list = r.u32()?;
                let this_adjuster = r.u32().unwrap_or(0) as i32;
                MsType::MemberFunction {
                    return_type,
                    containing_class,
                    this_pointer,
                    calling_convention,
                    attributes,
                    parameter_count,
                    argument_list,
                    this_adjuster,
                }
            }
            LF_ARGLIST => {
                let count = r.u32()? as usize;
                let mut arguments = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    arguments.push(r.u32()?);
                }
                MsType::ArgumentList { arguments }
            }
            LF_FIELDLIST => MsType::FieldList { entries: parse_field_list(body) },
            LF_STRUCTURE | LF_CLASS | LF_UNION => {
                let count = r.u16()?;
                let property = r.u16()?;
                let (field_list, size) = if kind == LF_UNION {
                    let field_list = r.u32()?;
                    (field_list, r.numeric()? as u64)
                } else {
                    let field_list = r.u32()?;
                    r.skip(8)?; // derived-from and vshape
                    (field_list, r.numeric()? as u64)
                };
                let name = r.cstring()?;
                let unique_name = if property & property::HAS_UNIQUE_NAME != 0 { Some(r.cstring()?) } else { None };
                let kind = match kind {
                    LF_STRUCTURE => CompositeKind::Structure,
                    LF_CLASS => CompositeKind::Class,
                    _ => CompositeKind::Union,
                };
                MsType::Composite { kind, count, property, field_list, size, name, unique_name }
            }
            LF_ENUM => {
                let count = r.u16()?;
                let property = r.u16()?;
                let underlying = r.u32()?;
                let field_list = r.u32()?;
                let name = r.cstring()?;
                let unique_name = if property & property::HAS_UNIQUE_NAME != 0 { Some(r.cstring()?) } else { None };
                MsType::Enum { count, property, underlying, field_list, name, unique_name }
            }
            LF_ARRAY => {
                let element = r.u32()?;
                let index = r.u32()?;
                let size = r.numeric()? as u64;
                MsType::Array { element, index, size, name: r.cstring()? }
            }
            LF_BITFIELD => {
                let base = r.u32()?;
                MsType::BitField { base, length: r.u8()?, position: r.u8()? }
            }
            other => MsType::Other { kind: other },
        })
    }
}

/// The type or item stream of a PDB (`TypeProgramInterface`): its records, numbered from `type_index_min`.
#[derive(Debug, Clone, Default)]
pub struct TypeTable {
    /// The number of the first record (`getTypeIndexMin`).
    pub type_index_min: u32,
    /// The number after the last record (`getTypeIndexMaxExclusive`).
    pub type_index_max_exclusive: u32,
    records: Vec<MsType>,
}

impl TypeTable {
    /// Reads a TPI (or IPI) stream: the 56-byte header (version, header size, index range, record bytes, ...) and
    /// the records.
    ///
    /// # Errors
    /// [`PdbException`] if a record runs past the stream.
    pub fn parse(stream: &[u8]) -> Result<TypeTable, PdbException> {
        if stream.is_empty() {
            return Ok(TypeTable { type_index_min: FIRST_RECORD_NUMBER, type_index_max_exclusive: FIRST_RECORD_NUMBER, records: Vec::new() });
        }
        let word = |at: usize| -> Result<u32, PdbException> {
            stream
                .get(at..at + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .ok_or_else(|| PdbException::new("PDB: type stream header ends early"))
        };
        let header_size = word(4)? as usize;
        let type_index_min = word(8)?;
        let type_index_max_exclusive = word(12)?;
        let record_bytes = word(16)? as usize;
        let end = (header_size + record_bytes).min(stream.len());
        let mut at = header_size;
        let mut records = Vec::with_capacity((type_index_max_exclusive - type_index_min.min(type_index_max_exclusive)) as usize);
        while at + 4 <= end {
            let length = usize::from(u16::from_le_bytes([stream[at], stream[at + 1]]));
            let kind = u16::from_le_bytes([stream[at + 2], stream[at + 3]]);
            if length < 2 || at + 2 + length > end {
                return Err(PdbException::new("PDB: type record runs past its stream"));
            }
            let body = &stream[at + 4..at + 2 + length];
            records.push(MsType::parse(kind, body).unwrap_or(MsType::Other { kind }));
            at += 2 + length;
        }
        Ok(TypeTable { type_index_min, type_index_max_exclusive, records })
    }

    /// The record numbered `number` (`getRecord`), `None` for a primitive or a number out of range.
    pub fn record(&self, number: u32) -> Option<&MsType> {
        number.checked_sub(self.type_index_min).and_then(|i| self.records.get(i as usize))
    }

    /// The number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether there are no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_leaves_decode_by_width_and_sign() {
        let mut r = RecordReader::new(&[0x10, 0x00]);
        assert_eq!(r.numeric().unwrap(), 16);
        let mut r = RecordReader::new(&[0x00, 0x80, 0xfe]);
        assert_eq!(r.numeric().unwrap(), -2);
        let mut r = RecordReader::new(&[0x03, 0x80, 0x00, 0x00, 0x00, 0x80]);
        assert_eq!(r.numeric().unwrap(), i64::from(i32::MIN));
        let mut r = RecordReader::new(&[0x04, 0x80, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(r.numeric().unwrap(), 0xffff_ffff);
        let mut r = RecordReader::new(&[0x0a, 0x80, 1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(r.numeric().unwrap(), 0x2_0000_0001);
        assert!(RecordReader::new(&[0xff, 0x80]).numeric().is_err());
    }

    #[test]
    fn a_procedure_and_its_argument_list_parse() {
        let mut body = Vec::new();
        body.extend(0x74u32.to_le_bytes());
        body.extend([0u8, 0]);
        body.extend(2u16.to_le_bytes());
        body.extend(0x1001u32.to_le_bytes());
        assert_eq!(
            MsType::parse(LF_PROCEDURE, &body).unwrap(),
            MsType::Procedure { return_type: 0x74, calling_convention: 0, attributes: 0, parameter_count: 2, argument_list: 0x1001 }
        );
        let mut args = Vec::new();
        args.extend(2u32.to_le_bytes());
        args.extend(0x74u32.to_le_bytes());
        args.extend(0x75u32.to_le_bytes());
        assert_eq!(MsType::parse(LF_ARGLIST, &args).unwrap(), MsType::ArgumentList { arguments: vec![0x74, 0x75] });
    }

    #[test]
    fn a_structure_with_a_field_list_parses_its_members() {
        let mut fields = Vec::new();
        for (name, offset) in [("x", 0u16), ("y", 4)] {
            fields.extend(LF_MEMBER.to_le_bytes());
            fields.extend(3u16.to_le_bytes());
            fields.extend(0x74u32.to_le_bytes());
            fields.extend(offset.to_le_bytes());
            fields.extend(name.as_bytes());
            fields.push(0);
            fields.push(0xf1); // a pad of one byte after the first name
        }
        let entries = match MsType::parse(LF_FIELDLIST, &fields).unwrap() {
            MsType::FieldList { entries } => entries,
            other => panic!("{other:?}"),
        };
        assert_eq!(entries.len(), 2);
        assert!(matches!(&entries[1], FieldListEntry::Member { offset: 4, name, .. } if name == "y"));

        let mut body = Vec::new();
        body.extend(2u16.to_le_bytes());
        body.extend(0u16.to_le_bytes());
        body.extend(0x1002u32.to_le_bytes());
        body.extend([0u8; 8]);
        body.extend(8u16.to_le_bytes());
        body.extend(b"point\0");
        let ty = MsType::parse(LF_STRUCTURE, &body).unwrap();
        assert!(matches!(&ty, MsType::Composite { kind: CompositeKind::Structure, size: 8, field_list: 0x1002, name, .. } if name == "point"));
    }

    #[test]
    fn an_unknown_kind_is_kept_as_other() {
        assert_eq!(MsType::parse(0x1519, &[1, 2, 3]).unwrap(), MsType::Other { kind: 0x1519 });
    }
}
