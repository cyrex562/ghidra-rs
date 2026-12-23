//! The symbol records of a PDB's symbol streams (`SymbolParser` and the `AbstractMsSymbol` hierarchy of
//! `ghidra.app.util.bin.format.pdb2.pdbreader.symbol`), for the records a C or C++ program's applier uses.
//!
//! # Rust shape
//!
//! Java has a class per record kind (several hundred, one per `PDB_ID` and layout); a closed set of kinds is an
//! `enum`. [`MsSymbol`] holds the procedure, thunk, public, data, user-defined-type and reference kinds the
//! symbol appliers act on, [`MsSymbol::End`] (the record that closes a procedure's nested symbols) and
//! [`MsSymbol::Other`] for every other leaf, which the applier skips as Java's `NoSymbolApplier` does.
//!
//! # Not ported
//!
//! The 16-bit and `*St` (length-prefixed name) layouts of old compilers, the managed, MIPS and IA-64 procedure
//! layouts, and the nested kinds (locals, register-relative, blocks, frame information) that only function
//! variable application reads, which the default options leave off.

use crate::format::pdb2::pdbreader::pdb_exception::PdbException;
use crate::format::pdb2::pdbreader::pdb_type_records::RecordReader;

/// `S_END`.
pub const S_END: u16 = 0x0006;
/// `S_THUNK32`.
pub const S_THUNK32: u16 = 0x1102;
/// `S_UDT`.
pub const S_UDT: u16 = 0x1108;
/// `S_CONSTANT`.
pub const S_CONSTANT: u16 = 0x1107;
/// `S_LDATA32`.
pub const S_LDATA32: u16 = 0x110c;
/// `S_GDATA32`.
pub const S_GDATA32: u16 = 0x110d;
/// `S_PUB32`.
pub const S_PUB32: u16 = 0x110e;
/// `S_LPROC32`.
pub const S_LPROC32: u16 = 0x110f;
/// `S_GPROC32`.
pub const S_GPROC32: u16 = 0x1110;
/// `S_PROCREF`.
pub const S_PROCREF: u16 = 0x1125;
/// `S_LPROCREF`.
pub const S_LPROCREF: u16 = 0x1127;

/// `ProcedureFlags`: the procedure never returns (`doesNotReturn`).
pub const PROCEDURE_NEVER_RETURNS: u8 = 0x08;

/// The record kinds that open nested symbols closed by an [`MsSymbol::End`].
fn opens_nested_scope(kind: u16) -> bool {
    matches!(kind, S_LPROC32 | S_GPROC32 | S_THUNK32)
}

/// One symbol record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsSymbol {
    /// `S_GPROC32`/`S_LPROC32` (`AbstractProcedureStartMsSymbol`).
    Procedure {
        /// Whether the procedure is global (`S_GPROC32`).
        global: bool,
        /// The offset (in the module's symbol stream) of the `S_END` that closes the procedure's nested symbols.
        end_pointer: u32,
        /// The procedure's length in bytes.
        length: u32,
        /// The offset of the first instruction after the prologue, from the start of the procedure.
        debug_start: u32,
        /// The offset of the end of the procedure's last body instruction.
        debug_end: u32,
        /// The record number of the procedure's type.
        type_index: u32,
        /// The offset in the section.
        offset: u32,
        /// The section (1-based).
        segment: u16,
        /// The `ProcedureFlags` byte.
        flags: u8,
        /// The name.
        name: String,
    },
    /// `S_THUNK32` (`AbstractThunkMsSymbol`).
    Thunk {
        /// The offset of the `S_END` that closes the thunk.
        end_pointer: u32,
        /// The offset in the section.
        offset: u32,
        /// The section (1-based).
        segment: u16,
        /// The thunk's length.
        length: u16,
        /// The name.
        name: String,
    },
    /// `S_PUB32` (`AbstractPublicMsSymbol`).
    Public {
        /// The `PublicSymbolFlags` word (bit 1 marks a function).
        flags: u32,
        /// The offset in the section.
        offset: u32,
        /// The section (1-based).
        segment: u16,
        /// The (possibly mangled) name.
        name: String,
    },
    /// `S_GDATA32`/`S_LDATA32` (`AbstractDataMsSymbol`).
    Data {
        /// Whether the data is global (`S_GDATA32`).
        global: bool,
        /// The record number of the data's type.
        type_index: u32,
        /// The offset in the section.
        offset: u32,
        /// The section (1-based).
        segment: u16,
        /// The name.
        name: String,
    },
    /// `S_UDT` (`AbstractUserDefinedTypeMsSymbol`).
    UserDefinedType {
        /// The type the name stands for.
        type_index: u32,
        /// The name.
        name: String,
    },
    /// `S_PROCREF`/`S_LPROCREF` (`AbstractReferenceMsSymbol`): a reference from the global stream to a module's
    /// procedure.
    Reference {
        /// The module (1-based) holding the symbol.
        module: u16,
        /// The offset of the symbol in that module's symbol stream.
        offset: u32,
        /// The name.
        name: String,
    },
    /// `S_END` (`EndMsSymbol`).
    End,
    /// Any other kind.
    Other {
        /// The leaf number.
        kind: u16,
    },
}

impl MsSymbol {
    /// `SymbolParser.parse`: the symbol of leaf number `kind` whose body (after the length and leaf fields) is
    /// `body`.
    ///
    /// # Errors
    /// [`PdbException`] if a record this reader parses ends before its fields do.
    pub fn parse(kind: u16, body: &[u8]) -> Result<MsSymbol, PdbException> {
        let mut r = RecordReader::new(body);
        Ok(match kind {
            S_GPROC32 | S_LPROC32 => {
                r.skip(4)?; // parent
                let end_pointer = r.u32()?;
                r.skip(4)?; // next
                let length = r.u32()?;
                let debug_start = r.u32()?;
                let debug_end = r.u32()?;
                let type_index = r.u32()?;
                let offset = r.u32()?;
                let segment = r.u16()?;
                let flags = r.u8()?;
                MsSymbol::Procedure {
                    global: kind == S_GPROC32,
                    end_pointer,
                    length,
                    debug_start,
                    debug_end,
                    type_index,
                    offset,
                    segment,
                    flags,
                    name: r.cstring()?,
                }
            }
            S_THUNK32 => {
                r.skip(4)?; // parent
                let end_pointer = r.u32()?;
                r.skip(4)?; // next
                let offset = r.u32()?;
                let segment = r.u16()?;
                let length = r.u16()?;
                r.skip(1)?; // ordinal
                MsSymbol::Thunk { end_pointer, offset, segment, length, name: r.cstring()? }
            }
            S_PUB32 => {
                let flags = r.u32()?;
                let offset = r.u32()?;
                let segment = r.u16()?;
                MsSymbol::Public { flags, offset, segment, name: r.cstring()? }
            }
            S_GDATA32 | S_LDATA32 => {
                let type_index = r.u32()?;
                let offset = r.u32()?;
                let segment = r.u16()?;
                MsSymbol::Data { global: kind == S_GDATA32, type_index, offset, segment, name: r.cstring()? }
            }
            S_UDT => {
                let type_index = r.u32()?;
                MsSymbol::UserDefinedType { type_index, name: r.cstring()? }
            }
            S_PROCREF | S_LPROCREF => {
                r.skip(4)?; // checksum of the name
                let offset = r.u32()?;
                let module = r.u16()?;
                MsSymbol::Reference { module, offset, name: r.cstring()? }
            }
            S_END => MsSymbol::End,
            other => MsSymbol::Other { kind: other },
        })
    }

    /// The offset of the `S_END` of the nested scope this symbol opens, when it opens one that the reader parses.
    pub fn end_pointer(&self) -> Option<u32> {
        match self {
            MsSymbol::Procedure { end_pointer, .. } | MsSymbol::Thunk { end_pointer, .. } => Some(*end_pointer),
            _ => None,
        }
    }
}

/// Walks the records of a symbol stream (`MsSymbolIterator`): yields each record's offset (of its length field) and
/// the parsed symbol.
pub struct SymbolRecords<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> SymbolRecords<'a> {
    /// Walks `data` from `start` (the first record: 0 for the global symbol stream, 4 for a module's, after its
    /// signature).
    pub fn new(data: &'a [u8], start: usize) -> Self {
        SymbolRecords { data, at: start }
    }

    /// Moves to the record at `offset`, as `initGetByOffset` does.
    pub fn seek(&mut self, offset: usize) {
        self.at = offset;
    }
}

impl Iterator for SymbolRecords<'_> {
    type Item = (usize, MsSymbol);

    fn next(&mut self) -> Option<(usize, MsSymbol)> {
        let at = self.at;
        let head = self.data.get(at..at + 4)?;
        let length = usize::from(u16::from_le_bytes([head[0], head[1]]));
        let kind = u16::from_le_bytes([head[2], head[3]]);
        if length < 2 || at + 2 + length > self.data.len() {
            return None;
        }
        let body = &self.data[at + 4..at + 2 + length];
        self.at = at + 2 + length;
        let symbol = MsSymbol::parse(kind, body).unwrap_or(MsSymbol::Other { kind });
        // a nested scope's contents are for the symbol's own applier: step over them to the record after the S_END
        if opens_nested_scope(kind) {
            let end = symbol.end_pointer().map(|e| e as usize);
            if let Some(end) = end {
                if end >= self.at {
                    if let Some(end_head) = self.data.get(end..end + 4) {
                        self.at = end + 2 + usize::from(u16::from_le_bytes([end_head[0], end_head[1]]));
                    }
                }
            }
        }
        Some((at, symbol))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend((body.len() as u16 + 2).to_le_bytes());
        v.extend(kind.to_le_bytes());
        v.extend(body);
        v
    }

    fn proc_body(end: u32, name: &str) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(0u32.to_le_bytes());
        b.extend(end.to_le_bytes());
        b.extend(0u32.to_le_bytes());
        b.extend(0x20u32.to_le_bytes());
        b.extend(4u32.to_le_bytes());
        b.extend(0x1cu32.to_le_bytes());
        b.extend(0x1001u32.to_le_bytes());
        b.extend(0x1000u32.to_le_bytes());
        b.extend(1u16.to_le_bytes());
        b.push(0);
        b.extend(name.as_bytes());
        b.push(0);
        b
    }

    #[test]
    fn a_procedure_parses_and_its_nested_symbols_are_stepped_over() {
        let first = record(S_GPROC32, &proc_body(0, "f"));
        let nested = record(0x113e, &[0; 8]);
        let first_len = first.len();
        let end_at = first_len + nested.len();
        let mut stream = record(S_GPROC32, &proc_body(end_at as u32, "f"));
        stream.extend(&nested);
        stream.extend(record(S_END, &[]));
        stream.extend(record(S_PUB32, &[&0u32.to_le_bytes()[..], &0x40u32.to_le_bytes(), &1u16.to_le_bytes(), b"pub\0"].concat()));
        let all: Vec<_> = SymbolRecords::new(&stream, 0).collect();
        assert_eq!(all.len(), 2, "the nested symbol and the S_END are not top-level records: {all:?}");
        assert!(matches!(&all[0].1, MsSymbol::Procedure { global: true, type_index: 0x1001, offset: 0x1000, segment: 1, length: 0x20, name, .. } if name == "f"));
        assert!(matches!(&all[1].1, MsSymbol::Public { offset: 0x40, name, .. } if name == "pub"));
    }

    #[test]
    fn data_udt_and_reference_symbols_parse() {
        let data = MsSymbol::parse(S_GDATA32, &[&0x74u32.to_le_bytes()[..], &8u32.to_le_bytes(), &2u16.to_le_bytes(), b"g\0"].concat()).unwrap();
        assert_eq!(data, MsSymbol::Data { global: true, type_index: 0x74, offset: 8, segment: 2, name: "g".into() });
        let udt = MsSymbol::parse(S_UDT, &[&0x1004u32.to_le_bytes()[..], b"point\0"].concat()).unwrap();
        assert_eq!(udt, MsSymbol::UserDefinedType { type_index: 0x1004, name: "point".into() });
        let reference =
            MsSymbol::parse(S_LPROCREF, &[&0u32.to_le_bytes()[..], &0x44u32.to_le_bytes(), &3u16.to_le_bytes(), b"op\0"].concat()).unwrap();
        assert_eq!(reference, MsSymbol::Reference { module: 3, offset: 0x44, name: "op".into() });
        assert_eq!(MsSymbol::parse(0x113c, &[1, 2]).unwrap(), MsSymbol::Other { kind: 0x113c });
    }
}
