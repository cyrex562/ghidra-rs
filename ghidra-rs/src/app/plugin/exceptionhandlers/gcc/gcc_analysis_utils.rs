//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.GccAnalysisUtils`.
//!
//! Utility functions for use by the GCC exception handling analysis: reads of the program's
//! memory in the program's byte order, and of LEB128 values.
//!
//! # Rust shape
//!
//! The Java class has only static methods, so this is a module of free functions (no type of that
//! name). Each takes the [`ProgramDB`] the Java methods take as `Program`: it is the program
//! implementation the analysis marks up, and reaching its memory through it avoids an
//! `Arc<dyn Memory>` parameter on every call.
//!
//! The Java return types are kept in value: `readByte` is a signed byte, `readWord` a sign
//! extended 16-bit value, `readDWord` and `readQWord` sign extended `long`s, as `Memory.getShort`,
//! `getInt` and `getLong` give them.

use std::io::Read;

use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::leb128::Leb128;
use crate::program::model::listing::Program;
use crate::program::model::mem::{Memory, MemoryAccessException};

/// A LEB128 value read from memory with the number of bytes it occupied: the parts of
/// `LEB128Info` the analysis uses (`asLong` and `getLength`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leb128Value {
    value: i64,
    length: i32,
}

impl Leb128Value {
    /// The value as a `long` (`LEB128Info.asLong`); an unsigned value is not sign extended.
    pub fn as_long(&self) -> i64 {
        self.value
    }

    /// The number of bytes the encoded value occupies (`LEB128Info.getLength`).
    pub fn get_length(&self) -> i32 {
        self.length
    }
}

/// The program's memory (`program.getMemory()`).
fn memory_of(program: &ProgramDB) -> Result<std::sync::Arc<dyn Memory>, MemoryAccessException> {
    Program::get_memory(program).ok_or_else(|| MemoryAccessException::new("program has no memory"))
}

/// Reads exactly `length` bytes at `addr`, as `Memory.getBytes(Address, byte[])` does for a
/// buffer of that length.
fn read_exact(program: &ProgramDB, addr: &Address, length: usize) -> Result<Vec<u8>, MemoryAccessException> {
    let memory = memory_of(program)?;
    let mut buffer = vec![0u8; length];
    if memory.get_bytes(addr, &mut buffer) != length {
        return Err(MemoryAccessException::new(format!("Unable to read {length} bytes at {addr}")));
    }
    Ok(buffer)
}

/// Reads a byte from the program's memory at the indicated address: `readByte`.
///
/// # Errors
/// [`MemoryAccessException`] if the byte can't be read.
pub fn read_byte(program: &ProgramDB, addr: &Address) -> Result<i8, MemoryAccessException> {
    Ok(memory_of(program)?.get_byte(addr)? as i8)
}

/// Reads a word from the program's memory starting at the indicated address (sign extended):
/// `readWord`.
///
/// # Errors
/// [`MemoryAccessException`] if 2 bytes can't be read.
pub fn read_word(program: &ProgramDB, addr: &Address) -> Result<i32, MemoryAccessException> {
    let big_endian = memory_of(program)?.is_big_endian();
    let bytes: [u8; 2] = read_exact(program, addr, 2)?.try_into().expect("two bytes were read");
    Ok(i32::from(if big_endian { i16::from_be_bytes(bytes) } else { i16::from_le_bytes(bytes) }))
}

/// Reads a double word from the program's memory starting at the indicated address (sign
/// extended): `readDWord`.
///
/// # Errors
/// [`MemoryAccessException`] if 4 bytes can't be read.
pub fn read_dword(program: &ProgramDB, addr: &Address) -> Result<i64, MemoryAccessException> {
    let big_endian = memory_of(program)?.is_big_endian();
    let bytes: [u8; 4] = read_exact(program, addr, 4)?.try_into().expect("four bytes were read");
    Ok(i64::from(if big_endian { i32::from_be_bytes(bytes) } else { i32::from_le_bytes(bytes) }))
}

/// Reads a quad word from the program's memory starting at the indicated address: `readQWord`.
///
/// # Errors
/// [`MemoryAccessException`] if 8 bytes can't be read.
pub fn read_qword(program: &ProgramDB, addr: &Address) -> Result<i64, MemoryAccessException> {
    let big_endian = memory_of(program)?.is_big_endian();
    let bytes: [u8; 8] = read_exact(program, addr, 8)?.try_into().expect("eight bytes were read");
    Ok(if big_endian { i64::from_be_bytes(bytes) } else { i64::from_le_bytes(bytes) })
}

/// Reads `length` bytes from the program's memory starting at the indicated address:
/// `readBytes(Program, Address, byte[])`, which fills a buffer of that length.
///
/// # Errors
/// [`MemoryAccessException`] if the bytes can't all be read.
pub fn read_bytes(program: &ProgramDB, addr: &Address, length: usize) -> Result<Vec<u8>, MemoryAccessException> {
    read_exact(program, addr, length)
}

/// Reads an unsigned little endian base 128 integer from memory: `readULEB128Info`.
///
/// # Errors
/// [`MemoryAccessException`] if the value can't be read.
pub fn read_uleb128_info(program: &ProgramDB, addr: &Address) -> Result<Leb128Value, MemoryAccessException> {
    read_leb128_info(program, addr, false)
}

/// Reads a signed little endian base 128 integer from memory: `readSLEB128Info`.
///
/// # Errors
/// [`MemoryAccessException`] if the value can't be read.
pub fn read_sleb128_info(program: &ProgramDB, addr: &Address) -> Result<Leb128Value, MemoryAccessException> {
    read_leb128_info(program, addr, true)
}

/// A byte stream over memory, one byte past the last read each time, for [`Leb128::read`].
struct MemoryBytes<'a> {
    memory: std::sync::Arc<dyn Memory>,
    next: Address,
    consumed: i32,
    _program: std::marker::PhantomData<&'a ProgramDB>,
}

impl Read for MemoryBytes<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let byte = self
            .memory
            .get_byte(&self.next)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, e.to_string()))?;
        buf[0] = byte;
        self.consumed += 1;
        if let Ok(after) = self.next.add(1) {
            self.next = after;
        }
        Ok(1)
    }
}

fn read_leb128_info(program: &ProgramDB, addr: &Address, is_signed: bool) -> Result<Leb128Value, MemoryAccessException> {
    let mut bytes = MemoryBytes { memory: memory_of(program)?, next: addr.clone(), consumed: 0, _program: std::marker::PhantomData };
    let value = Leb128::read(&mut bytes, is_signed)
        .map_err(|e| MemoryAccessException::new(format!("Error reading LEB128 value at {addr}: {e}")))?;
    Ok(Leb128Value { value, length: bytes.consumed })
}
