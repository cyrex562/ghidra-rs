//! Port of `ghidra.program.util.string.FoundString`: a string a searcher found in memory.
//!
//! # Shape
//!
//! Java's `FoundString` is a concrete class; here it is a struct, replacing the trait-shaped
//! placeholder `seam_stubs::FoundString` that [`FoundStringCallback`] once named.
//!
//! [`FoundStringCallback`]: crate::program::util::string::FoundStringCallback

use std::cmp::Ordering;
use std::fmt;
use std::sync::Arc;

use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pascal_string255_data_type::PascalString255DataType;
use crate::program::model::data::pascal_string_data_type::PascalStringDataType;
use crate::program::model::data::pascal_unicode_data_type::PascalUnicodeDataType;
use crate::program::model::data::string_data_instance::{get_string_data_instance, NoSettings};
use crate::program::model::mem::dumb_mem_buffer_impl::DumbMemBufferImpl;
use crate::program::model::mem::memory::Memory;

/// How a found string relates to what is already defined at its address. Port of
/// `FoundString.DefinedState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefinedState {
    /// `NOT_DEFINED`.
    NotDefined,
    /// `DEFINED`.
    Defined,
    /// `PARTIALLY_DEFINED`.
    PartiallyDefined,
    /// `CONFLICTS`.
    Conflicts,
}

impl fmt::Display for DefinedState {
    /// Java's `Enum.toString()`: the constant's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DefinedState::NotDefined => "NOT_DEFINED",
            DefinedState::Defined => "DEFINED",
            DefinedState::PartiallyDefined => "PARTIALLY_DEFINED",
            DefinedState::Conflicts => "CONFLICTS",
        })
    }
}

/// A string found in memory: where it starts, how many bytes it covers, and the string data type
/// that would define it. Equality and order are by address alone, as Java's are.
///
/// Port of `ghidra.program.util.string.FoundString`.
#[derive(Clone)]
pub struct FoundString {
    address: Address,
    length: i32,
    string_data_type: Arc<dyn DataType>,
    defined_state: DefinedState,
}

impl FoundString {
    /// Port of `FoundString(Address, int, DataType)`: not defined.
    pub fn new(address: Address, length: i32, string_data_type: Arc<dyn DataType>) -> Self {
        Self::with_state(address, length, string_data_type, DefinedState::NotDefined)
    }

    /// Port of `FoundString(Address, int, DataType, DefinedState)`.
    pub fn with_state(
        address: Address,
        length: i32,
        string_data_type: Arc<dyn DataType>,
        defined_state: DefinedState,
    ) -> Self {
        FoundString { address, length, string_data_type, defined_state }
    }

    /// The length of the string in bytes, terminator included. Port of `getLength()`.
    pub fn get_length(&self) -> i32 {
        self.length
    }

    /// The address of the first byte. Port of `getAddress()`.
    pub fn get_address(&self) -> &Address {
        &self.address
    }

    /// The address of the last byte: `address.add(length - 1)`. Port of `getEndAddress()`.
    ///
    /// # Panics
    /// If that address is outside the address space (Java's `AddressOutOfBoundsException`).
    pub fn get_end_address(&self) -> Address {
        self.address.add(i64::from(self.length) - 1).expect("the end of a found string is in its address space")
    }

    /// Port of `isUndefined()`.
    pub fn is_undefined(&self) -> bool {
        self.defined_state == DefinedState::NotDefined
    }

    /// Port of `isDefined()`.
    pub fn is_defined(&self) -> bool {
        self.defined_state == DefinedState::Defined
    }

    /// Port of `isPartiallyDefined()`.
    pub fn is_partially_defined(&self) -> bool {
        self.defined_state == DefinedState::PartiallyDefined
    }

    /// Port of `conflicts()`.
    pub fn conflicts(&self) -> bool {
        self.defined_state == DefinedState::Conflicts
    }

    /// The string's value read from `memory`, `None` if it has none there. Port of
    /// `getString(Memory)`.
    pub fn get_string(&self, memory: &Arc<dyn Memory>) -> Option<String> {
        let buffer = DumbMemBufferImpl::new(memory.clone(), self.address.clone());
        get_string_data_instance(self.string_data_type.as_ref(), &buffer, &NoSettings, self.length)
            .get_string_value()
    }

    /// The string's length in characters as the data type reads it from `memory`. Port of
    /// `getStringLength(Memory)`.
    pub fn get_string_length(&self, memory: &Arc<dyn Memory>) -> i32 {
        let buffer = DumbMemBufferImpl::new(memory.clone(), self.address.clone());
        get_string_data_instance(self.string_data_type.as_ref(), &buffer, &NoSettings, self.length)
            .get_string_length()
    }

    /// Port of `setDefinedState(DefinedState)`.
    pub fn set_defined_state(&mut self, new_state: DefinedState) {
        self.defined_state = new_state;
    }

    /// Port of `getDefinedState()`.
    pub fn get_defined_state(&self) -> DefinedState {
        self.defined_state
    }

    /// Whether the data type is one of the Pascal string types. Port of `isPascall()`.
    pub fn is_pascall(&self) -> bool {
        let dt = self.string_data_type.as_ref();
        PascalStringDataType::new(None).is_equivalent(dt)
            || PascalString255DataType::new(None).is_equivalent(dt)
            || PascalUnicodeDataType::new(None).is_equivalent(dt)
    }

    /// The string data type. Port of `getDataType()`.
    pub fn get_data_type(&self) -> &Arc<dyn DataType> {
        &self.string_data_type
    }

    /// Port of `setAddress(Address)`.
    pub fn set_address(&mut self, address: Address) {
        self.address = address;
    }

    /// Port of `setLength(int)`.
    pub fn set_length(&mut self, length: i32) {
        self.length = length;
    }
}

impl PartialEq for FoundString {
    /// Port of `equals(Object)`: the same address.
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address
    }
}

impl Eq for FoundString {}

impl std::hash::Hash for FoundString {
    /// Port of `hashCode()`: the address's.
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.address.hash(state);
    }
}

impl PartialOrd for FoundString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FoundString {
    /// Port of `compareTo(FoundString)`: by address.
    fn cmp(&self, other: &Self) -> Ordering {
        self.address.cmp(&other.address)
    }
}

impl fmt::Debug for FoundString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for FoundString {
    /// Port of `toString()`: `@address, length=length, state=state`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "@{}, length={}, state={}", self.address, self.length, self.defined_state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::data::string_data_type::StringDataType;
    use crate::program::model::data::unicode_data_type::UnicodeDataType;

    fn address(offset: i64) -> Address {
        crate::program::model::address::AddressSpace::other_space().address(offset)
    }

    fn found(offset: i64, length: i32) -> FoundString {
        FoundString::new(address(offset), length, StringDataType::data_type())
    }

    #[test]
    fn the_end_address_is_the_last_byte() {
        let s = found(0x100, 6);
        assert_eq!(s.get_address(), &address(0x100));
        assert_eq!(s.get_end_address(), address(0x105));
        assert_eq!(s.get_length(), 6);
    }

    #[test]
    fn the_defined_state_answers_one_predicate_each() {
        let mut s = found(0, 4);
        assert!(s.is_undefined() && !s.is_defined() && !s.is_partially_defined() && !s.conflicts());
        s.set_defined_state(DefinedState::Defined);
        assert!(s.is_defined() && !s.is_undefined());
        s.set_defined_state(DefinedState::PartiallyDefined);
        assert!(s.is_partially_defined());
        s.set_defined_state(DefinedState::Conflicts);
        assert!(s.conflicts());
        assert_eq!(s.get_defined_state(), DefinedState::Conflicts);
    }

    #[test]
    fn equality_and_order_are_by_address_only() {
        assert_eq!(found(8, 4), FoundString::new(address(8), 99, UnicodeDataType::data_type()));
        assert_ne!(found(8, 4), found(9, 4));
        assert!(found(8, 4) < found(9, 1));
        let mut sorted = vec![found(30, 1), found(10, 1), found(20, 1)];
        sorted.sort();
        assert_eq!(sorted.iter().map(|s| s.get_address().offset()).collect::<Vec<_>>(), [10, 20, 30]);
    }

    #[test]
    fn to_string_matches_java() {
        let mut s = found(0x10, 5);
        s.set_defined_state(DefinedState::PartiallyDefined);
        let text = s.to_string();
        assert!(text.ends_with(", length=5, state=PARTIALLY_DEFINED"), "{text}");
        assert!(text.starts_with('@'), "{text}");
    }

    #[test]
    fn only_the_pascal_types_are_pascal() {
        assert!(!found(0, 4).is_pascall());
        let pascal = FoundString::new(address(0), 4, PascalStringDataType::data_type());
        assert!(pascal.is_pascall());
        let pascal255 = FoundString::new(address(0), 4, PascalString255DataType::data_type());
        assert!(pascal255.is_pascall());
    }

    #[test]
    fn setters_move_and_resize() {
        let mut s = found(1, 2);
        s.set_address(address(5));
        s.set_length(9);
        assert_eq!((s.get_address().offset(), s.get_length()), (5, 9));
    }
}
