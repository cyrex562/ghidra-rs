//! Port of `ghidra.program.util.string.FoundStringCallback`.
//!
//! A callback interface for observers of string-discovery operations. Implementers receive
//! [`FoundString`] objects as strings are found during a memory search.

use crate::program::util::string::found_string::FoundString;

/// Callback invoked when a string is found during a string-discovery search operation.
///
/// Port of `ghidra.program.util.string.FoundStringCallback`. Java passes a lambda where one is
/// wanted; any `FnMut(&FoundString)` is a callback.
pub trait FoundStringCallback {
    /// Invoked when a string has been found.
    ///
    /// Port of `FoundStringCallback.stringFound(FoundString)`.
    fn string_found(&mut self, found_string: &FoundString);
}

impl<F: FnMut(&FoundString)> FoundStringCallback for F {
    fn string_found(&mut self, found_string: &FoundString) {
        self(found_string)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::AddressSpace;
    use crate::program::model::data::string_data_type::StringDataType;

    /// A test implementation that records each string found.
    struct RecordingCallback {
        found: Vec<i64>,
    }

    impl FoundStringCallback for RecordingCallback {
        fn string_found(&mut self, found_string: &FoundString) {
            self.found.push(found_string.get_address().offset());
        }
    }

    fn found(offset: i64) -> FoundString {
        FoundString::new(AddressSpace::other_space().address(offset), 4, StringDataType::data_type())
    }

    #[test]
    fn an_implementer_receives_each_found_string() {
        let mut recorder = RecordingCallback { found: Vec::new() };
        let callback: &mut dyn FoundStringCallback = &mut recorder;
        callback.string_found(&found(0x10));
        callback.string_found(&found(0x20));
        assert_eq!(recorder.found, [0x10, 0x20]);
    }

    #[test]
    fn a_closure_is_a_callback() {
        let mut seen = 0;
        {
            let mut closure = |_: &FoundString| seen += 1;
            let callback: &mut dyn FoundStringCallback = &mut closure;
            callback.string_found(&found(1));
            callback.string_found(&found(2));
        }
        assert_eq!(seen, 2);
    }
}
