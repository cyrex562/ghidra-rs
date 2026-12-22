use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use crate::format::coff::coff_relocation::CoffRelocation;
use crate::format::coff::coff_section_header::CoffSectionHeader;
use crate::format::relocation_exception::RelocationError;
use crate::program::model::address::Address;
use crate::program::model::listing::program::Program;
use crate::program::model::symbol::Symbol;

/// COFF relocation context data used by
/// [`CoffRelocationHandler`](crate::format::coff::relocation::coff_relocation_handler::CoffRelocationHandler)
/// during processing of relocations.
pub struct CoffRelocationContext {
    program: Arc<dyn Program>,
    /// Symbol lookup, keyed by COFF symbol-table index.
    ///
    /// Java keys this map by `CoffSymbol` object identity and resolves the relocation's index to
    /// that object with `header.getSymbolAtIndex(index)`. This port keys directly by the index
    /// that produces that identity in Java: an equivalent lookup once `symbols_map` is built
    /// consistently (the loader inserts the symbol's table index, auxiliary records counted).
    symbols_map: HashMap<i64, Arc<dyn Symbol>>,
    section: Option<CoffSectionHeader>,
    context_map: HashMap<String, Box<dyn Any + Send + Sync>>,
}

impl CoffRelocationContext {
    /// Construct COFF relocation context.
    ///
    /// # Arguments
    /// * `program` - program to which relocations are applied
    /// * `symbols_map` - symbol lookup, keyed by COFF symbol-table index
    pub fn new(program: Arc<dyn Program>, symbols_map: HashMap<i64, Arc<dyn Symbol>>) -> Self {
        Self { program, symbols_map, section: None, context_map: HashMap::new() }
    }

    /// Reset context at start of COFF section relocation processing.
    pub fn reset_context(&mut self, coff_section: CoffSectionHeader) {
        self.section = Some(coff_section);
        self.context_map.clear();
    }

    /// Get program to which relocations are being applied.
    pub fn get_program(&self) -> &Arc<dyn Program> {
        &self.program
    }

    /// Get COFF section to which relocations are being applied.
    pub fn get_section(&self) -> Option<&CoffSectionHeader> {
        self.section.as_ref()
    }

    /// Get symbol required to process a relocation. Should only be invoked when a symbol is
    /// required, since some relocations may not require a symbol.
    ///
    /// # Errors
    /// Returns [`RelocationError`] if the symbol is not found.
    pub fn get_symbol(&self, relocation: &CoffRelocation) -> Result<Arc<dyn Symbol>, RelocationError> {
        self.symbols_map
            .get(&relocation.symbol_index())
            .cloned()
            .ok_or_else(|| RelocationError::new("missing required symbol"))
    }

    /// Get address of symbol required to process a relocation. Should only be invoked when a
    /// symbol is required, since some relocations may not require a symbol.
    ///
    /// # Errors
    /// Returns [`RelocationError`] if the symbol is not found.
    pub fn get_symbol_address(&self, relocation: &CoffRelocation) -> Result<Address, RelocationError> {
        Ok(self.get_symbol(relocation)?.get_address())
    }

    /// Get and, if absent, compute a context value for the specified key.
    pub fn compute_context_value_if_absent<F>(
        &mut self,
        key: &str,
        mapping_function: F,
    ) -> &(dyn Any + Send + Sync)
    where
        F: FnOnce(&str) -> Box<dyn Any + Send + Sync>,
    {
        if !self.context_map.contains_key(key) {
            let value = mapping_function(key);
            self.context_map.insert(key.to_string(), value);
        }
        self.context_map.get(key).unwrap().as_ref()
    }

    /// Store a context value for the specified key.
    pub fn put_context_value(&mut self, key: impl Into<String>, value: Box<dyn Any + Send + Sync>) {
        self.context_map.insert(key.into(), value);
    }

    /// Get the context value for the specified key, or `None` if absent.
    pub fn get_context_value(&self, key: &str) -> Option<&(dyn Any + Send + Sync)> {
        self.context_map.get(key).map(|v| v.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::util::bin::binary_reader::BinaryReader;
    use crate::format::coff::coff_section_header::CoffHeaderInfo;
    use crate::program::model::address::{AddressSpace, AddressSpaceType};
    use crate::program::model::symbol::{SourceType, SymbolType};

    struct MockProgram;
    impl crate::framework::model::DomainObject for MockProgram {}
    impl Program for MockProgram {
        fn get_name(&self) -> String {
            "mock.coff".to_string()
        }
        fn get_language_id(&self) -> String {
            "test:LE:32:default".to_string()
        }
    }

    struct MockSymbol {
        address: Address,
    }
    impl Symbol for MockSymbol {
        fn get_address(&self) -> Address {
            self.address.clone()
        }
        fn get_name(&self) -> &str {
            "mock_symbol"
        }
        fn get_symbol_type(&self) -> SymbolType {
            SymbolType::Label
        }
        fn get_source(&self) -> SourceType {
            SourceType::Analysis
        }
        fn is_primary(&self) -> bool {
            true
        }
        fn get_id(&self) -> i64 {
            1
        }
        fn get_parent_id(&self) -> i64 {
            0
        }
    }

    fn test_address(offset: i64) -> Address {
        let space = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0);
        Address::new(space, offset)
    }

    fn context_with_symbol(index: i64, address: Address) -> CoffRelocationContext {
        let mut symbols_map: HashMap<i64, Arc<dyn Symbol>> = HashMap::new();
        symbols_map.insert(index, Arc::new(MockSymbol { address }));
        CoffRelocationContext::new(Arc::new(MockProgram), symbols_map)
    }

    fn a_section() -> CoffSectionHeader {
        let mut bytes = b".text\0\0\0".to_vec();
        bytes.extend_from_slice(&[0; 32]);
        let info = CoffHeaderInfo { magic: 0x014c, symbol_table_pointer: 0, symbol_table_entries: 0 };
        CoffSectionHeader::read(&mut BinaryReader::from_bytes(bytes, true), &info).unwrap()
    }

    #[test]
    fn get_symbol_returns_mapped_symbol() {
        let address = test_address(0x400000);
        let ctx = context_with_symbol(3, address.clone());
        let relocation = CoffRelocation::new(0x1000, 3, 0);

        let symbol = ctx.get_symbol(&relocation).expect("symbol should be found");
        assert_eq!(symbol.get_address(), address);
    }

    #[test]
    fn get_symbol_errors_when_missing() {
        let ctx = context_with_symbol(3, test_address(0x400000));
        let relocation = CoffRelocation::new(0x1000, 99, 0);

        let err = match ctx.get_symbol(&relocation) {
            Err(err) => err,
            Ok(_) => panic!("symbol should be missing"),
        };
        assert_eq!(err.message(), "missing required symbol");
    }

    #[test]
    fn get_symbol_address_matches_java_delegation() {
        let address = test_address(0x401000);
        let ctx = context_with_symbol(1, address.clone());
        let relocation = CoffRelocation::new(0x1000, 1, 0);

        let resolved = ctx.get_symbol_address(&relocation).expect("address should resolve");
        assert_eq!(resolved, address);
    }

    #[test]
    fn reset_context_replaces_section_and_clears_context_map() {
        let mut ctx = context_with_symbol(1, test_address(0));
        ctx.put_context_value("k", Box::new(42i32));
        assert!(ctx.get_context_value("k").is_some());

        ctx.reset_context(a_section());

        assert!(ctx.get_context_value("k").is_none());
        assert_eq!(ctx.get_section().map(CoffSectionHeader::name), Some(".text"));
    }

    #[test]
    fn compute_context_value_if_absent_computes_once() {
        let mut ctx = context_with_symbol(1, test_address(0));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        for _ in 0..2 {
            let calls = calls.clone();
            let value = ctx.compute_context_value_if_absent("k", move |_| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::new(7i32)
            });
            assert_eq!(value.downcast_ref::<i32>(), Some(&7));
        }

        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn put_context_value_overwrites_existing() {
        let mut ctx = context_with_symbol(1, test_address(0));
        ctx.put_context_value("k", Box::new(1i32));
        ctx.put_context_value("k", Box::new(2i32));

        let value = ctx.get_context_value("k").expect("value present");
        assert_eq!(value.downcast_ref::<i32>(), Some(&2));
    }

    #[test]
    fn get_program_returns_constructed_program() {
        let ctx = context_with_symbol(1, test_address(0));
        assert_eq!(Program::get_name(ctx.get_program().as_ref()), "mock.coff");
    }
}
