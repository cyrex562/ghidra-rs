//! Port of `ghidra.app.util.bin.format.elf.extend.ElfExtension`.
//!
//! An ELF extension is a processor-specific refinement of the loader's default behaviour
//! ([`ElfLoadAdapter`]). Java's `ElfExtension` is an abstract subclass of `ElfLoadAdapter`; its
//! concrete subclasses (`ARM_ElfExtension`, `AARCH64_ElfExtension`, ...) override only the hooks
//! they care about and inherit the rest.
//!
//! # Shape
//!
//! Extensions are discovered by `ClassSearcher` in Java and anyone may add one, so this is a
//! genuine open extension point and ports to a trait. The two `canHandle` overloads are required
//! (abstract in Java); every other hook is a default method that delegates to the stateless
//! [`ElfLoadAdapter`], which is exactly what Java's inheritance provides. The set of known
//! extensions lives in
//! [`ElfExtensionFactory`](crate::format::elf::extend::elf_extension_factory::ElfExtensionFactory).
//!
//! Only the hooks the ELF program builder currently consults are listed; the remaining
//! `ElfLoadAdapter` queries are still answered by the base adapter directly.

use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::extend::elf_load_adapter::ElfLoadAdapter;
use crate::program::model::address::Address;
use crate::util::exception::{CancelledException, NoValueException};
use crate::util::task::TaskMonitor;

/// A processor-specific ELF load extension (`ElfExtension`).
pub trait ElfExtension: Send + Sync {
    /// `canHandle(ElfHeader)`: whether this extension applies to an image with this header.
    fn can_handle_header(&self, elf: &ElfHeader) -> bool;

    /// `canHandle(ElfLoadHelper)`: whether this extension applies to the image being loaded, which
    /// may also consult the language actually in use.
    fn can_handle_load_helper(&self, elf_load_helper: &dyn ElfLoadHelper) -> bool;

    /// `getDataTypeSuffix`: naming suffix for types derived from this extension's data, if any.
    fn get_data_type_suffix(&self) -> Option<&'static str> {
        ElfLoadAdapter::new().get_data_type_suffix()
    }

    /// `addDynamicTypes`: the extension's own `DT_*` types. Java reflects over the extension's
    /// `public static final ElfDynamicType` fields; Rust names them explicitly. The default adds none.
    fn add_dynamic_types(&self, dynamic_type_map: &mut std::collections::HashMap<i32, crate::format::elf::elf_dynamic_type::ElfDynamicType>) {
        ElfLoadAdapter::new().add_dynamic_types(dynamic_type_map);
    }

    /// `processElf`: extension specific processing after the headers and tables are marked up and
    /// before relocations are applied.
    fn process_elf(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        ElfLoadAdapter::new().process_elf(elf_load_helper, monitor)
    }

    /// `processGotPlt`: extension specific GOT/PLT processing after relocation fix-ups.
    fn process_got_plt(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        ElfLoadAdapter::new().process_got_plt(elf_load_helper, monitor)
    }

    /// The part of `processGotPlt` that follows its `super.processGotPlt` call (the default GOT/PLT
    /// markup, which the builder runs); [`process_got_plt`](Self::process_got_plt) is the part before it.
    fn process_got_plt_after_default_markup(
        &self,
        _elf_load_helper: &dyn ElfLoadHelper,
        _monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        Ok(())
    }

    /// `creatingFunction`: adjust the address of a function about to be created.
    fn creating_function(&self, elf_load_helper: &dyn ElfLoadHelper, function_address: Address) -> Address {
        ElfLoadAdapter::new().creating_function(elf_load_helper, function_address)
    }

    /// `calculateSymbolAddress`: override the default symbol address calculation (`None` keeps it).
    fn calculate_symbol_address(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        elf_symbol: &ElfSymbol,
    ) -> Result<Option<Address>, NoValueException> {
        ElfLoadAdapter::new().calculate_symbol_address(elf_load_helper, elf_symbol)
    }

    /// `evaluateElfSymbol`: adjust or take over the application of a symbol (`None` means the
    /// symbol is not to be applied by the loader).
    fn evaluate_elf_symbol(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        elf_symbol: &ElfSymbol,
        address: Address,
        is_external: bool,
    ) -> Option<Address> {
        ElfLoadAdapter::new().evaluate_elf_symbol(elf_load_helper, elf_symbol, address, is_external)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nothing;

    impl ElfExtension for Nothing {
        fn can_handle_header(&self, _elf: &ElfHeader) -> bool {
            false
        }
        fn can_handle_load_helper(&self, _helper: &dyn ElfLoadHelper) -> bool {
            false
        }
    }

    #[test]
    fn unspecialized_hooks_fall_back_to_the_base_adapter() {
        assert_eq!(Nothing.get_data_type_suffix(), ElfLoadAdapter::new().get_data_type_suffix());
        assert_eq!(Nothing.get_data_type_suffix(), None);
    }
}
