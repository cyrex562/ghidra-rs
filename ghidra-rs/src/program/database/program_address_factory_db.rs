//! The address factory of an open program: a language's address spaces plus the program's
//! overlay spaces.
//!
//! Port of the overlay half of `ghidra.program.database.ProgramAddressFactory` (the
//! `ProgramOverlayAddressSpace` bookkeeping: creation with a unique index and ordered key,
//! removal, name validation) layered over `DefaultAddressFactory`'s space tables.
//!
//! Java's `ProgramAddressFactory` *extends* `DefaultAddressFactory`; here it wraps any
//! [`AddressFactory`] and delegates to it, so the factory a program is built on (the language's)
//! is unchanged and only the overlays are the program's own. The overlay table is behind a lock
//! because blocks are created through shared handles (`ProgramDB` keeps one factory shared by
//! its address map and its memory map).
//!
//! # Divergences
//!
//! * Java's `ProgramOverlayAddressSpace` also asks an `OverlayRegionSupplier` which offsets its
//!   blocks cover (`contains`), which `getAddress(long)` uses to decide between an overlay and a
//!   base-space address. Here an overlay is an ordinary immutable [`AddressSpace`]
//!   ([`AddressSpace::new_overlay`]); `space.address(offset)` is `getAddressInThisSpaceOnly`, and
//!   which blocks an overlay holds is the memory map's to answer.
//! * Overlay spaces are not persisted (`OverlaySpaceDBAdapter`): a `ProgramDB` is in-memory.
//! * Java checks that the base space is the very instance the factory holds; the loaders here
//!   hand the shared `OTHER` singleton in, which the language's own factory need not contain, so
//!   any non-overlay memory space is a valid base.

use std::sync::{Arc, RwLock};

use crate::program::database::program_address_factory::CheckOverlayNameError;
use crate::program::model::address::{
    Address, AddressFactory, AddressSet, AddressSpace,
};
use crate::util::exception::{DuplicateNameException, InvalidNameException};

#[derive(Default)]
struct OverlayTable {
    /// The overlay spaces, in creation order.
    spaces: Vec<Arc<AddressSpace>>,
    /// Java's `nextTmpId`: the suffix that keeps ordered keys unique.
    next_tmp_id: i64,
}

/// A program's address factory: the language's spaces and the program's overlay spaces.
pub struct ProgramAddressFactoryDB {
    base: Arc<dyn AddressFactory>,
    overlays: RwLock<OverlayTable>,
}

impl ProgramAddressFactoryDB {
    /// A factory over `base` with no overlay spaces.
    pub fn new(base: Arc<dyn AddressFactory>) -> Self {
        Self { base, overlays: RwLock::new(OverlayTable { spaces: Vec::new(), next_tmp_id: 1 }) }
    }

    /// The factory this one adds the overlays to (`getOriginalAddressFactory`).
    pub fn get_original_address_factory(&self) -> &Arc<dyn AddressFactory> {
        &self.base
    }

    /// The overlay spaces, in creation order.
    pub fn get_overlay_spaces(&self) -> Vec<Arc<AddressSpace>> {
        self.overlays.read().unwrap_or_else(|p| p.into_inner()).spaces.clone()
    }

    /// `isValidOverlayBaseSpace`: a memory space that is not itself an overlay.
    pub fn is_valid_overlay_base_space(&self, base_space: &Arc<AddressSpace>) -> bool {
        base_space.is_memory_space() && !base_space.is_overlay_space()
    }

    /// `checkValidOverlaySpaceName`.
    ///
    /// # Errors
    /// The name is not a valid space name, or another space already has it.
    pub fn check_valid_overlay_space_name(&self, name: &str) -> Result<(), CheckOverlayNameError> {
        if !AddressSpace::is_valid_name(name) {
            return Err(InvalidNameException::with_message(format!("Invalid overlay space name: {name}")).into());
        }
        if self.get_address_space_by_name(name).is_some() {
            return Err(DuplicateNameException::with_message(format!("Duplicate address space name: {name}")).into());
        }
        Ok(())
    }

    /// `getNextUniqueID`: one more than the largest unique index of any space.
    fn next_unique_id(&self, table: &OverlayTable) -> i32 {
        let max_id = self
            .base
            .get_all_address_spaces()
            .iter()
            .chain(table.spaces.iter())
            .map(|s| s.unique())
            .max()
            .unwrap_or(0);
        max_id.max(0) + 1
    }

    /// `ProgramAddressFactory.addOverlaySpace(key, overlayName, baseSpace)`: creates the overlay
    /// of `base_space` named `overlay_name` (with a fresh unique index and ordered key) and adds
    /// it to the factory.
    ///
    /// # Errors
    /// `overlay_name` is not a valid space name, or another space already has it.
    ///
    /// # Panics
    /// `base_space` is not a valid overlay base space (Java's `IllegalArgumentException`).
    pub fn create_overlay_space(
        &self,
        overlay_name: &str,
        base_space: &Arc<AddressSpace>,
    ) -> Result<Arc<AddressSpace>, CheckOverlayNameError> {
        assert!(
            self.is_valid_overlay_base_space(base_space),
            "Invalid base space for overlay: {}",
            base_space.name()
        );
        self.check_valid_overlay_space_name(overlay_name)?;
        let mut table = self.overlays.write().unwrap_or_else(|p| p.into_inner());
        let ordered_key = Self::generate_ordered_key(&mut table, overlay_name);
        let unique = self.next_unique_id(&table);
        let space = AddressSpace::new_overlay(overlay_name, Arc::clone(base_space), unique, ordered_key);
        table.spaces.push(Arc::clone(&space));
        Ok(space)
    }

    /// `removeOverlaySpace`: drops the named overlay; `false` when no overlay has that name.
    pub fn remove_overlay_space(&self, name: &str) -> bool {
        let mut table = self.overlays.write().unwrap_or_else(|p| p.into_inner());
        let before = table.spaces.len();
        table.spaces.retain(|s| s.name() != name);
        table.spaces.len() != before
    }

    /// `generateOrderedKey`: the overlay name unless another overlay already uses it as its key.
    fn generate_ordered_key(table: &mut OverlayTable, overlay_name: &str) -> String {
        if table.spaces.iter().any(|s| s.ordered_key() == Some(overlay_name)) {
            let key = format!("{overlay_name}{}{}", ":", table.next_tmp_id);
            table.next_tmp_id += 1;
            return key;
        }
        overlay_name.to_string()
    }

    /// `hasStaleOverlayCondition`: an overlay whose name no longer matches its ordered key.
    pub fn has_stale_overlay_condition(&self) -> bool {
        self.get_overlay_spaces().iter().any(|s| s.ordered_key() != Some(s.name()))
    }
}

impl AddressFactory for ProgramAddressFactoryDB {
    fn get_address(&self, addr_string: &str) -> Option<Address> {
        if let Some(address) = self.base.get_address(addr_string) {
            return Some(address);
        }
        self.get_overlay_spaces()
            .iter()
            .find_map(|space| space.parse_address(addr_string, true).ok().flatten())
    }

    fn get_all_addresses_case(&self, addr_string: &str, case_sensitive: bool) -> Vec<Address> {
        let mut addresses = self.base.get_all_addresses_case(addr_string, case_sensitive);
        let mut other_memory = Vec::new();
        for space in self.get_overlay_spaces() {
            let Ok(Some(address)) = space.parse_address(addr_string, case_sensitive) else {
                continue;
            };
            if space.is_loaded_memory_space() {
                addresses.push(address);
            } else {
                other_memory.push(address);
            }
        }
        if addresses.is_empty() && other_memory.len() == 1 {
            return other_memory;
        }
        addresses
    }

    fn get_default_address_space(&self) -> Option<Arc<AddressSpace>> {
        self.base.get_default_address_space()
    }

    fn get_address_spaces(&self) -> Vec<Arc<AddressSpace>> {
        self.get_physical_spaces()
    }

    fn get_address_space_by_name(&self, name: &str) -> Option<Arc<AddressSpace>> {
        self.base
            .get_address_space_by_name(name)
            .or_else(|| self.get_overlay_spaces().into_iter().find(|s| s.name() == name))
    }

    fn get_address_space_by_id(&self, id: i32) -> Option<Arc<AddressSpace>> {
        self.base
            .get_address_space_by_id(id)
            .or_else(|| self.get_overlay_spaces().into_iter().find(|s| s.space_id() == id))
    }

    fn get_all_address_spaces(&self) -> Vec<Arc<AddressSpace>> {
        let mut all = self.base.get_all_address_spaces();
        all.extend(self.get_overlay_spaces());
        all
    }

    fn get_num_address_spaces(&self) -> usize {
        self.get_physical_spaces().len()
    }

    fn is_valid_address(&self, address: &Address) -> bool {
        self.base.is_valid_address(address) || self.get_overlay_spaces().iter().any(|s| s == address.space())
    }

    fn get_index(&self, address: &Address) -> i64 {
        self.base.get_index(address)
    }

    fn get_physical_space(&self, space: &Arc<AddressSpace>) -> Arc<AddressSpace> {
        if space.is_overlay_space() {
            space.physical_space()
        } else {
            self.base.get_physical_space(space)
        }
    }

    fn get_physical_spaces(&self) -> Vec<Arc<AddressSpace>> {
        let mut spaces = self.base.get_physical_spaces();
        spaces.extend(self.get_overlay_spaces().into_iter().filter(|s| s.is_memory_space()));
        spaces
    }

    fn address(&self, space_id: i32, offset: i64) -> Option<Address> {
        self.get_address_space_by_id(space_id).map(|space| space.address(offset))
    }

    fn get_stack_space(&self) -> Option<Arc<AddressSpace>> {
        self.base.get_stack_space()
    }

    fn get_constant_space(&self) -> Option<Arc<AddressSpace>> {
        self.base.get_constant_space()
    }

    fn get_unique_space(&self) -> Option<Arc<AddressSpace>> {
        self.base.get_unique_space()
    }

    fn get_register_space(&self) -> Option<Arc<AddressSpace>> {
        self.base.get_register_space()
    }

    fn get_constant_address(&self, offset: i64) -> Option<Address> {
        self.base.get_constant_address(offset)
    }

    fn get_address_set_range(&self, min: &Address, max: &Address) -> AddressSet {
        self.base.get_address_set_range(min, max)
    }

    fn get_address_set(&self) -> AddressSet {
        self.base.get_address_set()
    }

    fn old_get_address_from_long(&self, value: i64) -> Option<Address> {
        let space_id = (value >> 48) as i32;
        let offset = value & 0xffff_ffff;
        self.address(space_id, offset)
    }

    fn has_multiple_memory_spaces(&self) -> bool {
        self.get_physical_spaces().len() > 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpaceType, DefaultAddressFactory};

    fn factory() -> (ProgramAddressFactoryDB, Arc<AddressSpace>) {
        let ram = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1);
        let reg = AddressSpace::new("register", 32, 1, AddressSpaceType::Register, 2);
        let base = DefaultAddressFactory::with_default_space(vec![ram.clone(), reg], Some(ram.clone()));
        (ProgramAddressFactoryDB::new(Arc::new(base)), ram)
    }

    #[test]
    fn an_overlay_is_a_space_of_its_own_with_the_base_spaces_shape() {
        let (factory, ram) = factory();
        let ov = factory.create_overlay_space(".strtab", &ram).unwrap();
        assert!(ov.is_overlay_space());
        assert_eq!(ov.overlayed_space(), Some(&ram));
        assert_eq!((ov.size(), ov.unit_size(), ov.space_type()), (32, 1, AddressSpaceType::Ram));
        assert_eq!(ov.ordered_key(), Some(".strtab"));
        assert_ne!(ov.space_id(), ram.space_id());
        // found by name and by id
        assert_eq!(factory.get_address_space_by_name(".strtab"), Some(ov.clone()));
        assert_eq!(factory.get_address_space_by_id(ov.space_id()), Some(ov.clone()));
        assert!(factory.get_all_address_spaces().contains(&ov));
        assert!(factory.get_physical_spaces().contains(&ov));
        assert!(factory.is_valid_address(&ov.address(0)));
        assert_eq!(factory.get_physical_space(&ov), ram);
    }

    #[test]
    fn overlay_unique_indexes_follow_the_largest_existing_one() {
        let (factory, ram) = factory();
        let a = factory.create_overlay_space("a", &ram).unwrap();
        let b = factory.create_overlay_space("b", &ram).unwrap();
        assert_eq!(a.unique(), 3);
        assert_eq!(b.unique(), 4);
        assert_ne!(a.space_id(), b.space_id());
    }

    #[test]
    fn overlay_names_must_be_valid_and_unused() {
        let (factory, ram) = factory();
        factory.create_overlay_space("ov", &ram).unwrap();
        assert!(matches!(factory.create_overlay_space("ov", &ram), Err(CheckOverlayNameError::Duplicate(_))));
        assert!(matches!(factory.create_overlay_space("ram", &ram), Err(CheckOverlayNameError::Duplicate(_))));
        assert!(matches!(factory.create_overlay_space("a b", &ram), Err(CheckOverlayNameError::Invalid(_))));
        assert!(matches!(factory.create_overlay_space("a:b", &ram), Err(CheckOverlayNameError::Invalid(_))));
        assert!(matches!(factory.create_overlay_space("", &ram), Err(CheckOverlayNameError::Invalid(_))));
    }

    #[test]
    #[should_panic(expected = "Invalid base space for overlay")]
    fn an_overlay_cannot_overlay_an_overlay() {
        let (factory, ram) = factory();
        let ov = factory.create_overlay_space("ov", &ram).unwrap();
        let _ = factory.create_overlay_space("ov2", &ov);
    }

    #[test]
    #[should_panic(expected = "Invalid base space for overlay")]
    fn an_overlay_needs_a_memory_space_to_overlay() {
        let (factory, _ram) = factory();
        let reg = factory.get_address_space_by_name("register").unwrap();
        let _ = factory.create_overlay_space("ov", &reg);
    }

    #[test]
    fn removing_an_overlay_forgets_it() {
        let (factory, ram) = factory();
        let ov = factory.create_overlay_space("ov", &ram).unwrap();
        assert!(factory.remove_overlay_space("ov"));
        assert!(!factory.remove_overlay_space("ov"));
        assert!(factory.get_address_space_by_name("ov").is_none());
        assert!(factory.get_address_space_by_id(ov.space_id()).is_none());
        // the name is free again
        assert!(factory.create_overlay_space("ov", &ram).is_ok());
    }

    #[test]
    fn overlay_addresses_print_and_parse_with_a_double_colon() {
        let (factory, ram) = factory();
        let ov = factory.create_overlay_space(".strtab", &ram).unwrap();
        let addr = ov.address(0xf5);
        assert_eq!(addr.format(true, 8), ".strtab::000000f5");
        assert_eq!(addr.to_string(), ".strtab::0xf5");
        assert_eq!(factory.get_address(".strtab::000000f5"), Some(addr.clone()));
        assert_eq!(factory.get_address(".strtab:000000f5"), Some(addr));
        // a bare offset is the default space's
        assert_eq!(factory.get_address("1000"), Some(ram.address(0x1000)));
    }

    #[test]
    fn overlay_addresses_sort_after_ordinary_spaces_then_by_key() {
        let (factory, ram) = factory();
        let b = factory.create_overlay_space(".strtab", &ram).unwrap();
        let a = factory.create_overlay_space(".comment", &ram).unwrap();
        assert!(ram.address(0xffff_ffff_u32 as i64) < a.address(0));
        assert!(a.address(0xffff) < b.address(0));
        assert!(b.address(1) > ram.address(1));
    }

    #[test]
    fn overlay_equality_is_the_key_base_and_shape() {
        let (f1, ram) = factory();
        let (f2, ram2) = factory();
        let one = f1.create_overlay_space("ov", &ram).unwrap();
        let two = f2.create_overlay_space("ov", &ram2).unwrap();
        assert_eq!(one, two);
        let other = f1.create_overlay_space("ov2", &ram).unwrap();
        assert_ne!(one, other);
        // an ordinary space of the same name and id is not the overlay
        assert_ne!(*one, *AddressSpace::new("ov", 32, 1, AddressSpaceType::Ram, one.unique()));
    }

    #[test]
    fn a_duplicate_ordered_key_gets_a_numeric_suffix() {
        let mut table = OverlayTable { spaces: Vec::new(), next_tmp_id: 1 };
        let ram = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1);
        table.spaces.push(AddressSpace::new_overlay("ov", ram, 2, "ov"));
        assert_eq!(ProgramAddressFactoryDB::generate_ordered_key(&mut table, "ov"), "ov:1");
        assert_eq!(ProgramAddressFactoryDB::generate_ordered_key(&mut table, "ov"), "ov:2");
        assert_eq!(ProgramAddressFactoryDB::generate_ordered_key(&mut table, "other"), "other");
    }

    #[test]
    fn stale_overlays_are_those_whose_name_left_their_key() {
        let (factory, ram) = factory();
        factory.create_overlay_space("ov", &ram).unwrap();
        assert!(!factory.has_stale_overlay_condition());
    }
}
