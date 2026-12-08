//! The in-memory relocation table of a [`ProgramDB`](crate::program::database::program_db::ProgramDB).
//!
//! Port of the behaviour of `ghidra.program.database.reloc.RelocationManager` (with its
//! `RelocationDBAdapter`) over an ordered in-memory map, the same shape as the other program
//! stores (`BookmarkStore`, `ListingStore`, `ReferenceStore`). Java keeps one record per
//! relocation in a table keyed by insertion order and iterated by address; here the relocations
//! are held per address in insertion order, and iterated in address order.
//!
//! Semantics kept from Java:
//! - several relocations may be recorded at one address, and come back in the order they were
//!   added ([`RelocationTable::get_relocations`]);
//! - the original bytes a relocation reports are the *original file bytes* of the memory it
//!   affects, not what memory holds after the relocation was applied: when the caller gives none
//!   and the status has bytes ([`RelocationStatus::has_bytes`]), `byte_length` of them (the
//!   default pointer-sized length when 0) are read through the memory block's file bytes, one
//!   byte at a time, and the bytes not backed by file bytes read as 0 (`getOriginalBytes`);
//! - the table is relocatable when the program's `Relocatable` info entry says so, else when it
//!   holds any relocation (`isRelocatable`);
//! - `deleteAddressRange` and `moveAddressRange` leave the table alone.
//!
//! Left out: the `ProgramEvent.RELOCATION_ADDED` notification, and the DB-table persistence and
//! old-version upgrades (`RelocationDBAdapter`), which the program's in-memory stores do not use.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, RwLock};

use crate::program::database::mem::memory_map_db::MemoryMapDB;
use crate::program::database::ManagerDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::reloc::relocation_table::RELOCATABLE_PROP_NAME;
use crate::program::model::reloc::{Relocation, RelocationStatus, RelocationTable};

use super::relocation_manager::RelocationManager;

/// The relocations of one program. See the module docs.
pub struct RelocationStore {
    /// The relocations at each address, in the order they were added.
    relocations: BTreeMap<Address, Vec<Relocation>>,
    size: usize,
    /// The program's memory, to read the original bytes of a relocation from.
    memory: Arc<RwLock<MemoryMapDB>>,
    /// The program's `Program.PROGRAM_INFO` string options (see `ProgramDB::set_program_info`).
    program_info: Arc<RwLock<BTreeMap<String, String>>>,
}

impl RelocationStore {
    /// An empty table for a program with this memory and `PROGRAM_INFO` options.
    pub fn new(memory: Arc<RwLock<MemoryMapDB>>, program_info: Arc<RwLock<BTreeMap<String, String>>>) -> Self {
        RelocationStore { relocations: BTreeMap::new(), size: 0, memory, program_info }
    }

    /// `RelocationManager.getDefaultOriginalByteLength`: the original byte length of a
    /// relocation whose own is unknown, from the pointer size of `addr`'s space.
    fn default_original_byte_length(addr: &Address) -> i32 {
        if addr.space().pointer_size() > 4 {
            8
        } else {
            4
        }
    }

    /// `RelocationManager.getOriginalBytes(Memory, Address, int)`: `byte_count` original file
    /// bytes from `addr`, 0 where no file bytes back the memory.
    fn original_bytes(&self, addr: &Address, byte_count: usize) -> Vec<u8> {
        let mut original = vec![0u8; byte_count];
        let memory = self.memory.read().unwrap_or_else(|p| p.into_inner());
        let mut current = addr.clone();
        for slot in original.iter_mut() {
            let Some(value) = Self::original_byte(&memory, &current) else {
                return original;
            };
            *slot = value;
            match current.add_no_wrap(1) {
                Ok(next) => current = next,
                Err(_) => break,
            }
        }
        original
    }

    /// The original (file) value of the byte at `addr`: `AddressSourceInfo.getOriginalValue()`,
    /// `None` outside memory.
    fn original_byte(memory: &MemoryMapDB, addr: &Address) -> Option<u8> {
        memory.get_block(addr)?.read().unwrap_or_else(|p| p.into_inner()).get_original_value(addr)
    }

    /// `RelocationManager.getOriginalBytes(Address, Status, byte[], int)`.
    fn resolve_bytes(
        &self,
        addr: &Address,
        status: RelocationStatus,
        bytes: Option<Vec<u8>>,
        default_length: i32,
    ) -> Option<Vec<u8>> {
        if bytes.is_some() || !status.has_bytes() {
            return bytes;
        }
        let count = if default_length > 0 { default_length } else { Self::default_original_byte_length(addr) };
        Some(self.original_bytes(addr, count as usize))
    }

    fn record(&mut self, relocation: Relocation) -> Relocation {
        self.relocations.entry(relocation.address().clone()).or_default().push(relocation.clone());
        self.size += 1;
        relocation
    }

    /// The relocations in address order, restricted to the addresses in `set`.
    fn collect_in(&self, set: Option<&dyn AddressSetView>) -> Vec<Relocation> {
        self.relocations
            .values()
            .flatten()
            .filter(|r| set.is_none_or(|s| s.contains(r.address())))
            .cloned()
            .collect()
    }

    /// Whether any relocation lies at an address in `[min, max]`: whether
    /// `RelocationTable.getRelocations(new AddressSet(min, max))` has a next element. `false`
    /// when `min` is after `max`.
    pub fn has_relocation_in_range(&self, min: &Address, max: &Address) -> bool {
        min <= max && self.relocations.range(min.clone()..=max.clone()).next().is_some()
    }

    /// The distinct addresses holding a relocation, in address order.
    pub fn relocation_addresses(&self) -> BTreeSet<Address> {
        self.relocations.keys().cloned().collect()
    }
}

impl RelocationTable for RelocationStore {
    fn add(
        &mut self,
        addr: Address,
        status: RelocationStatus,
        type_: i32,
        values: Vec<i64>,
        bytes: Option<Vec<u8>>,
        symbol_name: Option<String>,
    ) -> Relocation {
        let bytes = self.resolve_bytes(&addr, status, bytes, 0);
        self.record(Relocation::new(addr, status, type_, values, bytes, symbol_name))
    }

    fn add_with_byte_length(
        &mut self,
        addr: Address,
        status: RelocationStatus,
        type_: i32,
        values: Vec<i64>,
        byte_length: i32,
        symbol_name: Option<String>,
    ) -> Relocation {
        let bytes = self.resolve_bytes(&addr, status, None, byte_length);
        self.record(Relocation::new(addr, status, type_, values, bytes, symbol_name))
    }

    fn get_relocations(&self, addr: &Address) -> Vec<Relocation> {
        self.relocations.get(addr).cloned().unwrap_or_default()
    }

    fn has_relocation(&self, addr: &Address) -> bool {
        self.relocations.contains_key(addr)
    }

    fn relocation_iter(&self) -> Box<dyn Iterator<Item = Relocation>> {
        Box::new(self.collect_in(None).into_iter())
    }

    fn relocation_iter_in(&self, set: &dyn AddressSetView) -> Box<dyn Iterator<Item = Relocation>> {
        Box::new(self.collect_in(Some(set)).into_iter())
    }

    fn get_relocation_address_after(&self, addr: &Address) -> Option<Address> {
        use std::ops::Bound::{Excluded, Unbounded};
        self.relocations.range((Excluded(addr.clone()), Unbounded)).next().map(|(a, _)| a.clone())
    }

    fn get_size(&self) -> i32 {
        self.size as i32
    }

    fn is_relocatable(&self) -> bool {
        let info = self.program_info.read().unwrap_or_else(|p| p.into_inner());
        match info.get(RELOCATABLE_PROP_NAME) {
            Some(value) => value.eq_ignore_ascii_case("true"),
            None => self.size > 0,
        }
    }
}

impl ManagerDB for RelocationStore {
    /// No cache or DB objects to invalidate.
    fn invalidate_cache(&mut self, _all: bool) -> io::Result<()> {
        Ok(())
    }

    /// Java does nothing here.
    fn delete_address_range(&mut self, _start_addr: &Address, _end_addr: &Address) -> io::Result<()> {
        Ok(())
    }

    /// Java does nothing here.
    fn move_address_range(&mut self, _from_addr: &Address, _to_addr: &Address, _length: u64) -> io::Result<()> {
        Ok(())
    }
}

impl RelocationManager for RelocationStore {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
    use crate::app::util::importer::message_log::MessageLog;
    use crate::app::util::memory_block_utils::tests::test_language;
    use crate::app::util::memory_block_utils::{create_file_bytes, create_initialized_block};
    use crate::program::database::program_db::ProgramDB;
    use crate::program::model::address::factory::AddressFactory;
    use crate::program::model::address::{AddressSet, AddressSpace};
    use crate::program::model::listing::Program;
    use crate::util::task::DummyMonitor;

    /// A program whose block `.data` maps file bytes `16..48` at 0x1000 (file byte `i` is `i`).
    fn program_in(space_bytes: u8) -> (ProgramDB, Arc<AddressSpace>) {
        let language = test_language(space_bytes, false);
        let space = language.get_address_factory().get_default_address_space().unwrap();
        let program = ProgramDB::new("p".into(), language).unwrap();
        let provider = ByteArrayProvider::new((0u8..64).collect::<Vec<u8>>());
        let file_bytes = create_file_bytes(&program, &provider, &DummyMonitor).unwrap();
        create_initialized_block(
            &program,
            false,
            ".data",
            &space.address(0x1000),
            &file_bytes,
            16,
            32,
            None,
            None,
            true,
            true,
            false,
            &MessageLog::new(),
        )
        .unwrap()
        .unwrap();
        (program, space)
    }

    #[test]
    fn original_bytes_are_the_file_bytes_even_after_memory_was_changed() {
        let (program, space) = program_in(4);
        let addr = space.address(0x1004);
        program.get_memory_mut().unwrap().set_bytes(&addr, &[0xff; 4]).unwrap();
        let mut table = program.get_relocation_table().unwrap();
        let relocation =
            table.add_with_byte_length(addr.clone(), RelocationStatus::Applied, 7, vec![1, 2], 4, Some("sym".into()));
        assert_eq!(relocation.bytes(), Some(&[20u8, 21, 22, 23][..]), "file bytes 16 + 4 .. 16 + 8");
        assert_eq!(relocation.symbol_name(), Some("sym"));
        assert_eq!(relocation.values(), &[1, 2]);
        assert_eq!(table.get_relocations(&addr), vec![relocation]);
    }

    #[test]
    fn bytes_beyond_the_file_backed_memory_read_as_zero() {
        let (program, space) = program_in(4);
        // the block ends at 0x101f: two bytes are backed, two are not
        let addr = space.address(0x101e);
        let relocation =
            program.get_relocation_table().unwrap().add_with_byte_length(addr, RelocationStatus::Applied, 1, vec![], 4, None);
        assert_eq!(relocation.bytes(), Some(&[46u8, 47, 0, 0][..]));
    }

    #[test]
    fn a_status_without_bytes_records_none_and_an_unspecified_length_is_pointer_sized() {
        let (program, space) = program_in(4);
        let mut table = program.get_relocation_table().unwrap();
        let failed = table.add_with_byte_length(space.address(0x1000), RelocationStatus::Failure, 1, vec![], 4, None);
        assert_eq!(failed.bytes(), None);
        let unspecified = table.add_with_byte_length(space.address(0x1008), RelocationStatus::Applied, 1, vec![], 0, None);
        assert_eq!(unspecified.length(), 4, "a 4-byte pointer space");
        drop(table);

        let (program, space) = program_in(8);
        let relocation = program.get_relocation_table().unwrap().add_with_byte_length(
            space.address(0x1000),
            RelocationStatus::AppliedOther,
            1,
            vec![],
            0,
            None,
        );
        assert_eq!(relocation.length(), 8, "a pointer wider than 4 bytes defaults to 8 original bytes");
    }

    #[test]
    fn given_bytes_are_kept_as_they_are() {
        let (program, space) = program_in(4);
        let relocation = program.get_relocation_table().unwrap().add(
            space.address(0x1000),
            RelocationStatus::Applied,
            3,
            vec![],
            Some(vec![9, 9]),
            None,
        );
        assert_eq!(relocation.bytes(), Some(&[9u8, 9][..]));
    }

    #[test]
    fn relocations_at_one_address_keep_their_order_and_iterate_in_address_order() {
        let (program, space) = program_in(4);
        let mut table = program.get_relocation_table().unwrap();
        table.add_with_byte_length(space.address(0x1010), RelocationStatus::Applied, 1, vec![], 4, None);
        table.add_with_byte_length(space.address(0x1008), RelocationStatus::Applied, 2, vec![], 4, None);
        table.add_with_byte_length(space.address(0x1008), RelocationStatus::Partial, 3, vec![], 4, None);

        assert_eq!(table.get_size(), 3);
        assert!(table.has_relocation(&space.address(0x1008)));
        assert!(!table.has_relocation(&space.address(0x1009)));
        let types_at =
            |a: i64| table.get_relocations(&space.address(a)).iter().map(|r| r.type_()).collect::<Vec<_>>();
        assert_eq!(types_at(0x1008), vec![2, 3], "added order at one address");
        let all: Vec<(i64, i32)> = table.relocation_iter().map(|r| (r.address().offset(), r.type_())).collect();
        assert_eq!(all, vec![(0x1008, 2), (0x1008, 3), (0x1010, 1)]);
        assert_eq!(table.get_relocation_address_after(&space.address(0x1000)), Some(space.address(0x1008)));
        assert_eq!(table.get_relocation_address_after(&space.address(0x1008)), Some(space.address(0x1010)));
        assert_eq!(table.get_relocation_address_after(&space.address(0x1010)), None);

        let set = AddressSet::from_start_end(space.address(0x1009), space.address(0x1010));
        let in_set: Vec<i32> = table.relocation_iter_in(&set).map(|r| r.type_()).collect();
        assert_eq!(in_set, vec![1]);
    }

    #[test]
    fn the_table_is_relocatable_by_its_program_info_entry_else_by_having_relocations() {
        let (program, space) = program_in(4);
        assert!(!program.get_relocation_table().unwrap().is_relocatable(), "empty and no entry");
        program.get_relocation_table().unwrap().add_with_byte_length(
            space.address(0x1000),
            RelocationStatus::Applied,
            1,
            vec![],
            4,
            None,
        );
        assert!(program.get_relocation_table().unwrap().is_relocatable(), "holds a relocation");
        program.set_program_info(RELOCATABLE_PROP_NAME, "false");
        assert!(!program.get_relocation_table().unwrap().is_relocatable(), "the entry wins");
        program.set_program_info(RELOCATABLE_PROP_NAME, "true");
        assert!(program.get_relocation_table().unwrap().is_relocatable());
    }

    #[test]
    fn a_shared_handle_sees_the_same_table() {
        let (program, space) = program_in(4);
        let other = program.shared_handle();
        program.get_relocation_table().unwrap().add_with_byte_length(
            space.address(0x1000),
            RelocationStatus::Applied,
            1,
            vec![],
            4,
            None,
        );
        assert_eq!(other.get_relocation_store().read().unwrap().get_size(), 1);
    }
}
