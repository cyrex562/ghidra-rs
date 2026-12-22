use crate::framework::db::record::DBRecord;
use crate::framework::db::{DBHandle, Field, FieldType, Schema};
use crate::program::database::map::AddressMapDB;
use crate::program::database::symbol::namespace_manager::NamespaceManagerDB;
use crate::program::database::symbol::symbol_db::SymbolDB;
use crate::program::database::symbol::dynamic_symbol::{
    dynamic_name, label_address_string, DataLabelPrefix, DynamicDataLabel, DynamicSymbol, DynamicSymbolSource,
    POINTER_LABEL_PREFIX, POINTER_LOOP_LABEL,
};
use crate::program::model::symbol::Reference;
use crate::program::model::symbol::{symbol_utilities::DEFAULT_FUNCTION_PREFIX, GLOBAL_NAMESPACE_ID};
use crate::program::database::symbol::variable_storage_manager::VariableStorageManager;
use crate::program::database::ManagerDB;
use crate::program::model::address::{Address, AddressSpace};
use crate::program::model::listing::Library;
use crate::program::database::symbol::namespace_ref::{global_namespace, SymbolNamespace};
use crate::program::model::address::SpecialAddress;
use crate::program::model::symbol::GetOrCreateNamespaceError;
use crate::program::model::symbol::{SetSymbolNameError, SourceType, Symbol, SymbolIterator, SymbolTable, SymbolType};
use crate::program::model::symbol::symbol_utilities::{SymbolUtilities, UNK_LEVEL};
use crate::util::exception::{DuplicateNameException, InvalidInputException};
use crate::program::model::listing::variable_storage::VariableStorage;
use crate::program::model::address::BoxedAddressIterator;
use crate::program::model::symbol::{Namespace, SymbolIteratorAdapter};
use crate::util::user_search_utils::UserSearchUtils;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

pub struct SymbolManagerDB {
    db_handle: Arc<RwLock<DBHandle>>,
    addr_map: Arc<RwLock<AddressMapDB>>,
    namespace_mgr: Arc<RwLock<NamespaceManagerDB>>,
    /// The program's external entry points. Java keeps these as `EXTERNAL_ENTRY` references in
    /// the `ReferenceDBManager` (`SymbolManager.addExternalEntryPoint` delegates to
    /// `refManager.addExternalEntryPointRef`); `ProgramDB` has no reference manager yet, so the
    /// symbol manager holds the entry point set itself, in address order as Java's
    /// `getExternalEntryIterator` returns it.
    external_entry_points: BTreeSet<Address>,
    /// What the rest of the program says about an address with no stored symbol, for dynamic
    /// symbols (Java's `refManager` and `program.getListing()` as `SymbolManager` uses them).
    /// Without one -- a symbol manager outside a program -- there are no dynamic symbols.
    dynamic_source: Option<Arc<dyn DynamicSymbolSource>>,
    /// The symbol table's address index: each address key's symbol IDs, ascending (the order
    /// Java's indexed `ADDR` column hands them out for one address). Stands in for the
    /// secondary index `SymbolDatabaseAdapter.getSymbolIDs(Address)` reads -- the table layer
    /// here keeps no index tables (`Table` writes only its primary B-tree) -- so this manager,
    /// the table's only writer, keeps the index beside it: built from the table when the manager
    /// is constructed and updated by every record write and removal.
    addr_index: RwLock<BTreeMap<i64, BTreeSet<i64>>>,
    /// Symbol records read from the table (a whole-table scan reads every one); a test hook
    /// for pinning that address queries read only the records at the address.
    record_visits: AtomicU64,
}

impl SymbolManagerDB {
    /// The first external entry point at or after `start` in `start`'s address space. Java's
    /// `ReferenceDBManager` keeps an entry point as a reference from `EXT_FROM_ADDRESS`, so a
    /// reference-destination iterator (`getReferenceDestinationIterator`) visits it; here the
    /// entry points are the symbol manager's, and a caller that iterates destinations asks this
    /// as well.
    pub fn next_external_entry_point(&self, start: &Address) -> Option<Address> {
        self.external_entry_points
            .range(start.clone()..)
            .next()
            .filter(|found| found.same_address_space(start))
            .cloned()
    }

    pub const SYMBOL_TABLE_NAME: &'static str = "Symbols";

    pub const SYMBOL_NAME_COL: usize = 0;
    pub const SYMBOL_ADDR_COL: usize = 1;
    pub const SYMBOL_PARENT_ID_COL: usize = 2;
    pub const SYMBOL_TYPE_COL: usize = 3;
    pub const SYMBOL_FLAGS_COL: usize = 4;
    pub const SYMBOL_HASH_COL: usize = 5;
    pub const SYMBOL_PRIMARY_COL: usize = 6;

    pub const SYMBOL_PINNED_FLAG: u8 = 0x4;
    /// The flag bits holding the source type (`SymbolDatabaseAdapter.SYMBOL_SOURCE_MASK`).
    pub const SYMBOL_SOURCE_MASK: u8 = 0x3 | 0x8;

    pub fn new(
        db_handle: Arc<RwLock<DBHandle>>,
        addr_map: Arc<RwLock<AddressMapDB>>,
        namespace_mgr: Arc<RwLock<NamespaceManagerDB>>,
        create: bool,
    ) -> io::Result<Self> {
        if create {
            let schema = Schema::new(
                0,
                FieldType::Long,
                "ID".to_string(),
                vec![
                    FieldType::String, // Name
                    FieldType::Long,   // Address
                    FieldType::Long,   // Parent ID
                    FieldType::Byte,   // Symbol Type
                    FieldType::Byte,   // Flags
                    FieldType::Long,   // Locator Hash
                    FieldType::Long,   // Primary Address Key
                ],
                vec![
                    "Name".to_string(),
                    "Address".to_string(),
                    "Parent ID".to_string(),
                    "Type".to_string(),
                    "Flags".to_string(),
                    "Hash".to_string(),
                    "Primary".to_string(),
                ],
                vec![1, 2], // Indexed: Address, Parent ID
            );
            let mut handle = db_handle.write().unwrap();
            handle.create_table(Self::SYMBOL_TABLE_NAME.to_string(), Arc::new(schema))?;
        }
        let manager = Self {
            db_handle,
            addr_map,
            namespace_mgr,
            external_entry_points: BTreeSet::new(),
            dynamic_source: None,
            addr_index: RwLock::new(BTreeMap::new()),
            record_visits: AtomicU64::new(0),
        };
        manager.rebuild_address_index()?;
        Ok(manager)
    }

    /// Rebuilds the address index from the symbol table (one whole-table scan).
    fn rebuild_address_index(&self) -> io::Result<()> {
        let mut index = BTreeMap::<i64, BTreeSet<i64>>::new();
        for rec in self.all_records()? {
            if let Some(addr_key) = rec.get_long(Self::SYMBOL_ADDR_COL) {
                index.entry(addr_key).or_default().insert(rec.get_key().get_long_value());
            }
        }
        *self.addr_index.write().unwrap_or_else(|p| p.into_inner()) = index;
        Ok(())
    }

    fn index_insert(&self, addr_key: i64, id: i64) {
        self.addr_index.write().unwrap_or_else(|p| p.into_inner()).entry(addr_key).or_default().insert(id);
    }

    fn index_remove(&self, addr_key: i64, id: i64) {
        let mut index = self.addr_index.write().unwrap_or_else(|p| p.into_inner());
        if let Some(ids) = index.get_mut(&addr_key) {
            ids.remove(&id);
            if ids.is_empty() {
                index.remove(&addr_key);
            }
        }
    }

    /// The IDs of the symbols at the address key `addr_key`, ascending.
    fn symbol_ids_at_key(&self, addr_key: i64) -> Vec<i64> {
        let index = self.addr_index.read().unwrap_or_else(|p| p.into_inner());
        index.get(&addr_key).map(|ids| ids.iter().copied().collect()).unwrap_or_default()
    }

    /// How many symbol records this manager has read from its table (test hook).
    #[cfg(test)]
    pub(crate) fn record_visits(&self) -> u64 {
        self.record_visits.load(Ordering::Relaxed)
    }

    /// Installs what dynamic symbols are decided and named from (see [`DynamicSymbolSource`]).
    /// `ProgramDB` installs one over its listing and reference stores; a dynamic symbol query
    /// then takes their read locks, so do not ask for one while holding either for writing.
    pub fn set_dynamic_symbol_source(&mut self, source: Arc<dyn DynamicSymbolSource>) {
        self.dynamic_source = Some(source);
    }

    /// Port of the private `SymbolManager.getDynamicSymbol(Address)` guarded by
    /// `refManager.hasReferencesTo(addr)`: the dynamic symbol of a referenced memory address
    /// (the caller has found no stored primary symbol there), named by
    /// `SymbolUtilities.getDynamicName(Program, Address)`.
    fn dynamic_symbol(&self, addr: &Address) -> io::Result<Option<Arc<dyn Symbol>>> {
        let Some(source) = self.dynamic_source.as_ref() else { return Ok(None) };
        if !addr.is_memory_address() || source.reference_level(addr).is_none() {
            return Ok(None);
        }
        let Some(name) = self.dynamic_name_at(addr)? else { return Ok(None) };
        let id = i64::MIN | self.addr_map.read().unwrap().get_key(addr, false);
        Ok(Some(Arc::new(DynamicSymbol::new(id, name, addr.clone()))))
    }

    /// Port of `SymbolUtilities.getDynamicName(Program, Address)`: the name the address takes
    /// when no symbol is stored there, from its code unit and the level of the references to it
    /// (`UNK_` for an address nothing references, `DAT_` when data does, `LAB_`, ...). Unlike
    /// [`dynamic_symbol`](Self::dynamic_symbol) it answers for an unreferenced address too:
    /// the decompiler names the undefined data it is handed this way. `None` for a non-memory
    /// address or when no dynamic symbol source is installed.
    pub fn dynamic_name_at(&self, addr: &Address) -> io::Result<Option<String>> {
        let Some(source) = self.dynamic_source.as_ref() else { return Ok(None) };
        if !addr.is_memory_address() {
            return Ok(None);
        }
        let level = source.reference_level(addr).unwrap_or(UNK_LEVEL as i8);
        let start = source.instruction_containing(addr);
        if start.is_none() {
            if let Some(data) = source.defined_data_containing(addr) {
                return Ok(Some(self.dynamic_data_name(addr, level, &data)?));
            }
        }
        let mut start_label = None;
        let mut is_function = false;
        if let Some(start) = start.as_ref() {
            if start != addr {
                start_label = self.stored_primary_symbol(start)?.map(|s| s.get_name().to_string());
            } else {
                is_function = source.is_function_at(start);
            }
        }
        Ok(Some(dynamic_name(addr, level, start.as_ref(), start_label.as_deref(), is_function)))
    }

    /// Port of `SymbolUtilities.getDynamicDataName` for non-composite, non-string data:
    /// `<prefix>_<address>` at the data's start, `<label>+<offset>` (or
    /// `<prefix>_<start>+<offset>`) within it, the reference level's prefix for a type without
    /// a label prefix.
    fn dynamic_data_name(&self, addr: &Address, level: i8, data: &DynamicDataLabel) -> io::Result<String> {
        let prefix = match &data.prefix {
            DataLabelPrefix::Fixed(prefix) => prefix.clone(),
            DataLabelPrefix::Pointer => Some(self.pointer_label(&data.start, data.reference_target.as_ref())?),
        };
        let diff = addr.subtract(&data.start);
        if diff == 0 {
            return Ok(match prefix {
                Some(prefix) => format!("{prefix}_{}", label_address_string(addr)),
                None => dynamic_name(addr, level, None, None, false),
            });
        }
        // generateOffcutDataName (getDefaultOffcutLabelPrefix is the label prefix)
        let offcut = format!("+{}", crate::program::model::symbol::symbol_utilities::DefaultSymbolUtilities.get_diff_string(diff));
        if let Some(symbol) = self.stored_primary_symbol(&data.start)? {
            return Ok(format!("{}{offcut}", symbol.get_name()));
        }
        Ok(match prefix {
            Some(prefix) => format!("{prefix}_{}{offcut}", label_address_string(&data.start)),
            None => format!("{}{offcut}", dynamic_name(&data.start, level, None, None, false)),
        })
    }

    /// Port of `PointerDataType.getLabelString` / `getPointerClassification`: the label prefix
    /// of a pointer at `from` whose primary reference reaches `target`.
    fn pointer_label(&self, from: &Address, target: Option<&Address>) -> io::Result<String> {
        let Some(to) = target else { return Ok(POINTER_LABEL_PREFIX.to_string()) };
        let stored = self.stored_primary_symbol(to)?;
        if let Some(symbol) = stored.as_ref() {
            if symbol.get_source() != SourceType::Default {
                return Ok(format!("{POINTER_LABEL_PREFIX}_{}", symbol.get_name()));
            }
        }
        // check for deep pointers or recursive conditions before naming a default target
        if from == to {
            return Ok(POINTER_LOOP_LABEL.to_string());
        }
        let source = self.dynamic_source.as_ref().expect("pointer labels are asked for with a dynamic source");
        let mut seen = vec![from.clone()];
        let mut next = Some(to.clone());
        let mut depth = 1;
        while let Some(to_addr) = next {
            if seen.contains(&to_addr) {
                return Ok(POINTER_LOOP_LABEL.to_string());
            }
            depth += 1;
            if depth > 2 {
                return Ok(format!("{POINTER_LABEL_PREFIX}_{POINTER_LABEL_PREFIX}"));
            }
            next = source.defined_data_containing(&to_addr).and_then(|d| d.reference_target);
            seen.push(to_addr);
        }
        let name = match stored {
            // `Symbol.getName()` of a DEFAULT function symbol is its function's name
            Some(symbol) if symbol.get_symbol_type() == SymbolType::Function && symbol.get_source() == SourceType::Default => {
                source.function_name_at(to, self).unwrap_or_else(|| symbol.get_name().to_string())
            }
            Some(symbol) => symbol.get_name().to_string(),
            None => match self.dynamic_symbol(to)? {
                Some(symbol) => symbol.get_name().to_string(),
                None => return Ok(POINTER_LABEL_PREFIX.to_string()),
            },
        };
        // SymbolUtilities.getCleanSymbolName: drop a trailing `_<address>`
        let suffix = format!("_{}", label_address_string(to));
        let name = name.strip_suffix(&suffix).filter(|base| !base.is_empty()).unwrap_or(&name);
        Ok(format!("{POINTER_LABEL_PREFIX}_{}", name.replace(crate::program::model::symbol::DELIMITER, "_")))
    }

    /// Whether a stored (non-dynamic) symbol exists at `addr`: `SymbolManager`'s
    /// `adapter.hasSymbol(addr)`, answered from the address index.
    pub fn has_stored_symbol(&self, addr: &Address) -> bool {
        !self.symbol_ids_at(addr).is_empty()
    }

    /// The IDs of the symbols stored at `addr`. An address key keeps 48 bits of offset, so an
    /// offset beyond that (a pointer read out of the bytes of a `double`, say) has no key and
    /// no symbol; masking it would alias it onto a low address, `0x3fd0000000000000` onto `0`.
    fn symbol_ids_at(&self, addr: &Address) -> Vec<i64> {
        if !addr.is_special_address() && (addr.offset() as u64) >> 48 != 0 {
            return Vec::new();
        }
        let addr_key = self.addr_map.read().unwrap().get_key(addr, false);
        self.symbol_ids_at_key(addr_key)
    }

    /// The stored (non-dynamic) primary symbol at the memory address `addr`. Unlike
    /// [`SymbolTable::get_primary_symbol`] it never consults the dynamic symbol source, so it
    /// takes no program locks beyond the symbol table's own.
    pub fn stored_primary_symbol(&self, addr: &Address) -> io::Result<Option<Arc<dyn Symbol>>> {
        for rec in self.records_at(addr)? {
            if rec.get_long(Self::SYMBOL_PRIMARY_COL).unwrap_or(0) != 0 {
                return Ok(Some(self.record_to_symbol(rec)?));
            }
        }
        Ok(None)
    }

    pub fn create_symbol_record(
        &self,
        name: &str,
        namespace_id: i64,
        address: &Address,
        symbol_type: SymbolType,
        is_primary: bool,
        source: SourceType,
    ) -> io::Result<DBRecord> {
        let handle = self.db_handle.read().unwrap();
        let table = handle
            .get_table(Self::SYMBOL_TABLE_NAME)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Symbol table not found"))?;

        let mut table_lock = table.write().unwrap();
        let mut next_id = table_lock.get_next_key();
        while next_id <= 0 {
            // Skip 0, reserved for global namespace. Allocate past it rather than substituting 1,
            // which the table has not handed out yet and would give to the next record too.
            next_id = table_lock.get_next_key();
        }

        let address_key = self.addr_map.read().unwrap().get_key(address, true);

        let mut rec = DBRecord::new(table_lock.get_schema(), Field::Long(Some(next_id)));
        rec.set_string(Self::SYMBOL_NAME_COL, Some(name.to_string()));
        rec.set_long(Self::SYMBOL_ADDR_COL, address_key);
        rec.set_long(Self::SYMBOL_PARENT_ID_COL, namespace_id);
        rec.set_byte(Self::SYMBOL_TYPE_COL, symbol_type.get_id() as i8);
        rec.set_byte(
            Self::SYMBOL_FLAGS_COL,
            Self::get_source_type_flags_bits(source) as i8,
        );

        if let Some(hash) = Self::compute_locator_hash(name, namespace_id, address_key) {
            rec.set_long(Self::SYMBOL_HASH_COL, hash);
        }

        if is_primary {
            rec.set_long(Self::SYMBOL_PRIMARY_COL, address_key);
        }

        table_lock.put_record(rec.clone())?;
        self.index_insert(address_key, next_id);

        Ok(rec)
    }

    pub fn record_to_symbol(&self, rec: DBRecord) -> io::Result<Arc<dyn Symbol>> {
        let id = rec.get_key().get_long_value();
        let name = rec
            .get_string(Self::SYMBOL_NAME_COL)
            .unwrap_or("")
            .to_string();
        let addr_key = rec.get_long(Self::SYMBOL_ADDR_COL).unwrap();
        let parent_id = rec.get_long(Self::SYMBOL_PARENT_ID_COL).unwrap();
        let type_id = rec.get_byte(Self::SYMBOL_TYPE_COL).unwrap() as i32;
        let flags = rec.get_byte(Self::SYMBOL_FLAGS_COL).unwrap() as u8;
        let primary_key = rec.get_long(Self::SYMBOL_PRIMARY_COL).unwrap_or(0);

        let symbol_type = SymbolType::get_symbol_type(type_id).unwrap_or(SymbolType::Label);
        let source = Self::get_source_type_from_flags(flags);
        let is_primary = primary_key != 0;

        let address = self.addr_map.read().unwrap().decode_address(addr_key);
        // FunctionSymbol.doGetName: a DEFAULT-source function is named from its address (its
        // record stores no name); a default thunk's name follows its target and is computed by
        // the function store.
        let name = if symbol_type == SymbolType::Function && source == SourceType::Default {
            Self::default_function_name(&address)
        } else {
            name
        };

        let mut symbol = SymbolDB::new(id, name, address, symbol_type, parent_id, is_primary, source);
        symbol.pinned = flags & Self::SYMBOL_PINNED_FLAG != 0;
        Ok(Arc::new(symbol))
    }

    /// Every symbol record, in table (ID) order.
    fn all_records(&self) -> io::Result<Vec<DBRecord>> {
        let handle = self.db_handle.read().unwrap();
        let mut records = Vec::new();
        if let Some(table) = handle.get_table(Self::SYMBOL_TABLE_NAME) {
            let table_lock = table.read().unwrap();
            let mut it = table_lock.get_record_iterator()?;
            while let Some(rec) = it.next()? {
                records.push(rec);
            }
        }
        self.record_visits.fetch_add(records.len() as u64, Ordering::Relaxed);
        Ok(records)
    }

    /// The records at `addr`, in table (ID) order: the address index's IDs, each read by key
    /// (Java's `adapter.getSymbolIDs(addr)` then `getSymbol(id)`).
    fn records_at(&self, addr: &Address) -> io::Result<Vec<DBRecord>> {
        let ids = self.symbol_ids_at(addr);
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let handle = self.db_handle.read().unwrap();
        let Some(table) = handle.get_table(Self::SYMBOL_TABLE_NAME) else { return Ok(Vec::new()) };
        let table_lock = table.read().unwrap();
        let mut records = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(rec) = table_lock.get_record(&Field::Long(Some(id)))? {
                records.push(rec);
            }
        }
        self.record_visits.fetch_add(records.len() as u64, Ordering::Relaxed);
        Ok(records)
    }

    /// Writes `rec` over the record of its key, moving it in the address index when its
    /// address changed.
    fn put_record(&self, rec: DBRecord) -> io::Result<()> {
        let handle = self.db_handle.read().unwrap();
        let table = handle
            .get_table(Self::SYMBOL_TABLE_NAME)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Symbol table not found"))?;
        let mut table_lock = table.write().unwrap();
        let id = rec.get_key().get_long_value();
        let old_key = table_lock.get_record(rec.get_key())?.and_then(|old| old.get_long(Self::SYMBOL_ADDR_COL));
        let new_key = rec.get_long(Self::SYMBOL_ADDR_COL);
        table_lock.put_record(rec)?;
        if old_key != new_key {
            if let Some(old_key) = old_key {
                self.index_remove(old_key, id);
            }
            if let Some(new_key) = new_key {
                self.index_insert(new_key, id);
            }
        }
        Ok(())
    }

    /// Deletes the record of the symbol `id` and its address index entry; false when there is
    /// no such record (Java's `adapter.removeSymbol(id)`).
    fn delete_record(&self, id: i64) -> io::Result<bool> {
        let handle = self.db_handle.read().unwrap();
        let Some(table) = handle.get_table(Self::SYMBOL_TABLE_NAME) else { return Ok(false) };
        let mut table_lock = table.write().unwrap();
        let key = Field::Long(Some(id));
        let Some(old) = table_lock.get_record(&key)? else { return Ok(false) };
        table_lock.delete_record(&key)?;
        if let Some(addr_key) = old.get_long(Self::SYMBOL_ADDR_COL) {
            self.index_remove(addr_key, id);
        }
        Ok(true)
    }

    /// Every symbol, ordered by address (ties in ID order) as Java's `getSymbolsByAddress`
    /// index orders them.
    fn symbols_by_address(&self) -> io::Result<Vec<Arc<dyn Symbol>>> {
        let mut symbols = self
            .all_records()?
            .into_iter()
            .map(|rec| self.record_to_symbol(rec))
            .collect::<io::Result<Vec<_>>>()?;
        symbols.sort_by(|a, b| a.get_address().cmp(&b.get_address()));
        Ok(symbols)
    }

    /// The namespace whose symbol has `id` (Java's `Symbol.getObject()` of a namespace symbol),
    /// with its parent chain up to the global namespace; `None` when there is no such symbol or
    /// it is not a namespace, class or library.
    pub fn get_namespace_by_id(&self, id: i64) -> io::Result<Option<Arc<dyn Namespace>>> {
        if id == GLOBAL_NAMESPACE_ID {
            return Ok(Some(global_namespace()));
        }
        let Some(symbol) = SymbolTable::get_symbol(self, id)? else { return Ok(None) };
        if !matches!(symbol.get_symbol_type(), SymbolType::Namespace | SymbolType::Class | SymbolType::Library) {
            return Ok(None);
        }
        let Some(parent) = self.get_namespace_by_id(symbol.get_parent_id())? else { return Ok(None) };
        Ok(Some(Arc::new(SymbolNamespace::new(symbol, parent))))
    }

    /// The namespace of the library symbol named `name` (a child of the global namespace),
    /// made when the program has none: `SymbolManager.createExternalLibrary`'s library symbol,
    /// which is the root of the namespaces of that library's external locations.
    pub fn get_or_create_library_namespace(
        &self,
        name: &str,
        source: SourceType,
    ) -> io::Result<Option<Arc<dyn Namespace>>> {
        for rec in self.records_named_in(GLOBAL_NAMESPACE_ID, name)? {
            let type_id = rec.get_byte(Self::SYMBOL_TYPE_COL).unwrap_or(0) as i32;
            if SymbolType::get_symbol_type(type_id) == Some(SymbolType::Library) {
                return self.get_namespace_by_id(rec.get_key().get_long_value());
            }
        }
        let rec = self.create_symbol_record(
            name,
            GLOBAL_NAMESPACE_ID,
            &SpecialAddress::no_address(),
            SymbolType::Library,
            true,
            source,
        )?;
        self.get_namespace_by_id(rec.get_key().get_long_value())
    }

    /// The symbol records named `name` directly inside the namespace `namespace_id`.
    fn records_named_in(&self, namespace_id: i64, name: &str) -> io::Result<Vec<DBRecord>> {
        Ok(self
            .all_records()?
            .into_iter()
            .filter(|rec| {
                rec.get_long(Self::SYMBOL_PARENT_ID_COL) == Some(namespace_id)
                    && rec.get_string(Self::SYMBOL_NAME_COL) == Some(name)
            })
            .collect())
    }

    /// Mirrors `SymbolManager.createLabel(Address, String, Namespace, SourceType)` for a
    /// resolved namespace ID: an existing symbol with the same name and namespace at `addr` is
    /// returned as is; otherwise the new label is primary only when no primary symbol is at
    /// `addr` yet.
    fn create_label_with_namespace_id(
        &mut self,
        addr: &Address,
        name: &str,
        namespace_id: i64,
        source: SourceType,
    ) -> io::Result<Arc<dyn Symbol>> {
        if !addr.is_memory_address() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid memory address: {addr}"),
            ));
        }
        let mut make_primary = true;
        for rec in self.records_at(addr)? {
            if rec.get_string(Self::SYMBOL_NAME_COL) == Some(name)
                && rec.get_long(Self::SYMBOL_PARENT_ID_COL) == Some(namespace_id)
            {
                return self.record_to_symbol(rec);
            }
            if rec.get_long(Self::SYMBOL_PRIMARY_COL).unwrap_or(0) != 0 {
                make_primary = false;
            }
        }
        // If there is a default named function, rename it to the new symbol name
        if let Some(function_symbol) = self.try_updating_default_function(addr, name, namespace_id, source)? {
            return Ok(function_symbol);
        }
        let rec = self.create_symbol_record(name, namespace_id, addr, SymbolType::Label, make_primary, source)?;
        self.record_to_symbol(rec)
    }

    /// Mirrors `SymbolManager.tryUpdatingDefaultFunction(Address, String, Namespace,
    /// SourceType)`: when the function at `addr` has a DEFAULT-source symbol (`FUN_<addr>`), the
    /// new label's name and source become the function's, and that function symbol is returned.
    ///
    /// Unless the label's namespace is a function's (or inside one), the function also moves
    /// into the label's namespace (`setNameAndNamespace`): a switch's `caseD_<n>` label in its
    /// `switchD_<addr>` namespace names the function at that address `switchD_<addr>::caseD_<n>`.
    fn try_updating_default_function(
        &mut self,
        addr: &Address,
        name: &str,
        namespace_id: i64,
        source: SourceType,
    ) -> io::Result<Option<Arc<dyn Symbol>>> {
        if self.is_in_function_namespace(namespace_id)? {
            return Ok(None);
        }
        let default_function = self.records_at(addr)?.into_iter().find(|rec| {
            SymbolType::get_symbol_type(rec.get_byte(Self::SYMBOL_TYPE_COL).unwrap_or(0) as i32) == Some(SymbolType::Function)
                && Self::get_source_type_from_flags(rec.get_byte(Self::SYMBOL_FLAGS_COL).unwrap_or(0) as u8)
                    == SourceType::Default
        });
        let Some(record) = default_function else { return Ok(None) };
        let id = record.get_key().get_long_value();
        self.set_symbol_name_and_namespace(id, name, Some(namespace_id), source)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        self.get_symbol(id)
    }

    /// `SymbolManager.isInFunctionNamespace`: whether `namespace_id` is a function's namespace
    /// (a function symbol's id) or inside one.
    fn is_in_function_namespace(&self, namespace_id: i64) -> io::Result<bool> {
        let mut id = namespace_id;
        while id != GLOBAL_NAMESPACE_ID {
            let Some(symbol) = self.get_symbol(id)? else { return Ok(false) };
            if symbol.get_symbol_type() == SymbolType::Function {
                return Ok(true);
            }
            id = symbol.get_parent_id();
        }
        Ok(false)
    }

    /// Computes the java `String.hashCode()` equivalent for a string.
    fn java_string_hash(s: &str) -> i32 {
        let mut hash = 0i32;
        for c in s.encode_utf16() {
            hash = hash.wrapping_mul(31).wrapping_add(c as i32);
        }
        hash
    }

    /// Computes Java's `Objects.hash(name, namespaceID)` and combines it with address key.
    pub fn compute_locator_hash(name: &str, namespace_id: i64, address_key: i64) -> Option<i64> {
        if name.is_empty() {
            return None;
        }

        let name_hash = Self::java_string_hash(name);
        let namespace_hash = (namespace_id ^ (namespace_id.wrapping_shr(32))) as i32;

        let mut hash = 1i32;
        hash = hash.wrapping_mul(31).wrapping_add(name_hash);
        hash = hash.wrapping_mul(31).wrapping_add(namespace_hash);

        let combined_hash = ((hash as i64) << 32) | (address_key & 0xFFFFFFFF);
        Some(combined_hash)
    }

    pub fn get_source_type_flags_bits(source: SourceType) -> u8 {
        let storage_id = source.storage_id() as u8;
        let mut flags = 0u8;
        flags |= storage_id & 0x3; // lower 2 bits
        flags |= (storage_id & 0x4) << 1; // 3rd bit moves to bit 3
        flags
    }

    pub fn get_source_type_from_flags(flags: u8) -> SourceType {
        let mut storage_id = flags & 0x3;
        storage_id |= (flags & 0x8) >> 1;
        SourceType::from_storage_id(storage_id as i32).unwrap_or(SourceType::Default)
    }

    /// Mirrors `SymbolDB.setNameAndNamespace(String, Namespace, SourceType)` (`doSetNameAndNamespace`)
    /// for labels and function symbols in memory: [`set_symbol_name`](SymbolTable::set_symbol_name),
    /// and the symbol moves to the namespace `new_namespace_id` names when it is given and
    /// differs from the parent now (the locator hash and the duplicate check use the new parent).
    ///
    /// Not ported: the circular-dependency check (a label or function symbol is never the
    /// parent of the namespace it moves to), `checkEditOK`, external symbols, events and label
    /// history.
    pub fn set_symbol_name_and_namespace(
        &mut self,
        symbol_id: i64,
        new_name: &str,
        new_namespace_id: Option<i64>,
        source: SourceType,
    ) -> Result<(), SetSymbolNameError> {
        struct Utils;
        impl SymbolUtilities for Utils {}
        let invalid = |msg: String| SetSymbolNameError::InvalidInput(InvalidInputException::with_message(msg));
        let record = {
            let handle = self.db_handle.read().unwrap();
            let table = handle.get_table(Self::SYMBOL_TABLE_NAME).ok_or_else(|| invalid("Symbol table not found".into()))?;
            let record = table.read().unwrap().get_record(&Field::Long(Some(symbol_id)));
            record.map_err(|e| invalid(e.to_string()))?
        };
        let Some(mut rec) = record else {
            return Err(invalid(format!("Symbol {symbol_id} has been deleted")));
        };
        let type_id = rec.get_byte(Self::SYMBOL_TYPE_COL).unwrap_or(0) as i32;
        let symbol_type = SymbolType::get_symbol_type(type_id).unwrap_or(SymbolType::Label);
        let old_name = rec.get_string(Self::SYMBOL_NAME_COL).unwrap_or("").to_string();
        let addr_key = rec.get_long(Self::SYMBOL_ADDR_COL).unwrap_or(0);
        let address = self.addr_map.read().unwrap().decode_address(addr_key);
        let is_function = symbol_type == SymbolType::Function;
        if !(symbol_type == SymbolType::Label || is_function) || !address.is_memory_address() {
            return Err(invalid(format!("Renaming {symbol_type:?} symbol {old_name} is not supported")));
        }
        let old_source = Self::get_source_type_from_flags(rec.get_byte(Self::SYMBOL_FLAGS_COL).unwrap_or(0) as u8);
        let default_function_name = Self::default_function_name(&address);
        // the name the symbol shows now: a DEFAULT function's record holds none
        let shown_name = if is_function && old_source == SourceType::Default {
            default_function_name.clone()
        } else {
            old_name.clone()
        };
        let source = if is_function {
            // FunctionSymbol.validateNameSource: an empty name or the default name is DEFAULT
            if new_name.is_empty() || new_name == default_function_name {
                SourceType::Default
            } else {
                source
            }
        } else if source == SourceType::Default {
            // CodeSymbol.validateNameSource
            SourceType::Analysis
        } else {
            source
        };
        if !symbol_type.is_valid_source_type(source, &address) {
            return Err(invalid(format!(
                "Can't set source to {source:?} for symbol '{new_name}' since it is a {symbol_type:?} symbol type."
            )));
        }
        let default_function = is_function && source == SourceType::Default;
        // a DEFAULT function keeps no stored name
        let new_name = if default_function { "" } else { new_name };
        if !default_function {
            Utils.validate_name(Some(new_name)).map_err(SetSymbolNameError::InvalidInput)?;
        }
        let new_shown = if default_function { default_function_name } else { new_name.to_string() };
        let old_parent_id = rec.get_long(Self::SYMBOL_PARENT_ID_COL).unwrap_or(0);
        let parent_id = new_namespace_id.unwrap_or(old_parent_id);
        if shown_name == new_shown && parent_id == old_parent_id {
            return Ok(());
        }
        let records = self.records_at(&address).map_err(|e| invalid(e.to_string()))?;
        if !default_function && records.iter().any(|other| {
            other.get_string(Self::SYMBOL_NAME_COL) == Some(new_name)
                && other.get_long(Self::SYMBOL_PARENT_ID_COL) == Some(parent_id)
        }) {
            return Err(SetSymbolNameError::Duplicate(DuplicateNameException(format!(
                "A symbol named {new_name} already exists at this address!"
            ))));
        }
        // labels allow duplicates: no namespace-wide check
        rec.set_string(Self::SYMBOL_NAME_COL, Some(new_name.to_string()));
        rec.set_long(Self::SYMBOL_PARENT_ID_COL, parent_id);
        let mut flags = rec.get_byte(Self::SYMBOL_FLAGS_COL).unwrap_or(0) as u8;
        flags &= !Self::SYMBOL_SOURCE_MASK;
        flags |= Self::get_source_type_flags_bits(source);
        rec.set_byte(Self::SYMBOL_FLAGS_COL, flags as i8);
        if let Some(hash) = Self::compute_locator_hash(new_name, parent_id, addr_key) {
            rec.set_long(Self::SYMBOL_HASH_COL, hash);
        }
        self.put_record(rec).map_err(|e| invalid(e.to_string()))
    }

    /// The symbols named exactly `name` in the global namespace whose type satisfies `keep`.
    fn global_symbols_named(&self, name: &str, keep: impl Fn(SymbolType) -> bool) -> io::Result<Vec<Arc<dyn Symbol>>> {
        let mut found = Vec::new();
        for rec in self.all_records()? {
            if rec.get_string(Self::SYMBOL_NAME_COL) != Some(name)
                || rec.get_long(Self::SYMBOL_PARENT_ID_COL) != Some(GLOBAL_NAMESPACE_ID)
            {
                continue;
            }
            let symbol = self.record_to_symbol(rec)?;
            if keep(symbol.get_symbol_type()) {
                found.push(symbol);
            }
        }
        Ok(found)
    }
}

/// Function symbols: what `FunctionManagerDB` asks of `SymbolManager`.
impl SymbolManagerDB {
    /// `SymbolUtilities.getDefaultFunctionName(Address)`: `FUN_` and the address as dynamic
    /// labels show it (`FUN_00101234`).
    pub fn default_function_name(addr: &Address) -> String {
        format!("{DEFAULT_FUNCTION_PREFIX}{}", label_address_string(addr))
    }

    /// `Symbol.delete()` of a stored label or function symbol: [`remove_record_and_repromote`]
    /// (the last remaining symbol at the address takes over as primary when the deleted one was).
    /// False when the symbol is dynamic or already gone.
    pub fn delete_symbol(&mut self, symbol_id: i64) -> bool {
        self.remove_record_and_repromote(symbol_id)
    }

    /// `NamespaceUtils.convertNamespaceToClass(Namespace)` for the namespace symbol `namespace_id`:
    /// the symbol becomes a class symbol (`SymbolManager.convertNamespaceToClass`), keeping its
    /// name, parent and the symbols inside it. Already a class: unchanged (`Ok(true)`). `Ok(false)`
    /// for anything that is not a namespace symbol.
    ///
    /// # Errors
    /// The symbol table could not be read or written.
    pub fn convert_namespace_to_class(&mut self, namespace_id: i64) -> io::Result<bool> {
        if namespace_id == GLOBAL_NAMESPACE_ID {
            return Ok(false);
        }
        let record = {
            let handle = self.db_handle.read().unwrap();
            let Some(table) = handle.get_table(Self::SYMBOL_TABLE_NAME) else { return Ok(false) };
            let record = table.read().unwrap().get_record(&Field::Long(Some(namespace_id)))?;
            record
        };
        let Some(mut rec) = record else { return Ok(false) };
        match SymbolType::get_symbol_type(rec.get_byte(Self::SYMBOL_TYPE_COL).unwrap_or(0) as i32) {
            Some(SymbolType::Class) => Ok(true),
            Some(SymbolType::Namespace) => {
                rec.set_byte(Self::SYMBOL_TYPE_COL, SymbolType::Class.get_id() as i8);
                self.put_record(rec)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// `NamespaceUtils.getFirstNonFunctionNamespace(parent, name, program)`: the first namespace,
    /// class or library symbol named `name` directly inside the namespace `parent_id`, as a
    /// namespace. A function of that name does not count.
    ///
    /// # Errors
    /// The symbol table could not be read.
    pub fn get_first_non_function_namespace(&self, parent_id: i64, name: &str) -> io::Result<Option<Arc<dyn Namespace>>> {
        for rec in self.records_named_in(parent_id, name)? {
            let type_id = rec.get_byte(Self::SYMBOL_TYPE_COL).unwrap_or(0) as i32;
            if matches!(
                SymbolType::get_symbol_type(type_id),
                Some(SymbolType::Namespace | SymbolType::Class | SymbolType::Library)
            ) {
                return self.get_namespace_by_id(rec.get_key().get_long_value());
            }
        }
        Ok(None)
    }

    /// `SymbolTable.createClass(parent, name, source)` (`createNameSpace` when `symbol_type` is
    /// [`SymbolType::Namespace`]): a new class (namespace) symbol named `name` inside `parent`.
    ///
    /// # Errors
    /// `InvalidInput` for an invalid or empty name or a parent that is not a namespace; `Duplicate`
    /// when a class or namespace of that name is already in `parent`.
    pub fn create_namespace_symbol(
        &mut self,
        parent: &dyn Namespace,
        name: &str,
        symbol_type: SymbolType,
        source: SourceType,
    ) -> Result<Arc<dyn Namespace>, GetOrCreateNamespaceError> {
        struct Utils;
        impl SymbolUtilities for Utils {}
        let io_error = |e: io::Error| InvalidInputException::with_message(e.to_string());
        let parent_id = parent.get_id();
        if self.get_namespace_by_id(parent_id).map_err(io_error)?.is_none() {
            return Err(InvalidInputException::with_message("Namespace is not a valid parent namespace").into());
        }
        if name.is_empty() {
            return Err(InvalidInputException::with_message("Namespace name must not be empty").into());
        }
        Utils.validate_name(Some(name))?;
        if self.get_first_non_function_namespace(parent_id, name).map_err(io_error)?.is_some() {
            return Err(DuplicateNameException::with_message(format!(
                "A namespace named {name} already exists in {}",
                parent.get_name()
            ))
            .into());
        }
        let rec = self
            .create_symbol_record(name, parent_id, &SpecialAddress::no_address(), symbol_type, true, source)
            .map_err(io_error)?;
        match self.get_namespace_by_id(rec.get_key().get_long_value()).map_err(io_error)? {
            Some(namespace) => Ok(namespace),
            None => Err(InvalidInputException::with_message("The new namespace could not be read back").into()),
        }
    }

    /// `doRemoveSymbol`'s record removal for a stored symbol: the record goes, and when it
    /// was primary and the first remaining symbol at its memory address is not DEFAULT, the last
    /// remaining one becomes primary. False when the symbol is dynamic or already gone.
    fn remove_record_and_repromote(&mut self, symbol_id: i64) -> bool {
        if symbol_id < 0 {
            return false;
        }
        let Ok(Some(removed)) = self.get_symbol(symbol_id) else { return false };
        if !matches!(self.delete_record(symbol_id), Ok(true)) {
            return false;
        }
        let address = removed.get_address();
        if removed.is_primary() && address.is_memory_address() {
            if let Ok(remaining) = self.get_symbols(&address) {
                if let (Some(first), Some(last)) = (remaining.first(), remaining.last()) {
                    if first.get_source() != SourceType::Default {
                        let _ = self.set_primary_symbol(last.get_id());
                    }
                }
            }
        }
        true
    }

    /// Port of `SymbolManager.createMemoryFunctionSymbol(Address, String, Namespace,
    /// SourceType)` for the global namespace.
    ///
    /// A DEFAULT source keeps no name (the symbol reads `FUN_<addr>`, see
    /// [`SymbolManagerDB::default_function_name`]). A function symbol already at `addr` with
    /// this name is returned as is. Another function there is an error ("Function already exists
    /// at"). Otherwise the symbol to promote is chosen as `findSymbolToPromote` does -- a DEFAULT
    /// function takes over the primary symbol at the address, a named one the label of the same
    /// name -- and the function symbol assumes its name and source (and pinning); every other
    /// symbol at the address stops being primary and the new function symbol is the primary.
    ///
    /// # Errors
    /// `InvalidInputException` for a non-memory address, an invalid name ("Symbol name ..."), or
    /// a function already at `addr`.
    ///
    /// Not ported: the symbol-added event.
    pub fn create_memory_function_symbol(
        &mut self,
        addr: &Address,
        name: &str,
        source: SourceType,
    ) -> Result<Arc<dyn Symbol>, InvalidInputException> {
        self.create_memory_function_symbol_in(addr, name, GLOBAL_NAMESPACE_ID, source)
    }

    /// [`create_memory_function_symbol`](Self::create_memory_function_symbol) in the namespace `namespace_id` (Java's
    /// `namespace` argument): the symbol that is already there with that name in that namespace is the one reused or
    /// promoted, and the function symbol is created inside it.
    pub fn create_memory_function_symbol_in(
        &mut self,
        addr: &Address,
        name: &str,
        namespace_id: i64,
        source: SourceType,
    ) -> Result<Arc<dyn Symbol>, InvalidInputException> {
        struct Utils;
        impl SymbolUtilities for Utils {}
        let io_err = |e: io::Error| InvalidInputException::with_message(e.to_string());
        if !addr.is_memory_address() {
            return Err(InvalidInputException::with_message("memory address required"));
        }
        let name = if source == SourceType::Default {
            ""
        } else {
            Utils.validate_name(Some(name))?;
            name
        };

        let at_addr = self.get_symbols(addr).map_err(io_err)?;
        let matching = at_addr.iter().find(|s| {
            s.get_parent_id() == namespace_id
                && if source == SourceType::Default {
                    s.get_symbol_type() == SymbolType::Function && s.get_source() == SourceType::Default
                } else {
                    s.get_name() == name
                }
        });
        if let Some(existing) = matching {
            if existing.get_symbol_type() == SymbolType::Function {
                return Ok(existing.clone());
            }
        }
        let primary = at_addr.iter().find(|s| s.is_primary());
        if primary.is_some_and(|p| p.get_symbol_type() == SymbolType::Function) {
            return Err(InvalidInputException::with_message(format!("Function already exists at: {addr}")));
        }

        // findSymbolToPromote
        let promoted = if source == SourceType::Default { primary } else { matching };
        let (name, namespace_id, source, pinned) = match promoted {
            Some(p) => (
                if p.get_source() == SourceType::Default { String::new() } else { p.get_name().to_string() },
                p.get_parent_id(),
                p.get_source(),
                p.is_pinned(),
            ),
            None => (name.to_string(), namespace_id, source, false),
        };

        // cleanUpSymbols: the promoted symbol goes; no other symbol at the address stays primary
        if let Some(p) = promoted {
            self.delete_record(p.get_id()).map_err(io_err)?;
        }
        for mut rec in self.records_at(addr).map_err(io_err)? {
            if rec.get_long(Self::SYMBOL_PRIMARY_COL).unwrap_or(0) != 0 {
                rec.set_long(Self::SYMBOL_PRIMARY_COL, 0);
                self.put_record(rec).map_err(io_err)?;
            }
        }

        let rec = self
            .create_symbol_record(&name, namespace_id, addr, SymbolType::Function, true, source)
            .map_err(io_err)?;
        let symbol = self.record_to_symbol(rec).map_err(io_err)?;
        if pinned {
            self.set_symbol_pinned(symbol.get_id(), true).map_err(io_err)?;
        }
        self.get_symbol(symbol.get_id()).map_err(io_err)?.ok_or_else(|| {
            InvalidInputException::with_message(format!("Function symbol {} was not stored", symbol.get_id()))
        })
    }

    /// The symbol half of `FunctionSymbol.delete()` (after `doRemoveFunction`): the function
    /// symbol's record is removed -- the first non-DEFAULT symbol left at the address becoming
    /// primary as for any primary symbol -- and a function that was not DEFAULT keeps its name:
    /// a label with the function's name, namespace and source is created there, made primary and
    /// pinned if the function was. A DEFAULT function leaves no symbol behind. False when
    /// `symbol_id` is not a stored function symbol.
    ///
    /// Not ported: child symbols (`removeChildren`), external functions, the removal events.
    pub fn delete_function_symbol(&mut self, symbol_id: i64) -> io::Result<bool> {
        let Some(symbol) = self.get_symbol(symbol_id)? else { return Ok(false) };
        if symbol.get_symbol_type() != SymbolType::Function {
            return Ok(false);
        }
        let (address, name, namespace_id) = (symbol.get_address(), symbol.get_name().to_string(), symbol.get_parent_id());
        let (source, pinned) = (symbol.get_source(), symbol.is_pinned());
        if !self.remove_record_and_repromote(symbol_id) {
            return Ok(false);
        }
        if source != SourceType::Default {
            let label = self.create_label_with_namespace_id(&address, &name, namespace_id, source)?;
            self.set_primary_symbol(label.get_id())?;
            if pinned {
                self.set_symbol_pinned(label.get_id(), true)?;
            }
        }
        Ok(true)
    }
}

impl SymbolTable for SymbolManagerDB {
    /// Mirrors `SymbolManager.createLabel(Address, String, SourceType)` -- see
    /// [`create_label_in_namespace`](SymbolTable::create_label_in_namespace) for the primary and
    /// duplicate rules.
    fn create_label(
        &mut self,
        addr: &Address,
        name: &str,
        source: SourceType,
    ) -> io::Result<Arc<dyn Symbol>> {
        let namespace_id = self.namespace_mgr.read().unwrap().get_namespace_id(addr)?;
        self.create_label_with_namespace_id(addr, name, namespace_id, source)
    }

    /// Mirrors `SymbolManager.createLabel(Address, String, Namespace, SourceType)`: returns the
    /// existing symbol of that name and namespace at `addr` if there is one, else creates a label
    /// that is primary exactly when `addr` has no primary symbol yet.
    fn create_label_in_namespace(
        &mut self,
        addr: &Address,
        name: &str,
        namespace: Arc<dyn Namespace>,
        source: SourceType,
    ) -> io::Result<Arc<dyn Symbol>> {
        self.create_label_with_namespace_id(addr, name, namespace.get_id(), source)
    }

    /// Mirrors `SymbolManager.getOrCreateNameSpace(Namespace, String, SourceType)`: the namespace
    /// or class named `name` inside `parent` if there is one; otherwise a new namespace symbol
    /// (which has no memory address: it is stored at the no-address key), unless some other
    /// symbol of that name is already in `parent`.
    fn get_or_create_name_space(
        &mut self,
        parent: Arc<dyn Namespace>,
        name: &str,
        source: SourceType,
    ) -> Result<Arc<dyn Namespace>, GetOrCreateNamespaceError> {
        let io_error = |e: io::Error| InvalidInputException::with_message(e.to_string());
        let parent_id = parent.get_id();
        if self.get_namespace_by_id(parent_id).map_err(io_error)?.is_none() {
            return Err(InvalidInputException::with_message("Namespace is not a valid parent namespace").into());
        }
        let existing = self.records_named_in(parent_id, name).map_err(io_error)?;
        for rec in &existing {
            let type_id = rec.get_byte(Self::SYMBOL_TYPE_COL).unwrap_or(0) as i32;
            if matches!(SymbolType::get_symbol_type(type_id), Some(SymbolType::Namespace | SymbolType::Class)) {
                let id = rec.get_key().get_long_value();
                if let Some(namespace) = self.get_namespace_by_id(id).map_err(io_error)? {
                    return Ok(namespace);
                }
            }
        }
        if !existing.is_empty() {
            return Err(DuplicateNameException::with_message(format!(
                "A symbol named {name} already exists in {}",
                parent.get_name()
            ))
            .into());
        }
        if name.is_empty() {
            return Err(InvalidInputException::with_message("Namespace name must not be empty").into());
        }
        let rec = self
            .create_symbol_record(name, parent_id, &SpecialAddress::no_address(), SymbolType::Namespace, true, source)
            .map_err(io_error)?;
        let id = rec.get_key().get_long_value();
        match self.get_namespace_by_id(id).map_err(io_error)? {
            Some(namespace) => Ok(namespace),
            None => Err(InvalidInputException::with_message("The new namespace could not be read back").into()),
        }
    }

    /// Mirrors `SymbolManager.getAllSymbols(boolean)`. This symbol manager creates no dynamic
    /// symbols, so `include_dynamic_symbols` changes nothing.
    fn get_all_symbols(&self, include_dynamic_symbols: bool) -> Box<dyn SymbolIterator> {
        let _ = include_dynamic_symbols;
        Box::new(SymbolIteratorAdapter::new(self.symbols_by_address().unwrap_or_default()))
    }

    /// Mirrors `SymbolManager.getSymbolIterator(Address, boolean)`: the symbols at and after
    /// (`forward`) or at and before `start_addr`, in address order.
    fn get_symbol_iterator_from(&self, start_addr: &Address, forward: bool) -> Box<dyn SymbolIterator> {
        let mut symbols = self.symbols_by_address().unwrap_or_default();
        if forward {
            symbols.retain(|s| s.get_address() >= *start_addr);
        } else {
            symbols.retain(|s| s.get_address() <= *start_addr);
            symbols.reverse();
        }
        Box::new(SymbolIteratorAdapter::new(symbols))
    }

    /// Mirrors `SymbolManager.getSymbolIterator(String, boolean)`: the symbols whose whole name
    /// matches `search_str` as a `UserSearchUtils.createSearchPattern` glob (`*`, `?`).
    fn get_symbol_iterator(&self, search_str: &str, case_sensitive: bool) -> Box<dyn SymbolIterator> {
        // Java's `Matcher.matches()`: the whole name must match the glob's regex
        let regex = format!("^(?:{})$", UserSearchUtils::create_pattern_string(search_str, true));
        let Ok(pattern) = regex::RegexBuilder::new(&regex).case_insensitive(!case_sensitive).build() else {
            return Box::new(SymbolIteratorAdapter::new(Vec::new()));
        };
        let matches = |name: &str| pattern.is_match(name);
        let symbols = self
            .all_records()
            .unwrap_or_default()
            .into_iter()
            .filter(|rec| matches(rec.get_string(Self::SYMBOL_NAME_COL).unwrap_or("")))
            .filter_map(|rec| self.record_to_symbol(rec).ok())
            .collect();
        Box::new(SymbolIteratorAdapter::new(symbols))
    }

    /// Mirrors `SymbolManager.getGlobalSymbols(String)`: the symbols named `name` (exactly, not as
    /// a glob) in the global namespace.
    fn get_global_symbols(&self, name: &str) -> io::Result<Vec<Arc<dyn Symbol>>> {
        self.global_symbols_named(name, |_| true)
    }

    /// Mirrors `SymbolManager.getLabelOrFunctionSymbols(String, null)`: the label and function
    /// symbols named `name` in the global namespace (a `null` namespace is the global one).
    fn get_label_or_function_symbols(&self, name: &str) -> io::Result<Vec<Arc<dyn Symbol>>> {
        self.global_symbols_named(name, |t| t == SymbolType::Label || t == SymbolType::Function)
    }

    /// Mirrors `SymbolManager.getPrimarySymbol(Address)` for memory addresses: the stored
    /// primary symbol, else -- with a [`DynamicSymbolSource`] installed -- the dynamic symbol of a
    /// referenced address.
    fn get_primary_symbol(&self, addr: &Address) -> io::Result<Option<Arc<dyn Symbol>>> {
        if !addr.is_memory_address() {
            return Ok(None);
        }
        match self.stored_primary_symbol(addr)? {
            Some(symbol) => Ok(Some(symbol)),
            None => self.dynamic_symbol(addr),
        }
    }

    /// Port of `SymbolManager.getSymbol(Reference)`: a memory reference's associated symbol
    /// when it is still at the reference's destination, else the destination's primary symbol
    /// (dynamic ones included). No variables are stored, so none is checked for.
    fn get_symbol_for_reference(&self, reference: &dyn Reference) -> io::Result<Option<Arc<dyn Symbol>>> {
        if reference.is_memory_reference() && reference.symbol_id() >= 0 {
            if let Some(symbol) = self.get_symbol(reference.symbol_id())? {
                if symbol.get_address() == reference.to_address() {
                    return Ok(Some(symbol));
                }
            }
        }
        self.get_primary_symbol(&reference.to_address())
    }

    /// Mirrors `CodeSymbol.setPrimary()`: false if the symbol is missing or already primary;
    /// otherwise the current primary symbol at its address stops being primary and this one
    /// becomes it.
    fn set_primary_symbol(&mut self, symbol_id: i64) -> io::Result<bool> {
        let handle = self.db_handle.read().unwrap();
        let Some(table) = handle.get_table(Self::SYMBOL_TABLE_NAME) else {
            return Ok(false);
        };
        let Some(mut rec) = table.read().unwrap().get_record(&Field::Long(Some(symbol_id)))? else {
            return Ok(false);
        };
        if rec.get_long(Self::SYMBOL_PRIMARY_COL).unwrap_or(0) != 0 {
            return Ok(false);
        }
        drop(handle);
        let addr_key = rec.get_long(Self::SYMBOL_ADDR_COL).unwrap_or(0);
        let address = self.addr_map.read().unwrap().decode_address(addr_key);
        for mut other in self.records_at(&address)? {
            if other.get_long(Self::SYMBOL_PRIMARY_COL).unwrap_or(0) != 0 {
                other.set_long(Self::SYMBOL_PRIMARY_COL, 0);
                self.put_record(other)?;
            }
        }
        rec.set_long(Self::SYMBOL_PRIMARY_COL, addr_key);
        self.put_record(rec)?;
        Ok(true)
    }

    fn add_external_entry_point(&mut self, addr: &Address) -> io::Result<()> {
        self.external_entry_points.insert(addr.clone());
        Ok(())
    }

    fn remove_external_entry_point(&mut self, addr: &Address) -> io::Result<()> {
        self.external_entry_points.remove(addr);
        Ok(())
    }

    fn is_external_entry_point(&self, addr: &Address) -> io::Result<bool> {
        Ok(self.external_entry_points.contains(addr))
    }

    fn get_external_entry_point_iterator(&self) -> BoxedAddressIterator {
        Box::new(self.external_entry_points.iter().cloned().collect::<Vec<_>>().into_iter())
    }

    fn get_symbol(&self, id: i64) -> io::Result<Option<Arc<dyn Symbol>>> {
        let handle = self.db_handle.read().unwrap();
        if let Some(table) = handle.get_table(Self::SYMBOL_TABLE_NAME) {
            if let Some(rec) = table.read().unwrap().get_record(&Field::Long(Some(id)))? {
                return Ok(Some(self.record_to_symbol(rec)?));
            }
        }
        Ok(None)
    }

    /// The stored symbols at `addr`, in ID order, read through the address index.
    fn get_symbols(&self, addr: &Address) -> io::Result<Vec<Arc<dyn Symbol>>> {
        self.records_at(addr)?.into_iter().map(|rec| self.record_to_symbol(rec)).collect()
    }

    /// Mirrors `SymbolDB.setName(String, SourceType)` (`doSetNameAndNamespace` without a
    /// namespace change) for labels in memory: `CodeSymbol.validateNameSource` turns a DEFAULT
    /// source into ANALYSIS; the source must be valid for the symbol type
    /// (`SymbolManager.validateSource`) and the name pass `SymbolUtilities.validateName`; an
    /// unchanged name changes nothing (not even the source); another symbol of the new name in
    /// the same namespace at the address is a duplicate (`checkDuplicateSymbolName` -- labels
    /// elsewhere may share it). The record's name, source bits and locator hash are rewritten.
    ///
    /// Not ported: renaming other symbol types (functions, namespaces, externals), the
    /// register-name check (`checkEditOK`), dynamic symbol conversion, label history and the
    /// rename event.
    fn set_symbol_name(&mut self, symbol_id: i64, new_name: &str, source: SourceType) -> Result<(), SetSymbolNameError> {
        self.set_symbol_name_and_namespace(symbol_id, new_name, None, source)
    }


    /// Port of `SymbolManager.removeSymbolSpecial(Symbol)` for the symbols this manager stores
    /// (labels): `CodeSymbol.delete` through `doRemoveSymbol` -- the record goes, and when it
    /// was primary and the first remaining symbol at its memory address is not DEFAULT, the last
    /// remaining one becomes primary. False for a function symbol (none are stored here, so
    /// Java's absorb-a-label rename does not apply), a dynamic symbol, or a symbol already gone.
    ///
    /// Not ported: removing child symbols, reference associations (`refManager.symbolRemoved`),
    /// the label history record and the removal event.
    fn remove_symbol_special(&mut self, symbol: &dyn Symbol) -> bool {
        if symbol.get_symbol_type() == SymbolType::Function || symbol.get_id() < 0 {
            return false;
        }
        self.remove_record_and_repromote(symbol.get_id())
    }

    fn set_symbol_pinned(&mut self, symbol_id: i64, pinned: bool) -> io::Result<()> {
        let handle = self.db_handle.read().unwrap();
        if let Some(table) = handle.get_table(Self::SYMBOL_TABLE_NAME) {
            // bind the record first: an `if let` scrutinee's read guard would live through the
            // body and deadlock the `write()` below
            let record = table.read().unwrap().get_record(&Field::Long(Some(symbol_id)))?;
            if let Some(mut rec) = record {
                let mut flags = rec.get_byte(Self::SYMBOL_FLAGS_COL).unwrap_or(0) as u8;
                if pinned {
                    flags |= Self::SYMBOL_PINNED_FLAG;
                } else {
                    flags &= !Self::SYMBOL_PINNED_FLAG;
                }
                rec.set_byte(Self::SYMBOL_FLAGS_COL, flags as i8);
                table.write().unwrap().put_record(rec)?;
            }
        }
        Ok(())
    }
}

impl ManagerDB for SymbolManagerDB {
    fn invalidate_cache(&mut self, _all: bool) -> io::Result<()> {
        Ok(())
    }

    fn delete_address_range(
        &mut self,
        _start_addr: &Address,
        _end_addr: &Address,
    ) -> io::Result<()> {
        Ok(())
    }

    fn move_address_range(
        &mut self,
        _from_addr: &Address,
        _to_addr: &Address,
        _length: u64,
    ) -> io::Result<()> {
        Ok(())
    }
}

/// Port of `ghidra.program.database.symbol.SymbolManager` as a trait (cycle cut-point).
///
/// The Java class is a ~3500-line concrete `SymbolTable`/`ManagerDB` implementation that directly
/// wires together a dozen other DB-backed managers (`ReferenceDBManager`, `NamespaceManager`,
/// `VariableStorageManagerDB`, `ExternalManagerDB`, `FunctionManagerDB`, `CodeManager`,
/// `ProgramDB`, ...), several of which are themselves unported and would otherwise pull this port
/// back into a `SymbolManager`/`ProgramDB`/`NamespaceManager` cycle.
///
/// `SymbolManagerDb` captures the class's own public surface -- the parts not already covered by
/// the already-ported [`SymbolTable`] and [`ManagerDB`] interfaces it implements -- against
/// already-ported trait objects ([`VariableStorageManager`], [`Library`], [`SymbolIterator`]) so a
/// concrete implementor can be added later without reintroducing the cycle. Method names mirror
/// the corresponding `SymbolManager` Java methods (`snake_case`d).
pub trait SymbolManagerDb: SymbolTable + ManagerDB {
    /// Accessor for the backing variable storage manager (`SymbolManager.variableStorageMgr`).
    fn variable_storage_manager(&self) -> Arc<dyn VariableStorageManager + Send + Sync>;

    /// Stands in for `SymbolManager.findVariableStorageAddress(VariableStorage)`.
    fn find_variable_storage_address(
        &self,
        storage: &dyn VariableStorage,
    ) -> io::Result<Option<Address>> {
        self.variable_storage_manager()
            .get_variable_storage_address(storage, false)
    }

    /// Stands in for `SymbolManager.getLibrarySymbol(String)`.
    fn get_library_symbol(&self, name: &str) -> io::Result<Option<Arc<dyn Symbol>>>;

    /// Stands in for `SymbolManager.getMaxSymbolAddress(AddressSpace)`.
    fn get_max_symbol_address(&self, space: &AddressSpace) -> Option<Address>;

    /// Stands in for `SymbolManager.namespaceRemoved(long)`.
    fn namespace_removed(&mut self, namespace_id: i64) -> io::Result<()>;

    /// Stands in for `SymbolManager.moveSymbolsAt(Address, Address)`. Only the symbol address is
    /// changed; references must be moved separately.
    fn move_symbols_at(&mut self, old_addr: &Address, new_addr: &Address) -> io::Result<()>;

    /// Stands in for `SymbolManager.getDynamicSymbolID(Address)`.
    fn get_dynamic_symbol_id(&self, addr: &Address) -> i64;

    /// Stands in for `SymbolManager.getExternalSymbolByOriginalImportName(Library, String)`.
    /// `library` of `None` mirrors the Java overload's nullable "ignore" constraint.
    fn get_external_symbol_by_original_import_name(
        &self,
        library: Option<&dyn Library>,
        ext_label: &str,
    ) -> Box<dyn SymbolIterator>;

    /// Stands in for `SymbolManager.getExternalSymbolByMemoryAddress(Library, Address)`. `library`
    /// of `None` mirrors the Java overload's nullable "ignore" constraint.
    fn get_external_symbol_by_memory_address(
        &self,
        library: Option<&dyn Library>,
        ext_prog_addr: &Address,
    ) -> Box<dyn SymbolIterator>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType, DefaultAddressFactory};

    #[test]
    fn test_create_and_get_symbol() {
        let handle = Arc::new(RwLock::new(DBHandle::new().unwrap()));
        let space = AddressSpace::new("RAM", 32, 1, AddressSpaceType::Ram, 0);
        let factory = Arc::new(DefaultAddressFactory::new(vec![space.clone()]));
        let addr_map = Arc::new(RwLock::new(
            AddressMapDB::new(handle.clone(), factory).unwrap(),
        ));
        let namespace_mgr = Arc::new(RwLock::new(
            NamespaceManagerDB::new(handle.clone(), addr_map.clone()).unwrap(),
        ));
        let mut manager = SymbolManagerDB::new(handle, addr_map, namespace_mgr, true).unwrap();

        let addr = Address::new(space, 0x1234);

        let sym = manager
            .create_label(&addr, "MyLabel", SourceType::UserDefined)
            .unwrap();

        assert_eq!(sym.get_name(), "MyLabel");
        assert_eq!(sym.get_address().offset(), 0x1234);

        let fetched = manager.get_symbol(sym.get_id()).unwrap().unwrap();
        assert_eq!(fetched.get_name(), "MyLabel");
    }

    struct MockVariableStorageManager {
        slot: std::sync::Mutex<Option<Address>>,
    }

    impl VariableStorageManager for MockVariableStorageManager {
        fn get_variable_storage_address(
            &self,
            _storage: &dyn VariableStorage,
            create: bool,
        ) -> io::Result<Option<Address>> {
            let mut slot = self.slot.lock().unwrap();
            if let Some(addr) = slot.clone() {
                return Ok(Some(addr));
            }
            if !create {
                return Ok(None);
            }
            let space = AddressSpace::new("const", 32, 1, AddressSpaceType::Constant, 0);
            let addr = Address::new(space, 0);
            *slot = Some(addr.clone());
            Ok(Some(addr))
        }
    }

    struct MockSymbolManagerDb {
        symbols: RwLock<Vec<Arc<dyn Symbol>>>,
        var_storage: Arc<dyn VariableStorageManager + Send + Sync>,
        removed_namespaces: RwLock<Vec<i64>>,
    }

    impl MockSymbolManagerDb {
        fn new() -> Self {
            MockSymbolManagerDb {
                symbols: RwLock::new(Vec::new()),
                var_storage: Arc::new(MockVariableStorageManager {
                    slot: std::sync::Mutex::new(None),
                }),
                removed_namespaces: RwLock::new(Vec::new()),
            }
        }
    }

    impl SymbolTable for MockSymbolManagerDb {
        fn create_label(
            &mut self,
            addr: &Address,
            name: &str,
            source: SourceType,
        ) -> io::Result<Arc<dyn Symbol>> {
            let mut symbols = self.symbols.write().unwrap();
            let id = symbols.len() as i64 + 1;
            let sym: Arc<dyn Symbol> = Arc::new(SymbolDB::new(
                id,
                name.to_string(),
                addr.clone(),
                SymbolType::Label,
                0,
                true,
                source,
            ));
            symbols.push(sym.clone());
            Ok(sym)
        }

        fn get_symbol(&self, id: i64) -> io::Result<Option<Arc<dyn Symbol>>> {
            Ok(self
                .symbols
                .read()
                .unwrap()
                .iter()
                .find(|s| s.get_id() == id)
                .cloned())
        }

        fn get_symbols(&self, addr: &Address) -> io::Result<Vec<Arc<dyn Symbol>>> {
            Ok(self
                .symbols
                .read()
                .unwrap()
                .iter()
                .filter(|s| s.get_address().offset() == addr.offset())
                .cloned()
                .collect())
        }
    }

    impl ManagerDB for MockSymbolManagerDb {
        fn invalidate_cache(&mut self, _all: bool) -> io::Result<()> {
            Ok(())
        }

        fn delete_address_range(
            &mut self,
            _start_addr: &Address,
            _end_addr: &Address,
        ) -> io::Result<()> {
            Ok(())
        }

        fn move_address_range(
            &mut self,
            _from_addr: &Address,
            _to_addr: &Address,
            _length: u64,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    impl SymbolManagerDb for MockSymbolManagerDb {
        fn variable_storage_manager(&self) -> Arc<dyn VariableStorageManager + Send + Sync> {
            self.var_storage.clone()
        }

        fn get_library_symbol(&self, name: &str) -> io::Result<Option<Arc<dyn Symbol>>> {
            Ok(self
                .symbols
                .read()
                .unwrap()
                .iter()
                .find(|s| s.get_symbol_type() == SymbolType::Library && s.get_name() == name)
                .cloned())
        }

        fn get_max_symbol_address(&self, space: &AddressSpace) -> Option<Address> {
            self.symbols
                .read()
                .unwrap()
                .iter()
                .map(|s| s.get_address())
                .filter(|a| a.space().as_ref() == space)
                .max_by_key(|a| a.offset())
        }

        fn namespace_removed(&mut self, namespace_id: i64) -> io::Result<()> {
            self.symbols
                .write()
                .unwrap()
                .retain(|s| s.get_parent_id() != namespace_id);
            self.removed_namespaces.write().unwrap().push(namespace_id);
            Ok(())
        }

        fn move_symbols_at(&mut self, old_addr: &Address, new_addr: &Address) -> io::Result<()> {
            let mut symbols = self.symbols.write().unwrap();
            let moved: Vec<Arc<dyn Symbol>> = symbols
                .iter()
                .filter(|s| s.get_address().offset() == old_addr.offset())
                .map(|s| {
                    let moved_sym: Arc<dyn Symbol> = Arc::new(SymbolDB::new(
                        s.get_id(),
                        s.get_name().to_string(),
                        new_addr.clone(),
                        s.get_symbol_type(),
                        s.get_parent_id(),
                        s.is_primary(),
                        s.get_source(),
                    ));
                    moved_sym
                })
                .collect();
            symbols.retain(|s| s.get_address().offset() != old_addr.offset());
            symbols.extend(moved);
            Ok(())
        }

        fn get_dynamic_symbol_id(&self, addr: &Address) -> i64 {
            addr.offset() | (0x40i64 << 56)
        }

        fn get_external_symbol_by_original_import_name(
            &self,
            _library: Option<&dyn Library>,
            ext_label: &str,
        ) -> Box<dyn SymbolIterator> {
            let matches: Vec<Arc<dyn Symbol>> = self
                .symbols
                .read()
                .unwrap()
                .iter()
                .filter(|s| s.get_name() == ext_label)
                .cloned()
                .collect();
            Box::new(crate::program::model::symbol::SymbolIteratorAdapter::new(
                matches,
            ))
        }

        fn get_external_symbol_by_memory_address(
            &self,
            _library: Option<&dyn Library>,
            ext_prog_addr: &Address,
        ) -> Box<dyn SymbolIterator> {
            let matches: Vec<Arc<dyn Symbol>> = self
                .symbols
                .read()
                .unwrap()
                .iter()
                .filter(|s| s.get_address().offset() == ext_prog_addr.offset())
                .cloned()
                .collect();
            Box::new(crate::program::model::symbol::SymbolIteratorAdapter::new(
                matches,
            ))
        }
    }

    #[test]
    fn trait_object_usage_is_object_safe() {
        let space = AddressSpace::new("RAM", 32, 1, AddressSpaceType::Ram, 0);
        let mut mgr: Box<dyn SymbolManagerDb> = Box::new(MockSymbolManagerDb::new());

        let addr1 = Address::new(space.clone(), 0x1000);
        let addr2 = Address::new(space.clone(), 0x2000);

        mgr.create_label(&addr1, "foo", SourceType::UserDefined)
            .unwrap();
        mgr.create_label(&addr2, "libentry", SourceType::UserDefined)
            .unwrap();

        assert_eq!(
            mgr.get_max_symbol_address(&space).unwrap().offset(),
            0x2000
        );

        mgr.move_symbols_at(&addr1, &addr2).unwrap();
        assert!(mgr.get_symbols(&addr1).unwrap().is_empty());
        assert_eq!(mgr.get_symbols(&addr2).unwrap().len(), 2);

        let mut it = mgr.get_external_symbol_by_original_import_name(None, "libentry");
        assert!(it.has_next());

        let allocated = mgr
            .variable_storage_manager()
            .get_variable_storage_address(&crate::program::seam_stubs::PlaceholderVariableStorage, true)
            .unwrap()
            .unwrap();
        let found = mgr
            .find_variable_storage_address(&crate::program::seam_stubs::PlaceholderVariableStorage)
            .unwrap()
            .unwrap();
        assert_eq!(allocated, found);

        mgr.namespace_removed(0).unwrap();
        assert!(mgr.get_symbols(&addr2).unwrap().is_empty());

        assert_eq!(mgr.get_dynamic_symbol_id(&addr1), addr1.offset() | (0x40i64 << 56));
    }
}

/// Java-derived behaviour of the concrete [`SymbolManagerDB`]: `SymbolManager.createLabel`'s
/// primary/duplicate rules, `getPrimarySymbol`, `CodeSymbol.setPrimary`, pinning, the address-
/// and name-ordered iterators and the external entry point set.
#[cfg(test)]
mod symbol_manager_db_tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType, DefaultAddressFactory};

    fn manager() -> (SymbolManagerDB, Arc<AddressSpace>) {
        let handle = Arc::new(RwLock::new(DBHandle::new().unwrap()));
        let space = AddressSpace::new("RAM", 32, 1, AddressSpaceType::Ram, 1);
        let factory = Arc::new(DefaultAddressFactory::new(vec![space.clone()]));
        let addr_map = Arc::new(RwLock::new(AddressMapDB::new(handle.clone(), factory).unwrap()));
        let namespace_mgr =
            Arc::new(RwLock::new(NamespaceManagerDB::new(handle.clone(), addr_map.clone()).unwrap()));
        (SymbolManagerDB::new(handle, addr_map, namespace_mgr, true).unwrap(), space)
    }

    /// A pointer value beyond the 48 bits of an address key finds no symbol; it must not alias the
    /// symbol at address 0 (RISC-V's `$d` mapping symbol), as `0x3fd0000000000000` once did, which
    /// made `OperandReferenceAnalyzer.checkForPointer` type a `double` constant as a pointer.
    #[test]
    fn an_offset_beyond_48_bits_does_not_alias_a_low_symbol() {
        let handle = Arc::new(RwLock::new(DBHandle::new().unwrap()));
        let space = AddressSpace::new("ram", 64, 1, AddressSpaceType::Ram, 1);
        let factory = Arc::new(DefaultAddressFactory::new(vec![space.clone()]));
        let addr_map = Arc::new(RwLock::new(AddressMapDB::new(handle.clone(), factory).unwrap()));
        let namespace_mgr =
            Arc::new(RwLock::new(NamespaceManagerDB::new(handle.clone(), addr_map.clone()).unwrap()));
        let mut mgr = SymbolManagerDB::new(handle, addr_map, namespace_mgr, true).unwrap();
        let zero =Address::new(space.clone(), 0);
        mgr.create_label(&zero, "$d", SourceType::Imported).unwrap();
        let huge = Address::new(space, 0x3fd0_0000_0000_0000);
        assert!(mgr.get_primary_symbol(&zero).unwrap().is_some());
        assert!(mgr.get_primary_symbol(&huge).unwrap().is_none());
        assert!(mgr.has_stored_symbol(&zero));
        assert!(!mgr.has_stored_symbol(&huge));
    }

    /// A namespace that only has an ID -- all `createLabel(.., Namespace, ..)` reads from it.
    struct TestNamespace(i64);

    impl crate::program::model::symbol::Namespace for TestNamespace {
        fn get_symbol(&self) -> Arc<dyn Symbol> {
            unreachable!("createLabel only needs the namespace ID")
        }
        fn get_parent_namespace(&self) -> Option<Arc<dyn crate::program::model::symbol::Namespace>> {
            None
        }
        fn get_id(&self) -> i64 {
            self.0
        }
    }

    fn names(mut it: Box<dyn SymbolIterator>) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(s) = it.next_symbol() {
            out.push(s.get_name().to_string());
        }
        out
    }

    /// Instructions at 0x100 (4 bytes) and 0x200; 0x100, 0x102 and 0x300 are referenced.
    struct TestDynamicSource;

    impl DynamicSymbolSource for TestDynamicSource {
        fn reference_level(&self, addr: &Address) -> Option<i8> {
            use crate::program::model::symbol::symbol_utilities::{DAT_LEVEL, LAB_LEVEL, SUB_LEVEL};
            match addr.offset() {
                0x100 => Some(SUB_LEVEL as i8),
                0x102 => Some(LAB_LEVEL as i8),
                0x300 => Some(DAT_LEVEL as i8),
                _ => None,
            }
        }

        fn instruction_containing(&self, addr: &Address) -> Option<Address> {
            match addr.offset() {
                0x100..=0x103 => Some(addr.add_wrap(0x100 - addr.offset())),
                0x200..=0x201 => Some(addr.add_wrap(0x200 - addr.offset())),
                _ => None,
            }
        }
    }

    #[test]
    fn a_referenced_address_without_a_symbol_has_a_dynamic_primary_symbol() {
        let (mut mgr, space) = manager();
        let at = |offset: i64| Address::new(space.clone(), offset);
        assert!(mgr.get_primary_symbol(&at(0x100)).unwrap().is_none(), "no source, no dynamic symbols");
        mgr.set_dynamic_symbol_source(Arc::new(TestDynamicSource));

        let sub = mgr.get_primary_symbol(&at(0x100)).unwrap().unwrap();
        assert_eq!((sub.get_name(), sub.is_dynamic(), sub.get_address()), ("SUB_00000100", true, at(0x100)));
        assert_eq!(mgr.get_primary_symbol(&at(0x102)).unwrap().unwrap().get_name(), "LAB_00000100+2");
        assert_eq!(mgr.get_primary_symbol(&at(0x300)).unwrap().unwrap().get_name(), "DAT_00000300");
        assert!(mgr.get_primary_symbol(&at(0x200)).unwrap().is_none(), "unreferenced");

        // a stored symbol wins, and names the offcut addresses of its instruction
        mgr.create_label(&at(0x100), "entry", SourceType::Imported).unwrap();
        let entry = mgr.get_primary_symbol(&at(0x100)).unwrap().unwrap();
        assert_eq!((entry.get_name(), entry.is_dynamic()), ("entry", false));
        assert_eq!(mgr.get_primary_symbol(&at(0x102)).unwrap().unwrap().get_name(), "entry+2");
    }

    #[test]
    fn a_references_symbol_is_its_destinations_primary_symbol() {
        use crate::program::database::references::ReferenceStore;
        use crate::program::model::symbol::RefType;
        let (mut mgr, space) = manager();
        let at = |offset: i64| Address::new(space.clone(), offset);
        mgr.set_dynamic_symbol_source(Arc::new(TestDynamicSource));
        let mut refs = ReferenceStore::new();
        let to_data = refs.add_memory_reference(at(0x200), at(0x300), RefType::Read, SourceType::Default, 0).unwrap();
        let to_none = refs.add_memory_reference(at(0x200), at(0x400), RefType::Read, SourceType::Default, 1).unwrap();
        assert_eq!(mgr.get_symbol_for_reference(&to_data).unwrap().unwrap().get_name(), "DAT_00000300");
        assert!(mgr.get_symbol_for_reference(&to_none).unwrap().is_none());
        mgr.create_label(&at(0x300), "table", SourceType::UserDefined).unwrap();
        assert_eq!(mgr.get_symbol_for_reference(&to_data).unwrap().unwrap().get_name(), "table");
    }

    #[test]
    fn first_label_at_an_address_is_primary_and_later_ones_are_not() {
        let (mut mgr, space) = manager();
        let addr = Address::new(space, 0x100);
        let first = mgr.create_label(&addr, "first", SourceType::Imported).unwrap();
        let second = mgr.create_label(&addr, "second", SourceType::Imported).unwrap();
        assert!(first.is_primary());
        assert!(!second.is_primary());
        assert_eq!(mgr.get_primary_symbol(&addr).unwrap().unwrap().get_name(), "first");
    }

    #[test]
    fn creating_an_existing_label_returns_the_existing_symbol() {
        let (mut mgr, space) = manager();
        let addr = Address::new(space, 0x100);
        let first = mgr.create_label(&addr, "dup", SourceType::Imported).unwrap();
        let again = mgr.create_label(&addr, "dup", SourceType::Imported).unwrap();
        assert_eq!(first.get_id(), again.get_id());
        assert_eq!(mgr.get_symbols(&addr).unwrap().len(), 1);
    }

    #[test]
    fn primary_symbol_is_none_where_there_are_no_symbols() {
        let (mgr, space) = manager();
        assert!(mgr.get_primary_symbol(&Address::new(space, 0x100)).unwrap().is_none());
    }

    #[test]
    fn set_primary_moves_primary_status_from_the_old_symbol() {
        let (mut mgr, space) = manager();
        let addr = Address::new(space, 0x100);
        let first = mgr.create_label(&addr, "first", SourceType::Imported).unwrap();
        let second = mgr.create_label(&addr, "second", SourceType::Imported).unwrap();
        assert!(mgr.set_primary_symbol(second.get_id()).unwrap());
        assert_eq!(mgr.get_primary_symbol(&addr).unwrap().unwrap().get_name(), "second");
        assert!(!mgr.get_symbol(first.get_id()).unwrap().unwrap().is_primary());
        // already primary: CodeSymbol.setPrimary answers false
        assert!(!mgr.set_primary_symbol(second.get_id()).unwrap());
    }

    #[test]
    fn pinned_flag_reads_back_and_keeps_the_source() {
        let (mut mgr, space) = manager();
        let addr = Address::new(space, 0x100);
        let sym = mgr.create_label(&addr, "abs", SourceType::Imported).unwrap();
        assert!(!sym.is_pinned());
        mgr.set_symbol_pinned(sym.get_id(), true).unwrap();
        let sym = mgr.get_symbol(sym.get_id()).unwrap().unwrap();
        assert!(sym.is_pinned());
        assert_eq!(sym.get_source(), SourceType::Imported);
    }

    #[test]
    fn label_in_namespace_records_the_parent_namespace() {
        let (mut mgr, space) = manager();
        let addr = Address::new(space, 0x100);
        let ns: Arc<dyn crate::program::model::symbol::Namespace> = Arc::new(TestNamespace(42));
        let sym = mgr.create_label_in_namespace(&addr, "inner", ns, SourceType::Imported).unwrap();
        assert_eq!(sym.get_parent_id(), 42);
    }

    #[test]
    fn all_symbols_iterate_in_address_order() {
        let (mut mgr, space) = manager();
        mgr.create_label(&Address::new(space.clone(), 0x300), "c", SourceType::Imported).unwrap();
        mgr.create_label(&Address::new(space.clone(), 0x100), "a", SourceType::Imported).unwrap();
        mgr.create_label(&Address::new(space.clone(), 0x200), "b", SourceType::Imported).unwrap();
        assert_eq!(names(mgr.get_all_symbols(true)), ["a", "b", "c"]);
        assert_eq!(names(mgr.get_symbol_iterator_from(&Address::new(space.clone(), 0x200), true)), ["b", "c"]);
        assert_eq!(names(mgr.get_symbol_iterator_from(&Address::new(space, 0x200), false)), ["b", "a"]);
    }

    #[test]
    fn name_queries_match_globs_and_exact_names() {
        let (mut mgr, space) = manager();
        mgr.create_label(&Address::new(space.clone(), 0x100), "printf", SourceType::Imported).unwrap();
        mgr.create_label(&Address::new(space.clone(), 0x200), "puts", SourceType::Imported).unwrap();
        mgr.create_label(&Address::new(space, 0x300), "Puts", SourceType::Imported).unwrap();
        let mut found = names(mgr.get_symbol_iterator("p*", true));
        found.sort();
        assert_eq!(found, ["printf", "puts"]);
        let mut found = names(mgr.get_symbol_iterator("p?ts", false));
        found.sort();
        assert_eq!(found, ["Puts", "puts"]);
        let by_name = mgr.get_symbols_by_name("puts").unwrap();
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].get_address().offset(), 0x200);
    }

    /// `SymbolDB.setName` for a label: the name and source change; primary and pinned stay.
    #[test]
    fn renaming_a_label_changes_its_name_and_source() {
        let (mut mgr, space) = manager();
        let addr = Address::new(space, 0x100);
        let sym = mgr.create_label(&addr, "old", SourceType::Imported).unwrap();
        mgr.set_symbol_pinned(sym.get_id(), true).unwrap();
        mgr.set_symbol_name(sym.get_id(), "new_name", SourceType::UserDefined).unwrap();
        let renamed = mgr.get_symbol(sym.get_id()).unwrap().unwrap();
        assert_eq!(renamed.get_name(), "new_name");
        assert_eq!(renamed.get_source(), SourceType::UserDefined);
        assert!(renamed.is_primary());
        assert!(renamed.is_pinned());
        assert!(mgr.get_symbols_by_name("old").unwrap().is_empty());
        assert_eq!(mgr.get_symbols_by_name("new_name").unwrap().len(), 1);
        // a stored locator hash follows the new name
        let rec = mgr.records_at(&addr).unwrap().remove(0);
        let key = rec.get_long(SymbolManagerDB::SYMBOL_ADDR_COL).unwrap();
        assert_eq!(
            rec.get_long(SymbolManagerDB::SYMBOL_HASH_COL),
            SymbolManagerDB::compute_locator_hash("new_name", sym.get_parent_id(), key)
        );
    }

    /// `CodeSymbol.validateNameSource`: a label renamed with DEFAULT source becomes ANALYSIS.
    #[test]
    fn renaming_a_label_with_default_source_records_analysis() {
        let (mut mgr, space) = manager();
        let sym = mgr.create_label(&Address::new(space, 0x100), "old", SourceType::Imported).unwrap();
        mgr.set_symbol_name(sym.get_id(), "auto", SourceType::Default).unwrap();
        assert_eq!(mgr.get_symbol(sym.get_id()).unwrap().unwrap().get_source(), SourceType::Analysis);
    }

    /// Same name: nothing changes, not even the source (Java returns early).
    #[test]
    fn renaming_a_label_to_its_own_name_changes_nothing() {
        let (mut mgr, space) = manager();
        let sym = mgr.create_label(&Address::new(space, 0x100), "same", SourceType::Imported).unwrap();
        mgr.set_symbol_name(sym.get_id(), "same", SourceType::UserDefined).unwrap();
        assert_eq!(mgr.get_symbol(sym.get_id()).unwrap().unwrap().get_source(), SourceType::Imported);
    }

    /// `SymbolManager.checkDuplicateSymbolName`: no two symbols of a name in one namespace at one
    /// address; labels elsewhere may share it.
    #[test]
    fn renaming_a_label_onto_a_name_at_its_address_is_a_duplicate() {
        let (mut mgr, space) = manager();
        let addr = Address::new(space.clone(), 0x100);
        mgr.create_label(&addr, "taken", SourceType::Imported).unwrap();
        let sym = mgr.create_label(&addr, "other", SourceType::Imported).unwrap();
        let err = mgr.set_symbol_name(sym.get_id(), "taken", SourceType::UserDefined).unwrap_err();
        assert!(matches!(err, SetSymbolNameError::Duplicate(_)), "{err:?}");
        assert_eq!(err.to_string(), "A symbol named taken already exists at this address!");
        assert_eq!(mgr.get_symbol(sym.get_id()).unwrap().unwrap().get_name(), "other");
        let elsewhere = mgr.create_label(&Address::new(space, 0x200), "x", SourceType::Imported).unwrap();
        mgr.set_symbol_name(elsewhere.get_id(), "taken", SourceType::UserDefined).unwrap();
        assert_eq!(mgr.get_symbols_by_name("taken").unwrap().len(), 2);
    }

    /// `SymbolUtilities.validateName`, and a missing symbol.
    #[test]
    fn renaming_rejects_invalid_names_and_missing_symbols() {
        let (mut mgr, space) = manager();
        let sym = mgr.create_label(&Address::new(space, 0x100), "ok", SourceType::Imported).unwrap();
        for bad in ["", "has space"] {
            let err = mgr.set_symbol_name(sym.get_id(), bad, SourceType::UserDefined).unwrap_err();
            assert!(matches!(err, SetSymbolNameError::InvalidInput(_)), "{bad:?}: {err:?}");
        }
        assert_eq!(mgr.get_symbol(sym.get_id()).unwrap().unwrap().get_name(), "ok");
        assert!(matches!(
            mgr.set_symbol_name(9999, "x", SourceType::UserDefined),
            Err(SetSymbolNameError::InvalidInput(_))
        ));
    }

    #[test]
    fn external_entry_points_are_a_sorted_address_set() {
        let (mut mgr, space) = manager();
        let a = Address::new(space.clone(), 0x200);
        let b = Address::new(space, 0x100);
        assert!(!mgr.is_external_entry_point(&a).unwrap());
        mgr.add_external_entry_point(&a).unwrap();
        mgr.add_external_entry_point(&b).unwrap();
        mgr.add_external_entry_point(&a).unwrap();
        assert!(mgr.is_external_entry_point(&a).unwrap());
        let all: Vec<i64> = mgr.get_external_entry_point_iterator().map(|x| x.offset()).collect();
        assert_eq!(all, [0x100, 0x200]);
        mgr.remove_external_entry_point(&a).unwrap();
        assert!(!mgr.is_external_entry_point(&a).unwrap());
    }

    #[test]
    fn the_next_external_entry_point_is_found_from_an_address_in_its_space() {
        let (mut mgr, space) = manager();
        let at = |offset| Address::new(space.clone(), offset);
        assert_eq!(mgr.next_external_entry_point(&at(0)), None);
        mgr.add_external_entry_point(&at(0x200)).unwrap();
        mgr.add_external_entry_point(&at(0x100)).unwrap();
        assert_eq!(mgr.next_external_entry_point(&at(0)), Some(at(0x100)));
        assert_eq!(mgr.next_external_entry_point(&at(0x100)), Some(at(0x100)));
        assert_eq!(mgr.next_external_entry_point(&at(0x101)), Some(at(0x200)));
        assert_eq!(mgr.next_external_entry_point(&at(0x201)), None);
    }

    fn names_at(mgr: &SymbolManagerDB, addr: &Address) -> Vec<String> {
        mgr.get_symbols(addr).unwrap().iter().map(|s| s.get_name().to_string()).collect()
    }

    /// The address index (Java's indexed `ADDR` column) follows every write: creation,
    /// renaming, primary changes, removal (`removeSymbolSpecial`, with `doRemoveSymbol`'s
    /// primary hand-off), a record moved to another address, and a manager reopened over the
    /// same database.
    #[test]
    fn address_index_follows_create_rename_set_primary_remove_and_move() {
        let (mut mgr, space) = manager();
        let (a1, a2, a3) =
            (Address::new(space.clone(), 0x100), Address::new(space.clone(), 0x200), Address::new(space, 0x300));
        let a = mgr.create_label(&a1, "a", SourceType::Imported).unwrap();
        let b = mgr.create_label(&a1, "b", SourceType::Imported).unwrap();
        let c = mgr.create_label(&a2, "c", SourceType::Imported).unwrap();
        assert_eq!(names_at(&mgr, &a1), ["a", "b"]);
        assert_eq!(names_at(&mgr, &a2), ["c"]);
        assert!(names_at(&mgr, &a3).is_empty());

        mgr.set_symbol_name(b.get_id(), "b2", SourceType::UserDefined).unwrap();
        assert_eq!(names_at(&mgr, &a1), ["a", "b2"]);

        assert!(mgr.set_primary_symbol(b.get_id()).unwrap());
        assert_eq!(mgr.get_primary_symbol(&a1).unwrap().unwrap().get_name(), "b2");

        // removing the primary symbol hands primary status to the last remaining one
        let b = mgr.get_symbol(b.get_id()).unwrap().unwrap();
        assert!(mgr.remove_symbol_special(b.as_ref()));
        assert!(!mgr.remove_symbol_special(b.as_ref()), "already removed");
        assert_eq!(names_at(&mgr, &a1), ["a"]);
        assert_eq!(mgr.get_primary_symbol(&a1).unwrap().unwrap().get_id(), a.get_id());
        assert!(mgr.get_symbol(b.get_id()).unwrap().is_none());

        assert!(mgr.remove_symbol_special(a.as_ref()));
        assert!(names_at(&mgr, &a1).is_empty());
        assert!(mgr.get_primary_symbol(&a1).unwrap().is_none());

        // a record rewritten at another address moves in the index
        let mut rec = {
            let handle = mgr.db_handle.read().unwrap();
            let table = handle.get_table(SymbolManagerDB::SYMBOL_TABLE_NAME).unwrap();
            let rec = table.read().unwrap().get_record(&Field::Long(Some(c.get_id()))).unwrap().unwrap();
            rec
        };
        let key3 = mgr.addr_map.read().unwrap().get_key(&a3, true);
        rec.set_long(SymbolManagerDB::SYMBOL_ADDR_COL, key3);
        rec.set_long(SymbolManagerDB::SYMBOL_PRIMARY_COL, key3);
        mgr.put_record(rec).unwrap();
        assert!(names_at(&mgr, &a2).is_empty());
        assert_eq!(names_at(&mgr, &a3), ["c"]);
        assert_eq!(mgr.get_primary_symbol(&a3).unwrap().unwrap().get_name(), "c");

        // a manager opened over the same database builds its index from the table
        let d = mgr.create_label(&a1, "d", SourceType::Imported).unwrap();
        let reopened =
            SymbolManagerDB::new(mgr.db_handle.clone(), mgr.addr_map.clone(), mgr.namespace_mgr.clone(), false).unwrap();
        assert_eq!(names_at(&reopened, &a1), ["d"]);
        assert_eq!(names_at(&reopened, &a3), ["c"]);
        assert_eq!(reopened.get_primary_symbol(&a1).unwrap().unwrap().get_id(), d.get_id());
    }

    /// Records an address query reads with `count` symbols at distinct addresses: the primary
    /// symbol, the symbols, and a duplicate-label check at one address.
    fn record_visits_for_one_address(count: i64) -> u64 {
        let (mut mgr, space) = manager();
        for i in 0..count {
            mgr.create_label(&Address::new(space.clone(), 0x1000 + i * 4), &format!("l{i}"), SourceType::Imported)
                .unwrap();
        }
        let addr = Address::new(space, 0x1000 + (count / 2) * 4);
        let before = mgr.record_visits();
        assert!(mgr.get_primary_symbol(&addr).unwrap().is_some());
        assert_eq!(mgr.get_symbols(&addr).unwrap().len(), 1);
        mgr.create_label(&addr, &format!("l{}", count / 2), SourceType::Imported).unwrap();
        mgr.record_visits() - before
    }

    /// Performance guard by record reads, not wall-clock: a query at one address reads only
    /// that address's records however many symbols the table holds.
    #[test]
    fn address_queries_read_only_the_records_at_the_address() {
        let small = record_visits_for_one_address(10);
        let large = record_visits_for_one_address(10_000);
        assert_eq!(small, 3);
        assert_eq!(large, small);
    }

    #[test]
    fn a_namespace_is_created_once_under_its_parent_and_labels_can_live_in_it() {
        let (mut mgr, space) = manager();
        let global = global_namespace();
        let data = mgr.get_or_create_name_space(global.clone(), "__DATA", SourceType::Imported).unwrap();
        assert_eq!(data.get_name(), "__DATA");
        assert!(!data.is_global());
        assert_eq!(data.get_parent_namespace().unwrap().get_id(), GLOBAL_NAMESPACE_ID);
        assert_eq!(data.get_symbol().get_symbol_type(), SymbolType::Namespace);
        assert_eq!(data.get_symbol().get_source(), SourceType::Imported);

        // asking again finds it
        let again = mgr.get_or_create_name_space(global, "__DATA", SourceType::Imported).unwrap();
        assert_eq!(again.get_id(), data.get_id());

        // a namespace nests, and its path names every level
        let nested = mgr.get_or_create_name_space(data.clone(), "inner", SourceType::Imported).unwrap();
        assert_eq!(nested.get_path_list(false), ["__DATA", "inner"]);
        assert_eq!(nested.get_parent_namespace().unwrap().get_id(), data.get_id());

        // a label created in it has it as its parent
        let addr = Address::new(space, 0x1000);
        let label = mgr.create_label_in_namespace(&addr, "lbl", nested.clone(), SourceType::Imported).unwrap();
        assert_eq!(label.get_parent_id(), nested.get_id());
        assert_eq!(mgr.get_namespace_by_id(label.get_parent_id()).unwrap().unwrap().get_name(), "inner");
    }

    #[test]
    fn namespace_symbols_have_no_memory_address_and_do_not_break_symbol_iteration() {
        let (mut mgr, space) = manager();
        let ns = mgr.get_or_create_name_space(global_namespace(), "ns", SourceType::Imported).unwrap();
        mgr.create_label(&Address::new(space, 0x20), "real", SourceType::Imported).unwrap();
        assert_eq!(ns.get_symbol().get_address(), SpecialAddress::no_address());
        let mut all = names(mgr.get_all_symbols(false));
        all.sort();
        assert_eq!(all, ["ns", "real"]);
    }

    #[test]
    fn a_namespace_cannot_take_the_name_of_another_symbol_or_be_empty() {
        let (mut mgr, space) = manager();
        mgr.create_label(&Address::new(space, 0x30), "taken", SourceType::Imported).unwrap();
        let global = global_namespace();
        // the label is in the global namespace, so the name is in use there
        assert!(matches!(
            mgr.get_or_create_name_space(global.clone(), "taken", SourceType::Imported),
            Err(GetOrCreateNamespaceError::Duplicate(_))
        ));
        assert!(matches!(
            mgr.get_or_create_name_space(global.clone(), "", SourceType::Imported),
            Err(GetOrCreateNamespaceError::InvalidInput(_))
        ));
        // a parent that is not in the program is refused
        assert!(matches!(
            mgr.get_or_create_name_space(Arc::new(TestNamespace(9999)), "x", SourceType::Imported),
            Err(GetOrCreateNamespaceError::InvalidInput(_))
        ));
        // the same name is fine in another namespace
        let other = mgr.get_or_create_name_space(global, "other", SourceType::Imported).unwrap();
        assert!(mgr.get_or_create_name_space(other, "taken", SourceType::Imported).is_ok());
    }
}
