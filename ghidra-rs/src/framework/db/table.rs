use super::buffer_mgr::BufferMgr;
use super::field::Field;
use super::nodes::long_key_node::{LongKeyInteriorNode, LongKeyNode};
use super::nodes::node_mgr::NodeMgr;
use super::nodes::BTreeNode;
use super::record::DBRecord;
use super::schema::Schema;
use super::RecordIterator;
use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, RwLock};

pub struct Table {
    schema: Arc<Schema>,
    name: String,
    node_mgr: NodeMgr,
    records: BTreeMap<Field, DBRecord>, // Fallback
    root_buffer_id: i32,
    record_count: usize,
    max_key: i64,
}

impl Table {
    pub fn new(name: String, schema: Arc<Schema>, buffer_mgr: Arc<RwLock<BufferMgr>>) -> Self {
        Self {
            schema: schema.clone(),
            name,
            node_mgr: NodeMgr::new(buffer_mgr, schema),
            records: BTreeMap::new(),
            root_buffer_id: -1,
            record_count: 0,
            max_key: -1,
        }
    }

    /// A table that already holds `records` (read from an existing database file), under
    /// `schema`. The records go straight into the table's authoritative record map (see
    /// [`get_record`](Self::get_record)); no B-tree pages are written, as a read-only table has
    /// no use for them.
    pub fn with_records(
        name: String,
        schema: Arc<Schema>,
        buffer_mgr: Arc<RwLock<BufferMgr>>,
        records: Vec<DBRecord>,
    ) -> Self {
        let mut table = Self::new(name, schema, buffer_mgr);
        for record in records {
            if table.schema.use_long_key_nodes() {
                table.max_key = table.max_key.max(record.get_key().get_long_value());
            }
            table.records.insert(record.get_key().clone(), record);
        }
        table.record_count = table.records.len();
        table
    }

    pub fn get_next_key(&mut self) -> i64 {
        self.max_key += 1;
        self.max_key
    }

    /// Returns the key that the next call to [`get_next_key`](Self::get_next_key) would produce,
    /// without allocating it. Mirrors Java's `db.Table.getKey()`, which is a pure peek (unlike
    /// this Rust type's own `get_next_key`, which allocates): some callers -- e.g.
    /// `ProtoDBAdapter.getKey()` -- hand out the next key to a caller that may or may not go on
    /// to actually create a record with it (the record's own key is chosen by that caller, not
    /// derived from a `put_record` call), so peeking without consuming is required for
    /// observable parity with Java.
    pub fn peek_next_key(&self) -> i64 {
        self.max_key + 1
    }

    /// Ensure the next value returned by [`get_next_key`](Self::get_next_key) is at least
    /// `floor + 1`. Used by callers that reserve a floor for externally-chosen keys (e.g. a
    /// minimum ID below which keys are reserved for another purpose) so the table's own key
    /// sequence stays monotonic and collision-free afterward.
    pub fn ensure_next_key_at_least(&mut self, floor: i64) {
        if floor > self.max_key {
            self.max_key = floor;
        }
    }

    pub fn get_name(&self) -> &str {
        &self.name
    }

    pub fn get_schema(&self) -> Arc<Schema> {
        self.schema.clone()
    }

    pub fn put_record(&mut self, record: DBRecord) -> io::Result<()> {
        if record.get_key().get_type() != self.schema.get_key_type() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid key type",
            ));
        }

        // Initial root creation
        if self.root_buffer_id < 0 {
            let root = self.node_mgr.create_record_node()?;
            self.root_buffer_id = root.get_buffer_id();
        }

        if self.schema.use_long_key_nodes() {
            let k = record.get_key().get_long_value();
            let mut stack = Vec::new();
            let mut node = self.node_mgr.get_long_key_node(self.root_buffer_id)?;

            // Find leaf and keep track of path
            loop {
                match node {
                    LongKeyNode::Interior(n) => {
                        let id_index = n.get_id_index(k);
                        let child_id = n.get_child_id(id_index as i32);
                        let next_node = self.node_mgr.get_long_key_node(child_id)?;
                        stack.push((n, id_index));
                        node = next_node;
                    }
                    _ => break,
                }
            }

            // Insert into leaf
            match node {
                LongKeyNode::FixedRec(mut n) => {
                    let index = n.get_key_index(k);
                    if index >= 0 {
                        n.update_record(index as i32, &record);
                    } else {
                        let ins_index = -(index + 1) as i32;
                        if !n.insert_record(ins_index, &record) {
                            // Split leaf
                            let right_node_enum = self.node_mgr.create_record_node()?;
                            if let LongKeyNode::FixedRec(mut rn) = right_node_enum {
                                let split_key = n.split(&mut rn);
                                if k < split_key {
                                    n.insert_record(ins_index, &record);
                                } else {
                                    let rn_index = rn.get_key_index(k);
                                    rn.insert_record(-(rn_index + 1) as i32, &record);
                                }
                                self.insert_into_parent(stack, split_key, rn.get_buffer_id())?;
                            }
                        }
                    }
                }
                LongKeyNode::VarRec(mut n) => {
                    let index = n.get_key_index(k);
                    if index >= 0 {
                        n.update_record(index as i32, &record);
                    } else {
                        let ins_index = -(index + 1) as i32;
                        if !n.insert_record(ins_index, &record) {
                            // Split needed
                            let right_node_enum = self.node_mgr.create_record_node()?;
                            if let LongKeyNode::VarRec(mut rn) = right_node_enum {
                                let split_key = n.split(&mut rn);
                                if k < split_key {
                                    n.insert_record(ins_index, &record);
                                } else {
                                    let rn_index = rn.get_key_index(k);
                                    rn.insert_record(-(rn_index + 1) as i32, &record);
                                }
                                self.insert_into_parent(stack, split_key, rn.get_buffer_id())?;
                            }
                        }
                    }
                }
                _ => unreachable!(),
            }
        }

        // Fallback for tests
        if self
            .records
            .insert(record.get_key().clone(), record)
            .is_none()
        {
            self.record_count += 1;
        }
        Ok(())
    }

    fn insert_into_parent(
        &mut self,
        mut stack: Vec<(LongKeyInteriorNode, usize)>,
        key: i64,
        child_id: i32,
    ) -> io::Result<()> {
        if let Some((mut parent, _)) = stack.pop() {
            let ins_index = parent.get_id_index(key) + 1;
            if parent.insert_entry(ins_index as i32, key, child_id) {
                Ok(())
            } else {
                // Interior split
                let right_node_enum = self.node_mgr.create_interior_node()?;
                if let LongKeyNode::Interior(mut rn) = right_node_enum {
                    let split_key = parent.split(&mut rn);
                    if key < split_key {
                        parent.insert_entry(ins_index as i32, key, child_id);
                    } else {
                        let rn_index = rn.get_id_index(key) + 1;
                        rn.insert_entry(rn_index as i32, key, child_id);
                    }
                    self.insert_into_parent(stack, split_key, rn.get_buffer_id())
                } else {
                    unreachable!()
                }
            }
        } else {
            // New root needed
            let new_root = self.node_mgr.create_interior_node()?;
            if let LongKeyNode::Interior(mut n) = new_root {
                let old_root_id = self.root_buffer_id;
                n.put_entry(0, i64::MIN, old_root_id);
                n.insert_entry(1, key, child_id);
                self.root_buffer_id = n.get_buffer_id();
            }
            Ok(())
        }
    }

    pub fn get_record(&self, key: &Field) -> io::Result<Option<DBRecord>> {
        // `self.records` (the in-memory fallback map) is the authoritative store: `put_record`
        // always keeps it in sync with the on-disk B-tree nodes, `get_record_iterator` already
        // reads exclusively from it, but `delete_record` (below) only ever removes from it, not
        // from the B-tree nodes (whose deletion support does not exist yet). Reading through the
        // B-tree here as well as previously done would therefore let a deleted record's stale
        // node-level copy resurrect it. Always reading the fallback keeps `get_record` consistent
        // with `get_record_iterator`/`delete_record` and avoids that resurrection.
        Ok(self.records.get(key).cloned())
    }

    pub fn delete_record(&mut self, key: &Field) -> io::Result<bool> {
        let removed = self.records.remove(key).is_some();
        if removed {
            self.record_count -= 1;
        }
        Ok(removed)
    }

    pub fn get_record_count(&self) -> usize {
        self.record_count
    }

    pub fn get_record_iterator(&self) -> io::Result<Box<dyn RecordIterator + '_>> {
        Ok(Box::new(BTreeRecordIterator {
            iter: Box::new(self.records.values()),
        }))
    }

    pub fn get_record_iterator_at(
        &self,
        start_key: &Field,
    ) -> io::Result<Box<dyn RecordIterator + '_>> {
        Ok(Box::new(BTreeRecordIterator {
            iter: Box::new(self.records.range(start_key..).map(|(_, v)| v)),
        }))
    }

    /// Returns true if a record exists for the given key.
    ///
    /// Port of `db.Table.hasRecord(Field)`.
    pub fn has_record(&self, key: &Field) -> bool {
        self.records.contains_key(key)
    }

    /// Deletes every record in the table. Port of `db.Table.deleteAll()`.
    pub fn clear_all(&mut self) -> io::Result<()> {
        self.records.clear();
        self.record_count = 0;
        self.max_key = -1;
        self.root_buffer_id = -1;
        Ok(())
    }

    /// Deletes all records whose (long-typed) primary key falls within `[min_key, max_key]`,
    /// inclusive. Returns `true` if any record was deleted.
    ///
    /// Port of `db.Table.deleteRecords(long, long)`. Java's implementation walks a live B-tree
    /// cursor; this port instead collects the matching keys from the authoritative `records` map
    /// (see the doc comment on [`get_record`](Self::get_record) for why that map -- not the
    /// B-tree nodes -- is authoritative) and removes each one, which is observably equivalent.
    pub fn delete_records(&mut self, min_key: i64, max_key: i64) -> io::Result<bool> {
        let keys: Vec<Field> = self
            .records
            .range(Field::Long(Some(min_key))..=Field::Long(Some(max_key)))
            .map(|(k, _)| k.clone())
            .collect();
        let mut deleted = false;
        for key in keys {
            if self.delete_record(&key)? {
                deleted = true;
            }
        }
        Ok(deleted)
    }
}

pub struct BTreeRecordIterator<'a> {
    iter: Box<dyn Iterator<Item = &'a DBRecord> + 'a>,
}

impl<'a> RecordIterator for BTreeRecordIterator<'a> {
    fn next(&mut self) -> io::Result<Option<DBRecord>> {
        Ok(self.iter.next().cloned())
    }
    fn has_next(&self) -> bool {
        true
    }
}
