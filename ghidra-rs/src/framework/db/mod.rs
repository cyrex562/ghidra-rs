pub mod binary_coded_field;
pub mod binary_data_buffer;
pub mod binary_field;
pub mod boolean_field;
pub mod buffer;
pub mod buffer_mgr;
pub mod buffers;
pub mod byte_field;
pub mod chained_buffer;
pub mod constrained_forward_record_iterator;
pub mod converted_record_iterator;
pub mod database;
pub mod database_utils;
pub mod db_buffer;
pub mod db_buffer_impl;
pub mod db_change_set;
pub mod db_field_iterator;
pub mod db_file_listener;
pub mod db_handle;
pub mod db_initializer;
pub mod db_listener;
pub mod db_parms;
pub mod db_rollback_exception;
pub mod field;
pub mod field_index_table;
pub mod field_key_interior_node;
pub mod field_key_node;
pub mod field_key_record_node;
pub mod fixed_field;
pub mod fixed_field10;
pub mod fixed_key_fixed_rec_node;
pub mod fixed_key_interior_node;
pub mod fixed_key_node;
pub mod fixed_key_record_node;
pub mod fixed_key_var_rec_node;
pub mod fixed_rec_node;
pub mod illegal_field_access_exception;
pub mod index_field;
pub mod index_table;
pub mod int_field;
pub mod interior_node;
pub mod key_to_record_iterator;
pub mod legacy_index_field;
pub mod long_field;
pub mod long_key_record_node;
pub mod master_table;
pub mod no_transaction_exception;
pub mod nodes;
pub mod object_storage_adapter_db;
pub mod primitive_field;
pub mod record;
pub mod record_node;
pub mod record_translator;
pub mod recovery_db_test;
pub mod schema;
pub mod short_field;
pub mod sparse_record;
pub mod string_field;
pub mod read_only_database;
pub mod table;
pub mod table_record;
pub mod table_statistics;
pub mod terminated_transaction_exception;
pub mod test_speed;
pub mod transaction;
pub mod translated_record_iterator;
pub mod util;
pub mod var_key_interior_node;
pub mod var_key_node;
pub mod var_key_record_node;
pub mod var_rec_node;

pub use binary_coded_field::BinaryCodedField;
pub use binary_data_buffer::BinaryDataBuffer;
pub use binary_field::BinaryField;
pub use boolean_field::BooleanField;
pub use buffer::{Buffer, DataBuffer};
pub use buffer_mgr::BufferMgr;
pub use buffers::{BlockStream, BufferFile, LocalBufferFile};
pub use byte_field::ByteField;
pub use chained_buffer::ChainedBuffer;
pub use constrained_forward_record_iterator::ConstrainedForwardRecordIterator;
pub use converted_record_iterator::ConvertedRecordIterator;
pub use database::{Database, OpenError};
pub use database_utils::DatabaseUtils;
pub use db_buffer::DBBuffer;
pub use db_buffer_impl::DBBufferImpl;
pub use db_change_set::DBChangeSet;
pub use db_field_iterator::DBFieldIterator;
pub use db_file_listener::DBFileListener;
pub use db_handle::DBHandle;
pub use db_initializer::DBInitializer;
pub use db_listener::DBListener;
pub use db_parms::DBParms;
pub use db_rollback_exception::DBRollbackException;
pub use field::{Field, FieldType, UnsupportedFieldException};
pub use field_index_table::FieldIndexTable;
pub use field_key_interior_node::FieldKeyInteriorNode;
pub use field_key_node::FieldKeyNode;
pub use field_key_record_node::FieldKeyRecordNode;
pub use fixed_field::FixedField;
pub use fixed_field10::FixedField10;
pub use fixed_key_fixed_rec_node::FixedKeyFixedRecNode;
pub use fixed_key_interior_node::FixedKeyInteriorNode;
pub use fixed_key_node::FixedKeyNode;
pub use fixed_key_record_node::FixedKeyRecordNode;
pub use fixed_key_var_rec_node::FixedKeyVarRecNode;
pub use fixed_rec_node::FixedRecNode;
pub use illegal_field_access_exception::IllegalFieldAccessException;
pub use index_field::{IndexField, MAX_INDEX_FIELD_LENGTH};
pub use int_field::IntField;
pub use interior_node::InteriorNode;
pub use key_to_record_iterator::KeyToRecordIterator;
pub use legacy_index_field::LegacyIndexField;
pub use long_field::LongField;
pub use long_key_record_node::LongKeyRecordNode;
pub use no_transaction_exception::NoTransactionException;
pub use object_storage_adapter_db::ObjectStorageAdapterDB;
pub use primitive_field::PrimitiveField;
pub use record::DBRecord;
pub use record_node::RecordNode;
pub use record_translator::RecordTranslator;
pub use recovery_db_test::RecoveryDbTest;
pub use schema::Schema;
pub use short_field::ShortField;
pub use sparse_record::SparseRecord;
pub use string_field::StringField;
pub use table::Table;
pub use table_record::TableRecord;
pub use table_statistics::TableStatistics;
pub use terminated_transaction_exception::TerminatedTransactionException;
pub use transaction::{EndTransaction, Transaction};
pub use translated_record_iterator::TranslatedRecordIterator;
pub use var_key_interior_node::VarKeyInteriorNode;
pub use var_key_node::VarKeyNode;
pub use var_key_record_node::VarKeyRecordNode;
pub use var_rec_node::VarRecNode;

/// Iterate over data records within a table.
///
/// Port of `db.RecordIterator`. Java's interface also declares `hasPrevious()`, `previous()` and
/// `delete()`; this trait originally modeled only the forward-iteration half (`next`/`has_next`),
/// which is all most implementors in this port need. `has_previous`/`previous`/`delete` were
/// added later, as default methods, specifically so existing implementors (which only provide
/// `next`/`has_next`) keep compiling unchanged: the defaults report "nothing available"/"not
/// deleted" rather than requiring every call site to opt in. Implementors that back a genuinely
/// bidirectional, mutable source (e.g. `AddressKeyRecordIterator` in
/// `program::database::map::address_key_record_iterator`) should override all three to match
/// Java's real contract.
pub trait RecordIterator {
    fn next(&mut self) -> std::io::Result<Option<DBRecord>>;
    fn has_next(&self) -> bool;

    /// Return true if a Record is available in the reverse direction.
    ///
    /// Defaults to `false`: see the trait-level doc comment.
    fn has_previous(&self) -> std::io::Result<bool> {
        Ok(false)
    }

    /// Return the previous Record or `None` if one is not available.
    ///
    /// Defaults to `Ok(None)`: see the trait-level doc comment.
    fn previous(&mut self) -> std::io::Result<Option<DBRecord>> {
        Ok(None)
    }

    /// Delete the last Record read via [`next`](Self::next) or [`previous`](Self::previous).
    /// Returns true if the record was successfully deleted.
    ///
    /// Defaults to `Ok(false)`: see the trait-level doc comment.
    fn delete(&mut self) -> std::io::Result<bool> {
        Ok(false)
    }
}

/// Bidirectional iterator over `i64` key values within a database table.
///
/// All methods may return `Err` if an I/O error occurs. `next` and `previous`
/// additionally return `Err` when no further value is available (analogous to
/// Java's `NoSuchElementException`).
pub trait DBLongIterator {
    /// Return `true` if a value is available in the forward direction.
    fn has_next(&mut self) -> std::io::Result<bool>;

    /// Return `true` if a value is available in the reverse direction.
    fn has_previous(&mut self) -> std::io::Result<bool>;

    /// Return the next `i64` value.
    ///
    /// Returns `Err(ErrorKind::Other)` if no next value is available.
    fn next(&mut self) -> std::io::Result<i64>;

    /// Return the previous `i64` value.
    ///
    /// Returns `Err(ErrorKind::Other)` if no previous value is available.
    fn previous(&mut self) -> std::io::Result<i64>;

    /// Delete the last record(s) associated with the last value read via `next` or `previous`.
    ///
    /// Returns `true` if the record(s) were successfully deleted.
    fn delete(&mut self) -> std::io::Result<bool>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, RwLock};

    #[test]
    fn test_record_basic() {
        let schema = Arc::new(Schema::new(
            1,
            FieldType::Long,
            "ID".to_string(),
            vec![FieldType::Int, FieldType::String],
            vec!["Count".to_string(), "Name".to_string()],
            vec![],
        ));

        let mut record = DBRecord::new(schema.clone(), Field::Long(Some(100)));
        assert_eq!(record.get_key().get_long_value(), 100);

        record.set_field(0, Field::Int(Some(5)));
        record.set_field(1, Field::String(Some("Test".to_string())));

        assert_eq!(record.get_field(0).get_int_value(), 5);
        assert_eq!(record.get_field(1).get_string_value(), Some("Test"));
        assert!(record.is_dirty());
    }

    #[test]
    fn test_field_serialization() {
        let mut buf = DataBuffer::new(1, 100);
        let f1 = Field::Int(Some(1234));
        let f2 = Field::String(Some("Ghidra".to_string()));
        let f3 = Field::String(None);

        let off1 = f1.write(&mut buf, 0);
        let off2 = f2.write(&mut buf, off1 as usize);
        let _off3 = f3.write(&mut buf, off2 as usize);

        let (r1, len1) = Field::read(&buf, 0, FieldType::Int);
        let (r2, len2) = Field::read(&buf, len1, FieldType::String);
        let (r3, len3) = Field::read(&buf, len1 + len2, FieldType::String);

        assert_eq!(r1, f1);
        assert_eq!(r2, f2);
        assert_eq!(r3, f3);
        assert_eq!(len1, 4);
        assert_eq!(len2, 4 + 6);
        assert_eq!(len3, 4);
    }

    #[test]
    fn test_db_handle_creation() {
        let handle = DBHandle::new().unwrap();
        assert_eq!(handle.get_buffer_mgr().read().unwrap().buffer_count(), 1); // Buffer 0 for DBParms
    }

    #[test]
    fn test_db_table_operations() {
        let mut handle = DBHandle::new().unwrap();
        let schema = Arc::new(Schema::new(
            1,
            FieldType::Long,
            "ID".to_string(),
            vec![FieldType::Int],
            vec!["Value".to_string()],
            vec![],
        ));

        {
            let table = handle
                .create_table("MyTable".to_string(), schema.clone())
                .unwrap();
            let mut record = DBRecord::new(schema.clone(), Field::Long(Some(1)));
            record.set_field(0, Field::Int(Some(42)));
            table.write().unwrap().put_record(record).unwrap();
        }

        let table = handle.get_table("MyTable").unwrap();
        // Fallback size doesn't reflect BTree size if we count from fallback. We should update get_record_count
        let record = table
            .read()
            .unwrap()
            .get_record(&Field::Long(Some(1)))
            .unwrap()
            .unwrap();
        assert_eq!(record.get_field(0).get_int_value(), 42);
    }

    #[test]
    fn test_local_buffer_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("test.gbf");

        {
            let mut lbf = LocalBufferFile::create(file_path.clone(), 1024).unwrap();
            lbf.set_parameter("TestParam", 42);
            let mut buf = DataBuffer::new(100, 1024);
            buf.get_data_mut()[0] = 0xAA;
            lbf.put(&buf, 0).unwrap();
            lbf.close().unwrap();
        }

        {
            let lbf = LocalBufferFile::open(file_path, true).unwrap();
            assert_eq!(lbf.get_parameter("TestParam"), Some(42));
            assert_eq!(lbf.get_index_count(), 1);
            let buf = lbf.get(0).unwrap();
            assert_eq!(buf.get_id(), 100);
            assert_eq!(buf.get_data()[0], 0xAA);
        }
    }

    #[test]
    fn test_chained_buffer_basic() {
        let buffer_mgr = Arc::new(RwLock::new(BufferMgr::new(128)));
        let mut cb = ChainedBuffer::new(200, false, None, 0, buffer_mgr.clone()).unwrap();
        assert_eq!(cb.length(), 200);

        let data = vec![0x42u8; 200];
        cb.put(0, &data);

        let mut read_data = vec![0u8; 200];
        cb.get(0, &mut read_data);
        assert_eq!(data, read_data);

        cb.put_int(10, 0x12345678);
        assert_eq!(cb.get_int(10), 0x12345678);
    }

    #[test]
    fn test_chained_buffer_obfuscation() {
        let buffer_mgr = Arc::new(RwLock::new(BufferMgr::new(128)));
        let mut cb = ChainedBuffer::new(200, true, None, 0, buffer_mgr.clone()).unwrap();

        let data = vec![0xAAu8; 200];
        cb.put(0, &data);

        let mut read_data = vec![0u8; 200];
        cb.get(0, &mut read_data);
        assert_eq!(data, read_data);

        // Verify it's actually obfuscated in the underlying buffer
        let bm = buffer_mgr.read().unwrap();
        let buf0_arc = bm.get_buffer(cb.get_id()).unwrap();
        let buf0 = buf0_arc.read().unwrap();
        // The first byte of data in first buffer should NOT be 0xAA if obfuscated
        // data_base_offset for non-indexed is 5 (1+4)
        assert_ne!(buf0.get_byte(5), 0xAA);
    }

    #[test]
    fn test_chained_buffer_split_append() {
        let buffer_mgr = Arc::new(RwLock::new(BufferMgr::new(128)));
        let mut cb1 = ChainedBuffer::new(100, false, None, 0, buffer_mgr.clone()).unwrap();
        let data1 = vec![0x11u8; 100];
        cb1.put(0, &data1);

        let cb2 = cb1.split(60).unwrap();
        assert_eq!(cb1.length(), 60);
        assert_eq!(cb2.length(), 40);

        let mut read1 = vec![0u8; 60];
        cb1.get(0, &mut read1);
        assert_eq!(read1, vec![0x11u8; 60]);

        let mut read2 = vec![0u8; 40];
        cb2.get(0, &mut read2);
        assert_eq!(read2, vec![0x11u8; 40]);

        cb1.append(cb2).unwrap();
        assert_eq!(cb1.length(), 100);
        let mut read_all = vec![0u8; 100];
        cb1.get(0, &mut read_all);
        assert_eq!(read_all, data1);
    }

    #[test]
    fn test_chained_buffer_grow_shrink() {
        let buffer_mgr = Arc::new(RwLock::new(BufferMgr::new(128)));
        // Start small (non-indexed)
        let mut cb = ChainedBuffer::new(50, false, None, 0, buffer_mgr.clone()).unwrap();
        cb.put(0, &[0xAA; 50]);

        // Grow to indexed (data_space is 128 - 5 = 123, but indexed data_space is 128 - 1 = 127)
        // Wait, if I grow it past 123 it should become indexed.
        cb.set_size(200, true).unwrap();
        assert_eq!(cb.length(), 200);

        let mut read = vec![0u8; 50];
        cb.get(0, &mut read);
        assert_eq!(read, vec![0xAAu8; 50]);

        // Shrink back to non-indexed
        cb.set_size(50, true).unwrap();
        assert_eq!(cb.length(), 50);
        let mut read2 = vec![0u8; 50];
        cb.get(0, &mut read2);
        assert_eq!(read2, vec![0xAAu8; 50]);
    }

    // --- DBLongIterator tests ---

    struct VecLongIterator {
        values: Vec<i64>,
        pos: isize,
        last_dir: Option<bool>, // true = forward, false = backward
        deleted: Vec<bool>,
    }

    impl VecLongIterator {
        fn new(values: Vec<i64>) -> Self {
            let len = values.len();
            Self { values, pos: -1, last_dir: None, deleted: vec![false; len] }
        }
    }

    impl DBLongIterator for VecLongIterator {
        fn has_next(&mut self) -> std::io::Result<bool> {
            let next = self.pos + 1;
            Ok(next < self.values.len() as isize)
        }

        fn has_previous(&mut self) -> std::io::Result<bool> {
            Ok(self.pos >= 0)
        }

        fn next(&mut self) -> std::io::Result<i64> {
            let next = self.pos + 1;
            if next >= self.values.len() as isize {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "no next element"));
            }
            self.pos = next;
            self.last_dir = Some(true);
            Ok(self.values[self.pos as usize])
        }

        fn previous(&mut self) -> std::io::Result<i64> {
            if self.pos < 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "no previous element"));
            }
            let val = self.values[self.pos as usize];
            self.last_dir = Some(false);
            self.pos -= 1;
            Ok(val)
        }

        fn delete(&mut self) -> std::io::Result<bool> {
            let idx = match self.last_dir {
                Some(true) => self.pos as usize,
                Some(false) => (self.pos + 1) as usize,
                None => return Ok(false),
            };
            if idx < self.deleted.len() && !self.deleted[idx] {
                self.deleted[idx] = true;
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }

    #[test]
    fn test_db_long_iterator_forward() {
        let mut it = VecLongIterator::new(vec![10, 20, 30]);
        assert!(it.has_next().unwrap());
        assert!(!it.has_previous().unwrap());
        assert_eq!(it.next().unwrap(), 10);
        assert_eq!(it.next().unwrap(), 20);
        assert_eq!(it.next().unwrap(), 30);
        assert!(!it.has_next().unwrap());
    }

    #[test]
    fn test_db_long_iterator_backward() {
        let mut it = VecLongIterator::new(vec![10, 20, 30]);
        it.next().unwrap();
        it.next().unwrap();
        it.next().unwrap();
        assert_eq!(it.previous().unwrap(), 30);
        assert_eq!(it.previous().unwrap(), 20);
        assert_eq!(it.previous().unwrap(), 10);
        assert!(!it.has_previous().unwrap());
    }

    #[test]
    fn test_db_long_iterator_next_exhausted_returns_err() {
        let mut it = VecLongIterator::new(vec![1]);
        it.next().unwrap();
        assert!(it.next().is_err());
    }

    #[test]
    fn test_db_long_iterator_previous_exhausted_returns_err() {
        let mut it = VecLongIterator::new(vec![1]);
        assert!(it.previous().is_err());
    }

    #[test]
    fn test_db_long_iterator_delete() {
        let mut it = VecLongIterator::new(vec![10, 20, 30]);
        it.next().unwrap();
        assert!(it.delete().unwrap());
        assert!(!it.delete().unwrap()); // already deleted
    }

    #[test]
    fn test_db_long_iterator_empty() {
        let mut it = VecLongIterator::new(vec![]);
        assert!(!it.has_next().unwrap());
        assert!(!it.has_previous().unwrap());
        assert!(it.next().is_err());
        assert!(it.previous().is_err());
    }
}
