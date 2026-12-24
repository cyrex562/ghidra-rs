use super::buffer::Buffer;
use super::buffer_mgr::BufferMgr;
use super::buffers::{BufferFile, LocalBufferFile};
use super::chained_buffer::ChainedBuffer;
use super::db_buffer::DBBuffer;
use super::db_buffer_impl::DBBufferImpl;
use super::db_parms::DBParms;
use super::master_table::MasterTable;
use super::schema::Schema;
use super::table::Table;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;
use std::io;
use std::path::Path;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use super::read_only_database::{ReadOnlyDatabase, ReadOnlyDatabaseError};
use thiserror::Error;

/// Error type returned by [`DBHandle::save_as`], combining the checked exceptions declared on
/// `DBHandle.saveAs(File, boolean, TaskMonitor)` (`IOException`, `CancelledException`).
#[derive(Error, Debug)]
pub enum SaveAsError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Cancelled(#[from] CancelledException),
}

/// The database file a [`DBHandle`] opened with [`DBHandle::open_read_only_file`] serves its
/// tables from. Each table is read into the handle's table model the first time it is asked for.
struct FileBacking {
    database: ReadOnlyDatabase,
    loaded: Mutex<HashMap<String, Arc<RwLock<Table>>>>,
}

pub struct DBHandle {
    pub buffer_mgr: Arc<RwLock<BufferMgr>>,
    db_parms: DBParms,
    master_table: MasterTable,
    file_backing: Option<FileBacking>,
}

fn read_error_to_io(error: ReadOnlyDatabaseError) -> io::Error {
    match error {
        ReadOnlyDatabaseError::Io(e) => e,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

impl DBHandle {
    /// Opens the raw buffer file at `path` (`LocalBufferFile`, such as the `.fidbf` databases
    /// shipped with Ghidra) read-only. Mirrors `new DBHandle(File)` for a file opened without
    /// update access.
    ///
    /// # Errors
    /// An [`io::Error`] if the file cannot be read or is not a database this port reads (see
    /// [`ReadOnlyDatabase`]).
    pub fn open_read_only_file(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::with_file_backing(ReadOnlyDatabase::open_buffer_file(path).map_err(read_error_to_io)?)
    }

    /// Opens the packed database file at `path` (`ItemSerializer`'s header followed by the
    /// zipped buffer file, what `PackedDatabase.open` unpacks) read-only.
    ///
    /// # Errors
    /// An [`io::Error`] if the file cannot be read or is not a database this port reads.
    pub fn open_packed_read_only(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::with_file_backing(ReadOnlyDatabase::open_packed(path).map_err(read_error_to_io)?)
    }

    fn with_file_backing(database: ReadOnlyDatabase) -> io::Result<Self> {
        let mut handle = Self::new()?;
        handle.file_backing = Some(FileBacking { database, loaded: Mutex::new(HashMap::new()) });
        Ok(handle)
    }

    /// True if the database has a table named `name`. For a file-backed database this reads only
    /// the master table's schema, not the table's records.
    pub fn has_table(&self, name: &str) -> bool {
        if self.master_table.get_table(name).is_some() {
            return true;
        }
        self.file_backing.as_ref().is_some_and(|b| b.database.schema(name).is_some())
    }

    /// The table named `name`, `Ok(None)` when there is no such table. Mirrors
    /// `DBHandle.getTable(String)`, which reads a file-backed database's table from the file.
    ///
    /// # Errors
    /// An [`io::Error`] if the table's pages in the file are malformed or of a kind this port
    /// does not read.
    pub fn open_table(&self, name: &str) -> io::Result<Option<Arc<RwLock<Table>>>> {
        if let Some(table) = self.master_table.get_table(name) {
            return Ok(Some(table));
        }
        let Some(backing) = &self.file_backing else { return Ok(None) };
        let mut loaded = backing.loaded.lock().unwrap();
        if let Some(table) = loaded.get(name) {
            return Ok(Some(Arc::clone(table)));
        }
        let Some(records) = backing.database.records(name).map_err(read_error_to_io)? else {
            return Ok(None);
        };
        let table_schema = backing.database.schema(name).expect("a table with records has a schema");
        let schema = Arc::new(table_schema.to_schema());
        let records = records.iter().map(|r| r.to_db_record(&schema)).collect();
        let table = Arc::new(RwLock::new(Table::with_records(
            name.to_string(),
            schema,
            Arc::clone(&self.buffer_mgr),
            records,
        )));
        loaded.insert(name.to_string(), Arc::clone(&table));
        Ok(Some(table))
    }

    pub fn new() -> io::Result<Self> {
        let mut buffer_mgr = BufferMgr::new(BufferMgr::DEFAULT_BUFFER_SIZE);
        let mut db_parms = DBParms::new(&mut buffer_mgr, true)?;
        db_parms.set(
            &mut buffer_mgr,
            DBParms::MASTER_TABLE_ROOT_BUFFER_ID_PARM,
            -1,
        )?;

        let buffer_mgr = Arc::new(RwLock::new(buffer_mgr));
        Ok(Self {
            master_table: MasterTable::new(buffer_mgr.clone()),
            buffer_mgr,
            db_parms,
            file_backing: None,
        })
    }

    pub fn get_buffer_mgr(&self) -> Arc<RwLock<BufferMgr>> {
        self.buffer_mgr.clone()
    }

    pub fn get_db_parms(&self) -> &DBParms {
        &self.db_parms
    }

    pub fn create_table(
        &mut self,
        name: String,
        schema: Arc<Schema>,
    ) -> io::Result<Arc<RwLock<Table>>> {
        let bm = self.buffer_mgr.clone();
        self.master_table
            .create_table(name, schema, bm)
            .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "Table already exists"))
    }

    pub fn get_table(&self, name: &str) -> Option<Arc<RwLock<Table>>> {
        self.open_table(name).ok().flatten()
    }

    pub fn delete_table(&mut self, name: &str) -> bool {
        self.master_table.delete_table(name)
    }

    /// Creates a new [`DBBuffer`] of the given length (zero-initialized), backed by a real
    /// [`ChainedBuffer`] over this handle's [`BufferMgr`]. Mirrors `DBHandle.createBuffer(int)`.
    pub fn create_buffer(&mut self, length: usize) -> io::Result<Box<dyn DBBuffer>> {
        let chained = ChainedBuffer::new(length, false, None, 0, self.buffer_mgr.clone())?;
        Ok(Box::new(DBBufferImpl::new(chained)))
    }

    /// Returns the [`DBBuffer`] previously created with the given first-buffer id. Mirrors
    /// `DBHandle.getBuffer(int)`.
    pub fn get_buffer(&self, buffer_id: i32) -> io::Result<Box<dyn DBBuffer>> {
        let chained = ChainedBuffer::from_existing(self.buffer_mgr.clone(), buffer_id, None, 0)?;
        Ok(Box::new(DBBufferImpl::new(chained)))
    }

    /// Write the current contents of this handle's buffers out to a new [`LocalBufferFile`] at
    /// `path`.
    ///
    /// This is a minimal, `RecoveryMgr`-driven port of `DBHandle.saveAs(File, boolean,
    /// TaskMonitor)`: `crate::framework::db::buffer_mgr::BufferMgr` is an in-memory-only,
    /// reduced stand-in for Java's real (disk-backed, checkpointed) `db.buffers.BufferMgr` --
    /// see `super::buffers::recovery_mgr`'s module doc for the full context -- so this method
    /// only implements the one thing `RecoveryMgr::start_snapshot`'s change-set-persistence path
    /// actually needs: copying every currently-allocated buffer verbatim into a freshly created
    /// buffer file. It deliberately does not implement the full `saveAs` contract (buffer
    /// compaction, checkpoint/version history, re-pointing this handle's own storage at the new
    /// file when `associate_with_new_file` is set, etc.); `associate_with_new_file` is accepted
    /// for signature fidelity but otherwise unused.
    pub fn save_as(
        &self,
        path: &Path,
        _associate_with_new_file: bool,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), SaveAsError> {
        monitor.check_cancelled()?;
        let bm = self.buffer_mgr.read().unwrap();
        let mut out = LocalBufferFile::create(path.to_path_buf(), bm.get_buffer_size())?;
        for id in 0..bm.buffer_count() as i32 {
            monitor.check_cancelled()?;
            if let Ok(buf_arc) = bm.get_buffer(id) {
                let buf = buf_arc.read().unwrap();
                out.put(&buf, id)?;
            }
        }
        out.close()?;
        Ok(())
    }
}

#[cfg(test)]
mod save_as_tests {
    use super::*;

    #[test]
    fn save_as_copies_all_allocated_buffers_to_a_fresh_file() {
        let dbh = DBHandle::new().unwrap();
        // DBHandle::new() already allocates buffer 0 for DBParms.
        {
            let bm = dbh.buffer_mgr.write().unwrap();
            assert_eq!(bm.buffer_count(), 1);
        }

        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("saved.db");
        let monitor = crate::util::task::DummyMonitor;
        dbh.save_as(&out_path, true, &monitor).unwrap();

        assert!(out_path.exists());
        let mut reopened = LocalBufferFile::open(out_path, true).unwrap();
        assert_eq!(reopened.get_index_count(), 1);
        // Buffer 0 (DBParms) starts with its CHAINED_BUFFER_DATA_NODE marker byte.
        let buf0 = reopened.get(0).unwrap();
        assert_eq!(buf0.get_byte(0), 9);
        reopened.close().unwrap();
    }

    #[test]
    fn save_as_reports_cancellation() {
        struct AlwaysCancelled;
        impl TaskMonitor for AlwaysCancelled {
            fn is_cancelled(&self) -> bool {
                true
            }
            fn set_show_progress_value(&self, _show: bool) {}
            fn set_message(&self, _message: &str) {}
            fn get_message(&self) -> String {
                String::new()
            }
            fn set_progress(&self, _value: i64) {}
            fn initialize(&self, _max: i64) {}
            fn set_maximum(&self, _max: i64) {}
            fn get_maximum(&self) -> i64 {
                0
            }
            fn set_indeterminate(&self, _indeterminate: bool) {}
            fn is_indeterminate(&self) -> bool {
                false
            }
            fn check_cancelled(&self) -> Result<(), CancelledException> {
                Err(CancelledException::default())
            }
            fn increment_progress(&self, _amount: i64) {}
            fn get_progress(&self) -> i64 {
                0
            }
            fn cancel(&self) {}
            fn add_cancelled_listener(&self, _listener: Box<dyn crate::util::task::CancelledListener>) {}
            fn remove_cancelled_listener(&self, _listener: &dyn crate::util::task::CancelledListener) {}
            fn set_cancel_enabled(&self, _enabled: bool) {}
            fn is_cancel_enabled(&self) -> bool {
                true
            }
            fn clear_cancelled(&self) {}
        }

        let dbh = DBHandle::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("saved.db");
        let err = dbh.save_as(&out_path, true, &AlwaysCancelled).unwrap_err();
        assert!(matches!(err, SaveAsError::Cancelled(_)));
    }
}

#[cfg(test)]
mod read_only_file_tests {
    use super::*;
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution;

    #[test]
    fn a_missing_file_does_not_open() {
        assert!(DBHandle::open_read_only_file("/nonexistent/none.fidbf").is_err());
    }

    #[test]
    fn a_file_that_is_not_a_buffer_file_does_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("junk.db");
        std::fs::write(&path, b"junk").unwrap();
        assert!(DBHandle::open_read_only_file(&path).is_err());
    }

    #[test]
    fn tables_of_a_shipped_database_load_lazily_from_the_file() {
        let Some(dist) = ghidra_distribution() else {
            eprintln!("skipped: no Ghidra distribution (set GHIDRA_RS_GHIDRA_DIST)");
            return;
        };
        let path = dist.join("Ghidra/Features/FunctionID/data/vs2019_x64.fidbf");
        let handle = DBHandle::open_read_only_file(&path).expect("open the shipped database");
        let strings = handle.open_table("Strings Table").unwrap().expect("strings table");
        assert!(strings.read().unwrap().get_record_count() > 1000);
        // a second request gives the table already loaded
        let again = handle.open_table("Strings Table").unwrap().unwrap();
        assert!(Arc::ptr_eq(&strings, &again));
        assert!(handle.open_table("No Such Table").unwrap().is_none());
        assert!(handle.get_table("Functions Table").is_some());
    }
}
