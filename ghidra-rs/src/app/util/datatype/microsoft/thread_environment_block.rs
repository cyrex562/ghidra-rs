//! Port of `ghidra.app.util.datatype.microsoft.ThreadEnvironmentBlock`: lays the Windows Thread
//! Environment Block (TEB) down as an initialized memory block of named, typed fields, and points
//! the `FS`/`GS` segment base at it.
//!
//! The TEB is a series of symbols and primitive data types on a `tdb` block
//! ([`create_blocks_and_symbols`](ThreadEnvironmentBlock::create_blocks_and_symbols)); the fields
//! each Windows version has are chosen by [`WinVersion`]. The caller sets the block's address with
//! [`set_address`](ThreadEnvironmentBlock::set_address) first, and finishes with
//! [`set_register_value`](ThreadEnvironmentBlock::set_register_value).
//!
//! # Not ported
//!
//! * `createBlockAndStructure` (the TEB as a single `TEB` structure on an uninitialized block) and
//!   its `LayDownStructure`: nothing calls it (the analyzer uses the flat layout), and it needs
//!   `Structure.insertAtOffset`/`replaceAtOffset`.
//! * `clearBlock`'s deletion of the existing block's symbols (the ported symbol table has no
//!   `Symbol.delete`); only its code units are cleared.
//! * `markDataAsConstant`: a listing's data carries no per-data settings, so the `Self` field is
//!   not marked constant (its value is still in the block's bytes).
//! * The `TODO` fields of the Java source (`StaticUnicodeString`, `TlsLinks` as `LIST_ENTRY`) stay
//!   as the Java lays them down: a `StaticUnicodeBuffer` array and the two `TlsLinks` pointers.

use std::io::Cursor;
use std::sync::Arc;

use thiserror::Error;

use crate::app::util::datatype::microsoft::guid_data_type::GuidDataType;
use crate::program::model::address::{Address, AddressSpace};
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::boolean_data_type::BooleanDataType;
use crate::program::model::data::char_data_type::CharDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::pointer32_data_type::Pointer32DataType;
use crate::program::model::data::pointer64_data_type::Pointer64DataType;
use crate::program::model::data::qword_data_type::QWordDataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::data::unsigned_char_data_type::UnsignedCharDataType;
use crate::program::model::data::unsigned_long_long_data_type::UnsignedLongLongDataType;
use crate::program::model::data::unsigned_short_data_type::UnsignedShortDataType;
use crate::program::model::data::void_data_type::VoidDataType;
use crate::program::model::data::wide_char16_data_type::WideChar16DataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::lang::Language;
use crate::program::model::listing::{Program, ProgramContext};
use crate::program::model::mem::memory::CreateBlockError;
use crate::program::model::symbol::SourceType;
use crate::util::msg::Msg;
use crate::util::task::DummyMonitor;

/// Port of `ThreadEnvironmentBlock.BLOCK_NAME`.
pub const BLOCK_NAME: &str = "tdb";

/// Why the TEB could not be created (Java's `MemoryConflictException`, `LockException`,
/// `IllegalArgumentException`, `AddressOverflowException` and `CancelledException`).
#[derive(Debug, Error)]
pub enum TebError {
    /// A `tdb` block exists that is not the block this TEB needs.
    #[error("Incompatible {BLOCK_NAME} block exists")]
    IncompatibleBlock,
    /// The TEB address was not set, or the program has no memory, address factory or listing.
    #[error("{0}")]
    Program(String),
    /// The block could not be created.
    #[error(transparent)]
    CreateBlock(#[from] CreateBlockError),
}

/// The storage key of `MutabilitySettingsDefinition`, which `markDataAsConstant` looks for among a
/// data type's settings definitions.
const MUTABILITY_KEY: &str = "mutability";
use crate::program::model::data::mutability_settings_definition::CONSTANT as MUTABILITY_CONSTANT;

/// Port of `ThreadEnvironmentBlock.WinVersion`: a Windows release by name and by ordinal. The
/// most significant 1 or 2 digits of the ordinal specify the major release, the least significant
/// 4 digits the minor release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WinVersion {
    /// `WIN_3_10(30010, "Windows 3.10")`.
    Win3_10,
    /// `WIN_3_50(30050, "Windows 3.50")`.
    Win3_50,
    /// `WIN_95(40000, "Windows 95")`.
    Win95,
    /// `WIN_2000(50000, "Windows 2000")`.
    Win2000,
    /// `WIN_XP(50001, "Windows XP")`.
    WinXp,
    /// `WIN_VISTA(60000, "Windows Vista")`.
    WinVista,
    /// `WIN_7(60001, "Windows 7")`.
    Win7,
    /// `WIN_10(100000, "Windows 10")`.
    Win10,
    /// `WIN_LATEST(101900, "Latest")`.
    WinLatest,
}

impl WinVersion {
    /// Every version, in declaration order (Java's `values()`).
    pub const ALL: [WinVersion; 9] = [
        WinVersion::Win3_10,
        WinVersion::Win3_50,
        WinVersion::Win95,
        WinVersion::Win2000,
        WinVersion::WinXp,
        WinVersion::WinVista,
        WinVersion::Win7,
        WinVersion::Win10,
        WinVersion::WinLatest,
    ];

    /// `getOrder()`.
    pub fn get_order(self) -> i32 {
        match self {
            WinVersion::Win3_10 => 30010,
            WinVersion::Win3_50 => 30050,
            WinVersion::Win95 => 40000,
            WinVersion::Win2000 => 50000,
            WinVersion::WinXp => 50001,
            WinVersion::WinVista => 60000,
            WinVersion::Win7 => 60001,
            WinVersion::Win10 => 100000,
            WinVersion::WinLatest => 101900,
        }
    }

    /// `toString()`: the display name.
    pub fn display_name(self) -> &'static str {
        match self {
            WinVersion::Win3_10 => "Windows 3.10",
            WinVersion::Win3_50 => "Windows 3.50",
            WinVersion::Win95 => "Windows 95",
            WinVersion::Win2000 => "Windows 2000",
            WinVersion::WinXp => "Windows XP",
            WinVersion::WinVista => "Windows Vista",
            WinVersion::Win7 => "Windows 7",
            WinVersion::Win10 => "Windows 10",
            WinVersion::WinLatest => "Latest",
        }
    }

    /// The version whose [`display_name`](Self::display_name) is `name`.
    pub fn from_display_name(name: &str) -> Option<WinVersion> {
        WinVersion::ALL.into_iter().find(|v| v.display_name() == name)
    }
}

impl std::fmt::Display for WinVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.display_name())
    }
}

/// The primitive data types the TEB's fields use (`setupDataTypes`).
struct TebTypes {
    dword_size: Arc<dyn DataType>,
    dword: Arc<dyn DataType>,
    pvoid: Arc<dyn DataType>,
    ulong_ptr: Arc<dyn DataType>,
    ulonglong: Arc<dyn DataType>,
    ulong: Arc<dyn DataType>,
    long: Arc<dyn DataType>,
    ushort: Arc<dyn DataType>,
    char_: Arc<dyn DataType>,
    uchar: Arc<dyn DataType>,
    wchar: Arc<dyn DataType>,
    boolean: Arc<dyn DataType>,
    handle: Arc<dyn DataType>,
    guid: Arc<dyn DataType>,
    client_id: Arc<dyn DataType>,
}

/// One field of the TEB: its offset in the 32-bit and 64-bit layouts (`-1`: the field is not in
/// that layout), name and data type.
struct Entry {
    off32: i32,
    off64: i32,
    name: &'static str,
    data_type: Arc<dyn DataType>,
}

/// Port of `ThreadEnvironmentBlock`.
pub struct ThreadEnvironmentBlock {
    win_version: i32,
    is_64_bit: bool,
    teb_address: Option<Address>,
    block_size: i32,
    types: TebTypes,
}

impl ThreadEnvironmentBlock {
    /// Port of `ThreadEnvironmentBlock(Program, WinVersion)`: the TEB of a 64-bit layout when the
    /// program's language id says `64`.
    pub fn new(program: &dyn Program, version: WinVersion) -> Self {
        Self::for_language(&program.get_language_id(), version)
    }

    /// As [`new`](Self::new) for a program of language `language_id`.
    pub fn for_language(language_id: &str, version: WinVersion) -> Self {
        let is_64_bit = language_id.contains("64");
        ThreadEnvironmentBlock {
            win_version: version.get_order(),
            is_64_bit,
            teb_address: None,
            block_size: if is_64_bit { 0x1850 } else { 0x1000 },
            types: Self::setup_data_types(is_64_bit),
        }
    }

    /// Port of `setupDataTypes`: the primitive data types the fields are made of.
    fn setup_data_types(is_64_bit: bool) -> TebTypes {
        let void: Arc<dyn DataType> = VoidDataType::data_type();
        let pvoid: Arc<dyn DataType> = if is_64_bit {
            Arc::new(Pointer64DataType::new(Some(void)).expect("a void pointer is valid"))
        } else {
            Arc::new(Pointer32DataType::new(Some(void)).expect("a void pointer is valid"))
        };
        let handle = pvoid.clone();
        let mut client_id = StructureDataType::new("CLIENT_ID", 0);
        for field in ["UniqueProcess", "UniqueThread"] {
            let handle_field: Box<dyn DataType> = if is_64_bit {
                Box::new(Pointer64DataType::new(Some(VoidDataType::data_type())).expect("a void pointer is valid"))
            } else {
                Box::new(Pointer32DataType::new(Some(VoidDataType::data_type())).expect("a void pointer is valid"))
            };
            client_id
                .add_with_length_and_name(handle_field, handle.get_length(), Some(field.to_string()), None)
                .expect("CLIENT_ID's handles fit");
        }
        TebTypes {
            dword_size: if is_64_bit { QWordDataType::data_type() } else { DWordDataType::data_type() },
            dword: DWordDataType::data_type(),
            ulong_ptr: pvoid.clone(),
            pvoid,
            ulonglong: UnsignedLongLongDataType::data_type(),
            ulong: DWordDataType::data_type(),
            long: DWordDataType::data_type(),
            ushort: UnsignedShortDataType::data_type(),
            char_: CharDataType::data_type(),
            uchar: UnsignedCharDataType::data_type(),
            wchar: WideChar16DataType::data_type(),
            boolean: BooleanDataType::data_type(),
            handle,
            guid: Arc::new(GuidDataType::new()),
            client_id: Arc::new(client_id),
        }
    }

    /// `is64()`: whether a 64-bit TEB is laid down.
    pub fn is_64(&self) -> bool {
        self.is_64_bit
    }

    /// `getBlockSize()`: the number of bytes of the full TEB block.
    pub fn get_block_size(&self) -> i32 {
        self.block_size
    }

    /// `setAddress`: where the TEB starts.
    pub fn set_address(&mut self, address: Address) {
        self.teb_address = Some(address);
    }

    /// The address the TEB starts at, once set.
    pub fn get_address(&self) -> Option<&Address> {
        self.teb_address.as_ref()
    }

    /// An array of `count` elements of `element`.
    fn array(element: &Arc<dyn DataType>, count: i32) -> Arc<dyn DataType> {
        Arc::new(ArrayDataType::new(element.clone(), count).expect("TEB arrays are of fixed-length elements"))
    }

    /// Port of `create(LayDown)`: the `(offset, name, data type)` fields of the TEB, as the
    /// version selects them, in the order Java lays them down.
    pub fn fields(&self) -> Vec<(i32, &'static str, Arc<dyn DataType>)> {
        let mut entries: Vec<Entry> = Vec::new();
        self.create(&mut |off32, off64, name, data_type| {
            entries.push(Entry { off32, off64, name, data_type });
        });
        entries
            .into_iter()
            .filter_map(|e| {
                let offset = if self.is_64_bit { e.off64 } else { e.off32 };
                (offset >= 0).then_some((offset, e.name, e.data_type))
            })
            .collect()
    }

    /// Port of `create(LayDown)`: passes `(off32, off64, name, data type)` for each field to
    /// `add_entry`. The fields are determined by the Windows version.
    #[allow(clippy::cognitive_complexity)]
    fn create(&self, add_entry: &mut dyn FnMut(i32, i32, &'static str, Arc<dyn DataType>)) {
        let v = self.win_version;
        let t = &self.types;
        let pvoid = &t.pvoid;
        let ulong = &t.ulong;
        let arr = Self::array;
        let mut add = |off32: i32, off64: i32, name: &'static str, dt: &Arc<dyn DataType>| {
            add_entry(off32, off64, name, dt.clone());
        };

        // TIB
        add(0, 0, "ExceptionList", pvoid);
        add(4, 8, "StackBase", pvoid);
        add(8, 0x10, "StackLimit", pvoid);
        add(0x0c, 0x18, "SubSystemTib", pvoid);
        add(0x10, 0x20, "FiberData", pvoid);
        add(0x14, 0x28, "ArbitraryUserPointer", pvoid);
        add(0x18, 0x30, "Self", pvoid);

        add(0x1c, 0x38, "EnvironmentPointer", pvoid);
        add(0x20, 0x40, "ClientId", &t.client_id);
        if v <= 30010 {
            add(0x28, 0x50, "pCSR_QLPC_TEB", pvoid);
            add(0x38, 0x6c, "unkbyte", &t.dword);
        } else {
            add(0x28, 0x50, "ActiveRpcHandle", pvoid);
            add(0x38, 0x6c, "CountOfOwnedCriticalSections", ulong);
        }
        add(0x2c, 0x58, "ThreadLocalStoragePointer", pvoid);
        add(0x30, 0x60, "ProcessEnvironmentBlock", pvoid);
        add(0x34, 0x68, "LastErrorValue", ulong);

        if v <= 30051 {
            add(0x3c, -1, "Win32ProcessInfo", pvoid);
        } else if v >= 40000 {
            add(0x3c, 0x70, "CsrClientThread", pvoid);
        }
        if v >= 30050 {
            add(0x40, 0x78, "Win32ThreadInfo", pvoid); // THREADINFO data-type
        }
        if v <= 30051 {
            add(0x44, -1, "CsrQlpcStack", pvoid);
        }
        if v == 40000 {
            add(0x44, -1, "Win32ClientInfo", &arr(ulong, 0x1f));
        } else if v >= 50000 {
            add(0x44, 0x80, "User32Reserved", &arr(ulong, 0x1a));
        }
        if v >= 50000 {
            add(0xac, 0xe8, "UserReserved", &arr(ulong, 5));
        }
        if v >= 40000 {
            add(0xc0, 0x100, "WOW32Reserved", pvoid);
        }
        add(0xc4, 0x108, "CurrentLocale", ulong);
        add(0xc8, 0x10c, "FpSoftwareStatusRegister", ulong);

        if v >= 100000 {
            add(0xcc, 0x110, "ReservedForDebuggingInstrumentation", &arr(pvoid, 0x10));
        }
        if v <= 60003 {
            add(0xcc, 0x110, "SystemReserved1", &arr(pvoid, 0x36));
        } else if v <= 101511 {
            add(0x10c, 0x190, "SystemReserved1", &arr(pvoid, 0x26));
        } else if v <= 101607 {
            add(0x10c, 0x190, "SystemReserved1", &arr(pvoid, 0x24));
        } else if v <= 101703 {
            add(0x10c, 0x190, "SystemReserved1", &arr(pvoid, 0x1e));
        } else {
            add(0x10c, 0x190, "SystemReserved1", &arr(pvoid, 0x1a));
        }
        if v >= 101709 {
            add(0x174, 0x280, "PlaceholderCompatibilityMode", &t.char_);
        }
        if v >= 101809 {
            add(0x175, 0x281, "PlaceholderHydrationAlwaysExplicit", &t.boolean);
        }
        if (101709..=101803).contains(&v) {
            add(0x175, 0x281, "PlaceholderReserved", &arr(&t.char_, 0x11));
        } else if v >= 101809 {
            add(0x176, 0x282, "PlaceholderReserved", &arr(&t.char_, 0x10));
        }
        if v >= 101709 {
            add(0x180, 0x28c, "ProxiedProcessId", &t.dword);
        }
        if v >= 101703 {
            add(0x184, 0x290, "ActivationStack", &t.dword_size); // ACTIVATION_CONTEXT_STACK data-type
        }
        if v >= 101607 {
            add(0x19c, 0x2b8, "WorkingOnBehalfOfTicket", &arr(&t.uchar, 8));
        }
        if (30010..=40000).contains(&v) {
            add(0x1a4, -1, "Spare1", pvoid);
        }
        if (30010..=30051).contains(&v) {
            add(0x1a8, -1, "Spare2", pvoid);
        }
        if v == 40000 {
            add(0x1a8, 0x2c0, "ExceptionCode", &t.long);
        } else if v > 40000 {
            add(0x1a4, 0x2c0, "ExceptionCode", &t.long);
        }
        if v > 60003 {
            add(-1, 0x2c4, "Padding0", &arr(&t.uchar, 4));
        }
        if v == 30010 {
            add(0x1ac, -1, "Win32ThreadInfo", pvoid);
            add(0x1b0, -1, "Win32ProcessInfo", pvoid);
            add(0x1dc, -1, "DbgSsReserved", &arr(&t.handle, 2));
        } else if (30050..=30051).contains(&v) {
            let dt = arr(pvoid, 5);
            add(0x1ac, -1, "CsrQlpcTeb", &dt);
            add(0x1c0, -1, "Win32ClientInfo", &dt);
        }
        if (50001..=50002).contains(&v) {
            add(0x1a8, -1, "ActivationContextStack", &t.dword_size); // ACTIVATION_CONTEXT_STACK data-type
        } else if v > 50002 {
            add(0x1a8, -1, "ActivationContextStackPointer", pvoid); // Pointer to ACTIVATION_CONTEXT_STACK
        }
        if v >= 100000 {
            add(0x1ac, -1, "InstrumentationCallbackSp", &t.ulong_ptr);
            add(0x1b0, -1, "InstrumentationCallbackPreviousPc", &t.ulong_ptr);
            add(0x1b4, -1, "InstrumentationCallbackPreviousSp", &t.ulong_ptr);
            add(0x1b8, -1, "InstrumentationCallbackDisabled", &t.boolean);
        }
        if v == 40000 {
            add(0x1ac, -1, "SpareBytes1", &arr(&t.uchar, 0x28));
        } else if v == 50000 {
            add(0x1a8, -1, "SpareBytes1", &arr(&t.uchar, 0x2c));
        } else if (50001..=50002).contains(&v) {
            add(0x1bc, -1, "SpareBytes1", &arr(&t.uchar, 0x18));
        } else if v == 60000 {
            add(0x1ac, -1, "SpareBytes1", &arr(&t.uchar, 0x24));
        } else if (60001..=60003).contains(&v) {
            add(0x1ac, -1, "SpareBytes", &arr(&t.uchar, 0x24));
        } else if v >= 100000 {
            add(0x1b9, -1, "SpareBytes", &arr(&t.uchar, 0x17));
        }
        if v >= 60000 {
            add(0x1d0, -1, "TxFsContext", ulong);
        }
        if v > 50002 {
            add(-1, 0x2c8, "ActivationContextStackPointer", pvoid); // Pointer to ACTIVATION_CONTEXT_STACK
        }
        if v == 60000 {
            add(-1, 0x2d0, "SpareBytes1", &arr(&t.uchar, 0x18));
        } else if (60001..=60003).contains(&v) {
            add(-1, 0x2d0, "SpareBytes", &arr(&t.uchar, 0x18));
        }
        if v >= 100000 {
            add(-1, 0x2d0, "InstrumentationCallbackSp", &t.ulong_ptr);
            add(-1, 0x2d8, "InstrumentationCallbackPreviousPc", &t.ulong_ptr);
            add(-1, 0x2e0, "InstrumentationCallbackPreviousSp", &t.ulong_ptr);
        }
        if v >= 60000 {
            add(-1, 0x2e8, "TxFsContext", ulong);
        }
        if v >= 100000 {
            add(-1, 0x2ec, "InstrumentationCallbackDisabled", &t.boolean);
        }
        if v >= 101809 {
            add(-1, 0x2ed, "UnalignedLoadStoreExceptions", &t.boolean);
        }
        if v == 60003 {
            add(-1, 0x2ec, "Padding1", &arr(&t.uchar, 4));
        } else if (100000..=101803).contains(&v) {
            add(-1, 0x2ed, "Padding1", &arr(&t.uchar, 3));
        } else {
            add(-1, 0x2ee, "Padding1", &arr(&t.uchar, 2));
        }
        if v == 30010 {
            add(0x1e4, -1, "SystemReserved2", &arr(pvoid, 0x143));
        } else if (30050..=30051).contains(&v) {
            add(0x1d4, -1, "SystemReserved2", &arr(pvoid, 0x142));
        } else if v == 40000 {
            add(0x1d4, -1, "SystemReserved2", &arr(pvoid, 0xa));
        }
        if v == 40000 {
            add(0x1fc, 0x2f0, "GdiTebBatch", &t.dword_size); // GDI_TEB_BATCH data-type
        } else if v > 40000 {
            add(0x1d4, 0x2f0, "GdiTebBatch", &t.dword_size); // GDI_TEB_BATCH data-type
        }
        if (30050..=40000).contains(&v) {
            add(0x6dc, -1, "gdiRgn", ulong);
            add(0x6e0, -1, "gdiPen", ulong);
            add(0x6e4, -1, "gdiBrush", ulong);
        }
        if (30050..=40000).contains(&v) {
            add(0x6e8, 0x7d8, "RealClientId", &t.client_id);
        } else if v > 40000 {
            add(0x6b4, 0x7d8, "RealClientId", &t.client_id);
        }
        if (30010..30050).contains(&v) {
            add(0x6f0, 0x7e8, "CsrQlpcStack", pvoid);
        } else if (30050..=40000).contains(&v) {
            add(0x6f0, 0x7e8, "GdiCachedProcessHandle", pvoid);
        } else if v > 40000 {
            add(0x6bc, 0x7e8, "GdiCachedProcessHandle", pvoid);
        }
        if (30010..=40000).contains(&v) {
            add(0x6f4, 0x7f0, "GdiClientPID", ulong);
            add(0x6f8, 0x7f4, "GdiCLientTID", ulong);
            add(0x6fc, 0x7f8, "GdiThreadLocalInfo", pvoid);
        } else if v > 40000 {
            add(0x6c0, 0x7f0, "GdiClientPID", ulong);
            add(0x6c4, 0x7f4, "GdiCLientTID", ulong);
            add(0x6c8, 0x7f8, "GdiThreadLocalInfo", pvoid);
        }
        if (30010..=30051).contains(&v) {
            add(0x700, -1, "User32Reserved0", pvoid);
            add(0x704, -1, "User32Reserved1", pvoid);
        }
        if v == 30010 {
            add(0x708, 0x800, "UserReserved", &arr(pvoid, 0x13b));
        } else if v == 30051 {
            add(0x708, 0x800, "UserReserved", &arr(pvoid, 3));
        } else if v == 40000 {
            add(0x700, 0x800, "UserReserved", &arr(pvoid, 5));
        } else if v >= 50000 {
            add(0x6cc, 0x800, "Win32ClientInfo", &arr(&t.ulong_ptr, 0x3e));
        }
        if v == 30051 {
            add(0x714, 0x9f0, "glDispatchTable", &arr(pvoid, 0x133));
        } else if v == 40000 {
            add(0x714, 0x9f0, "glDispatchTable", &arr(pvoid, 0x118));
        } else if v > 40000 {
            add(0x7c4, 0x9f0, "glDispatchTable", &arr(pvoid, 0xe9));
        }
        if v == 40000 {
            add(0xb74, 0x1138, "glReserved1", &arr(&t.ulong_ptr, 0x1a));
        } else if v >= 50000 {
            add(0xb68, 0x1138, "glReserved1", &arr(&t.ulong_ptr, 0x1d));
        }
        if v >= 40000 {
            add(0xbdc, 0x1220, "glReserved2", pvoid);
        }
        if v >= 30050 {
            add(0xbe0, 0x1228, "glSectionInfo", pvoid);
            add(0xbe4, 0x1230, "glSection", pvoid);
            add(0xbe8, 0x1238, "glTable", pvoid);
            add(0xbec, 0x1240, "glCurrentRC", pvoid);
            add(0xbf0, 0x1248, "glContext", pvoid);
        }
        add(0xbf4, 0x1250, "LastStatusValue", ulong);
        if v >= 60003 {
            add(-1, 0x1254, "Padding2", &arr(&t.uchar, 4));
        }
        add(0xc00, 0x1268, "StaticUnicodeBuffer", &arr(&t.wchar, 0x105));
        if v >= 60003 {
            add(-1, 0x1472, "Padding3", &arr(&t.uchar, 6));
        }
        add(0xe0c, 0x1478, "DeallocationStack", pvoid);
        add(0xe10, 0x1480, "TlsSlots", &arr(pvoid, 0x40));
        add(0xf10, 0x1680, "TlsLinks.Flink", pvoid);
        add(0xf14, 0x1688, "TlsLinks.Blink", pvoid);
        add(0xf18, 0x1690, "Vdm", pvoid);
        add(0xf1c, 0x1698, "ReservedForNtRpc", pvoid);
        add(0xf20, 0x16a0, "DbgSsReserved", &arr(&t.handle, 2));
        if (40000..=50001).contains(&v) {
            add(0xf28, 0x16b0, "HardErrorsAreDisabled", ulong);
        } else if v >= 50002 {
            add(0xf28, 0x16b0, "HardErrorMode", ulong);
        }
        if v >= 60003 {
            add(-1, 0x16b4, "Padding4", &arr(&t.uchar, 4));
        }
        if (40000..=50002).contains(&v) {
            add(0xf2c, 0x16b8, "Instrumentation", &arr(pvoid, 0x10));
        } else if v >= 60000 {
            add(0xf2c, 0x16b8, "Instrumentation", &arr(pvoid, if self.is_64_bit { 0xb } else { 0x9 }));
        }
        if v >= 60000 {
            add(0xf50, 0x1710, "ActivityId", &t.guid);
        }
        if v > 50002 {
            add(0xf60, 0x1720, "SubProcessTag", pvoid);
        }
        if (60000..=60001).contains(&v) {
            add(0xf64, 0x1728, "EtwLocalData", pvoid);
        } else if v >= 60002 {
            add(0xf64, 0x1728, "PerflibData", pvoid);
        }
        if v > 50002 {
            add(0xf68, 0x1730, "EtwTraceData", pvoid);
        }
        if v >= 40000 {
            add(0xf6c, 0x1738, "WinSockData", pvoid);
            add(0xf70, 0x1740, "GdiBatchCount", ulong);
        }
        if v >= 60001 {
            add(0xf74, 0x1744, "IdealProcessorValue", ulong);
        }
        if v > 50002 {
            add(0xf78, 0x748, "GuaranteedStackBytes", ulong);
        }
        if v >= 50000 {
            add(0xf7c, 0x1750, "ReservedForPerf", pvoid);
        }
        if v >= 40000 {
            add(0xf80, 0x1758, "ReservedForOle", pvoid);
            add(0xf84, 0x1760, "WaitingOnLoaderLock", ulong);
        }
        if v >= 60000 {
            add(0xf88, 0x1768, "SavedPriorityState", pvoid);
        }
        if (50002..=60001).contains(&v) {
            add(0xf8c, 0x1770, "SoftPatchPtr1", &t.ulong_ptr);
        } else if v >= 60002 {
            add(0xf8c, 0x1770, "ReservedForCodeCoverage", &t.ulong_ptr);
        }
        if v >= 60000 {
            add(0xf90, 0x1778, "ThreadPoolData", pvoid);
        }
        if v >= 50000 {
            add(0xf94, 0x1780, "TlsExpansionSlots", pvoid);
        }
        if v > 50002 {
            add(-1, 0x1788, "DeallocationBStore", pvoid);
            add(-1, 0x1790, "BStoreLimit", pvoid);
        }
        if (50000..=60000).contains(&v) {
            add(0xf98, 0x1798, "ImpersonationLocale", ulong);
        } else if v >= 60001 {
            add(0xf98, 0x1798, "MuiGeneration", ulong);
        }
        if v >= 50000 {
            add(0xf9c, 0x179c, "IsImpersonating", ulong);
            add(0xfa0, 0x17a0, "NlsCache", pvoid);
        }
        if v >= 50001 {
            add(0xfa4, 0x17a8, "pShimData", pvoid);
        }
        if (50001..=60001).contains(&v) {
            add(0xfa8, 0x17b0, "HeapVirtualAffinity", ulong);
        } else if (60002..=101803).contains(&v) {
            add(0xfa8, 0x17b0, "HeapVirtualAffinity", &t.ushort);
        } else if v >= 101809 {
            add(0xfa8, 0x17b0, "HeapData", ulong);
        }
        if (60002..=101803).contains(&v) {
            add(0xfaa, 0x17b2, "LowFragHeapDataSlot", &t.ushort);
        }
        if v >= 50001 {
            add(0xfac, 0x17b8, "CurrentTransactionHandle", pvoid);
            add(0xfb0, 0x17c0, "ActiveFrame", pvoid); // Pointer to TEB_ACTIVE_FRAME
        }
        if v >= 50002 {
            add(0xfb4, 0x17c8, "FlsData", pvoid);
        }
        if v >= 60000 {
            add(0xfb8, 0x17d0, "PreferredLanguages", pvoid);
            add(0xfbc, 0x17d8, "UserPrefLanguages", pvoid);
            add(0xfc0, 0x17e0, "MergedPrefLanguages", pvoid);
            add(0xfc4, 0x17e8, "MuiImpersonation", ulong);
            add(0xfc8, 0x17ec, "CrossTebFlags", &t.ushort);
            add(0xfca, 0x17ee, "SameTebFlags", &t.ushort);
            add(0xfcc, 0x17f0, "TxnScopeEnterCallback", pvoid);
            add(0xfd0, 0x17f8, "TxnScopeExitCallback", pvoid);
            add(0xfd4, 0x1800, "TxnScopeContext", pvoid);
            add(0xfd8, 0x1808, "LockCount", ulong);
        }
        if v >= 100000 {
            add(0xfdc, 0x180c, "WowTebOffset", &t.long);
        }
        if v >= 60001 {
            add(0xfe0, 0x1810, "ResourceRetValue", pvoid);
        }
        if v >= 60002 {
            add(0xfe4, 0x1818, "ReservedForWdf", pvoid);
        }
        if v >= 100000 {
            add(0xfe8, 0x1820, "ReservedForCrt", &t.ulonglong);
            add(0xff0, 0x1828, "EffectiveContainerId", &t.guid);
        }
    }

    /// Port of `getTEBBytes`: the bytes of the TEB, all zero except the `Self` field, which holds
    /// the starting address of the TEB so constant propagation can pick it up.
    fn get_teb_bytes(&self, address_offset: u64) -> Vec<u8> {
        let mut buffer = vec![0u8; self.block_size as usize];
        let mut offset = address_offset;
        let (at, count) = if self.is_64_bit { (0x30, 8) } else { (0x18, 4) };
        for slot in buffer.iter_mut().skip(at).take(count) {
            *slot = offset as u8;
            offset >>= 8;
        }
        buffer
    }

    /// Port of `clearBlock`'s listing half: clears the code units of the existing `tdb` block.
    /// (Its symbols are left; a symbol cannot be deleted through the ported symbol table.)
    fn clear_block(&self, program: &dyn Program, address: &Address) {
        let Some(db) = program.as_program_db() else { return };
        let Ok(end) = address.add(i64::from(self.block_size) - 1) else { return };
        db.get_listing_store().write().unwrap_or_else(|p| p.into_inner()).clear_code_units(address, &end);
    }

    /// Port of `createBlocksAndSymbols`: creates the initialized `tdb` block that holds a proper
    /// value for the TEB `Self` field, and lays the fields down as data with a label each.
    ///
    /// A field that cannot be laid down (it overlaps an earlier one, as `GuaranteedStackBytes` of
    /// the 64-bit layout does) is skipped with a warning, as Java skips it.
    ///
    /// # Errors
    /// [`TebError`] for what Java throws: an incompatible `tdb` block, a conflict with another
    /// block, an address overflow, or no TEB address.
    pub fn create_blocks_and_symbols(&self, program: &dyn Program) -> Result<(), TebError> {
        let address = self.teb_address.clone().ok_or_else(|| TebError::Program("the TEB address is not set".into()))?;
        let existing = program.get_memory().and_then(|m| m.get_block_by_name(BLOCK_NAME));
        if let Some(block) = existing {
            if block.get_start() != address || block.get_size() != u64::from(self.block_size as u32) || !block.is_initialized() {
                return Err(TebError::IncompatibleBlock);
            }
            self.clear_block(program, &address);
        } else {
            let bytes = self.get_teb_bytes(address.offset() as u64);
            let mut stream = Cursor::new(bytes);
            let block = {
                let mut memory =
                    program.get_memory_mut().ok_or_else(|| TebError::Program("the program has no memory".into()))?;
                memory.create_initialized_block_from_stream(
                    BLOCK_NAME,
                    &address,
                    Some(&mut stream),
                    i64::from(self.block_size),
                    Some(&DummyMonitor),
                    false,
                )?
            };
            let mut block = block.write().unwrap_or_else(|p| p.into_inner());
            block.set_write(true);
            block.set_artificial(true);
        }

        let self_offset = if self.is_64_bit { 0x30 } else { 0x18 };
        for (offset, name, data_type) in self.fields() {
            let Ok(at) = address.add(i64::from(offset)) else { continue };
            let is_self_field = offset == self_offset;
            let settings = if is_self_field { data_type.get_settings_definitions() } else { Vec::new() };
            if program.create_data(&at, data_type).is_err() {
                Msg::warn("ThreadEnvironmentBlock", &format!("Unable to insert TEB field: {name}"));
                continue;
            }
            let created = program
                .get_symbol_table()
                .map(|mut symbols| symbols.create_label(&at, name, SourceType::Analysis).is_ok())
                .unwrap_or(false);
            if !created {
                Msg::warn("ThreadEnvironmentBlock", &format!("Unable to create TEB symbol name: {name}"));
            }
            // `markDataAsConstant`: the `Self` pointer is the one cell of the block the decompiler may
            // read as a constant (every `FS:[0x18]` / `GS:[0x30]` load is the TEB's own address)
            if is_self_field && settings.iter().any(|d| d.get_storage_key() == MUTABILITY_KEY) {
                if let Some(db) = program.as_program_db() {
                    db.set_data_mutability(&at, MUTABILITY_CONSTANT);
                }
            }
        }
        Ok(())
    }

    /// Port of `setRegisterValue`: sets `FS_OFFSET` (32-bit) or `GS_OFFSET` (64-bit) to the address
    /// of the TEB over every executable block of the program.
    pub fn set_register_value(&self, program: &dyn Program) {
        let (Some(address), Some(db)) = (self.teb_address.as_ref(), program.as_program_db()) else { return };
        let name = if self.is_64_bit { "GS_OFFSET" } else { "FS_OFFSET" };
        let Some(register) = program.get_register(name) else { return };
        let value = i128::from(address.offset());
        let Some(memory) = program.get_memory() else { return };
        for block in memory.get_block_handles() {
            let (start, end) = {
                let block = block.read().unwrap_or_else(|p| p.into_inner());
                if !block.is_execute() {
                    continue;
                }
                (block.get_start(), block.get_end())
            };
            // `SetRegisterCmd.applyTo` ignores a failed set
            let _ = db
                .get_program_context_store()
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .set_value(&register, &start, &end, Some(value));
        }
    }

    /// The default address space of `program`, where the TEB lives.
    pub fn default_space(program: &dyn Program) -> Option<Arc<AddressSpace>> {
        program.get_address_factory()?.get_default_address_space()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(language: &str, version: WinVersion) -> Vec<(i32, &'static str, String, i32)> {
        ThreadEnvironmentBlock::for_language(language, version)
            .fields()
            .into_iter()
            .map(|(offset, name, dt)| (offset, name, dt.get_name(), dt.get_length()))
            .collect()
    }

    #[test]
    fn versions_are_ordered_and_named_as_java() {
        assert_eq!(WinVersion::Win7.get_order(), 60001);
        assert_eq!(WinVersion::WinLatest.get_order(), 101900);
        assert_eq!(WinVersion::Win7.to_string(), "Windows 7");
        assert_eq!(WinVersion::from_display_name("Windows XP"), Some(WinVersion::WinXp));
        assert_eq!(WinVersion::from_display_name("Windows 11"), None);
        assert!(WinVersion::ALL.windows(2).all(|w| w[0].get_order() < w[1].get_order()));
    }

    #[test]
    fn the_language_id_picks_the_layout_and_block_size() {
        let teb64 = ThreadEnvironmentBlock::for_language("x86:LE:64:default", WinVersion::Win7);
        assert!(teb64.is_64());
        assert_eq!(teb64.get_block_size(), 0x1850);
        let teb32 = ThreadEnvironmentBlock::for_language("x86:LE:32:default", WinVersion::Win7);
        assert!(!teb32.is_64());
        assert_eq!(teb32.get_block_size(), 0x1000);
    }

    #[test]
    fn the_windows_7_x64_tib_and_peb_fields() {
        let fields = fields("x86:LE:64:default", WinVersion::Win7);
        let at = |offset: i32| fields.iter().find(|f| f.0 == offset).unwrap_or_else(|| panic!("no field at {offset:#x}"));
        assert_eq!((at(0).1, at(0).2.as_str(), at(0).3), ("ExceptionList", "void *64", 8));
        assert_eq!(at(0x30).1, "Self");
        assert_eq!((at(0x40).1, at(0x40).2.as_str(), at(0x40).3), ("ClientId", "CLIENT_ID", 16));
        assert_eq!(at(0x60).1, "ProcessEnvironmentBlock");
        assert_eq!((at(0x1480).1, at(0x1480).2.as_str(), at(0x1480).3), ("TlsSlots", "void *64[64]", 512));
        assert_eq!((at(0x1268).1, at(0x1268).2.as_str(), at(0x1268).3), ("StaticUnicodeBuffer", "wchar16[261]", 522));
        assert_eq!((at(0x1710).1, at(0x1710).2.as_str(), at(0x1710).3), ("ActivityId", "GUID", 16));
        assert_eq!((at(0x2f0).1, at(0x2f0).2.as_str()), ("GdiTebBatch", "qword"));
        assert_eq!((at(0x17ec).1, at(0x17ec).2.as_str()), ("CrossTebFlags", "ushort"));
    }

    #[test]
    fn fields_missing_from_the_layout_are_left_out() {
        // `Padding0` has no 32-bit offset; `Win32ProcessInfo` has no 64-bit one
        assert!(!fields("x86:LE:32:default", WinVersion::Win10).iter().any(|f| f.1 == "Padding0"));
        assert!(fields("x86:LE:64:default", WinVersion::Win10).iter().any(|f| f.1 == "Padding0"));
        assert!(!fields("x86:LE:64:default", WinVersion::Win3_10).iter().any(|f| f.1 == "Win32ProcessInfo"));
        assert!(fields("x86:LE:32:default", WinVersion::Win3_10).iter().any(|f| f.1 == "Win32ProcessInfo"));
    }

    #[test]
    fn older_versions_lay_down_fewer_fields() {
        let count = |v| fields("x86:LE:64:default", v).len();
        assert!(count(WinVersion::Win2000) < count(WinVersion::Win7));
        assert!(count(WinVersion::Win7) < count(WinVersion::WinLatest));
    }

    #[test]
    fn the_self_field_of_the_initial_bytes_holds_the_block_address() {
        let teb = ThreadEnvironmentBlock::for_language("x86:LE:64:default", WinVersion::Win7);
        let bytes = teb.get_teb_bytes(0xff_0000_0000);
        assert_eq!(bytes.len(), 0x1850);
        assert_eq!(&bytes[0x30..0x38], &0xff_0000_0000u64.to_le_bytes());
        assert!(bytes[..0x30].iter().all(|b| *b == 0) && bytes[0x38..].iter().all(|b| *b == 0));
    }
}
