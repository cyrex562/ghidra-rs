//! Port of `ghidra.app.util.bin.format.elf.extend.MIPS_ElfExtension` (the 12.2 release, from the
//! MIPS processor module), for the pieces a linked MIPS32 executable needs.
//!
//! # What is ported
//!
//! * `canHandle`, `getDataTypeSuffix` (`_MIPS`, which names `Elf32_Dyn_MIPS` and `Elf32_RegInfo_MIPS`).
//! * `evaluateElfSymbol`: `updateNonRelocatebleGotEntries` (the `.got` slot of an external symbol of a
//!   linked image is filled with the address the loader gave the symbol in the `EXTERNAL` block, so a
//!   `lw t9,%call16(sym)(gp)` that constant propagation resolves reaches the import's thunk), the
//!   `ISA_MODE` handling of MIPS16/microMIPS symbols (`applyIsaMode`), and the `.MIPS.stubs`-style
//!   `STO_MIPS_PLT` external function linkage.
//! * `creatingFunction`, `calculateSymbolAddress` (the `SHN_MIPS_*` special section indexes).
//! * `processElf`: the `.MIPS.options` / `PT_MIPS_OPTIONS` option records (`processMipsOptions`), the `.reginfo` / `PT_MIPS_REGINFO` markup and the pinned `_mips_gp0_value` symbol
//!   (`processMipsRegInfo`), and `_mips_gp_value` from `DT_MIPS_GP_VALUE` (`processMipsDyanmics`).
//! * `processGotPlt`'s MIPS part: `fixupGot` (the local and global GOT entries become pointers, an
//!   undefined function symbol's entry gets its external function linkage) and `fixupMipsGot`
//!   (the `DT_MIPS_PLTGOT` entries). The default GOT markup that Java's `super.processGotPlt` runs next
//!   is the ELF program builder's.
//!
//! # Not ported
//!
//! * `processMipsStubsSection`
//!   (`.MIPS.stubs`), and PSP PRX images
//!   (`getSectionSymbolRelativeOffset`): none occurs in a linked 32-bit executable the loader is
//!   measured on.
//! * The MIPS-specific program header, section header and dynamic type tables (only their values
//!   used here are named).

use crate::format::elf::elf_constants::EM_MIPS;
use crate::format::elf::elf_dynamic_type::{add_dynamic_type, ElfDynamicType, ElfDynamicValueType};
use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_relocation::{DecodedRelocationInfo, ElfRelocation};
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_structs::{array, byte, dword, enum_type, qword, word, ElfStruct};
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::extend::elf_extension::ElfExtension;
use crate::program::model::address::Address;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::util::exception::{CancelledException, NoValueException};
use crate::util::task::TaskMonitor;

/// `MIPS_GP_VALUE_SYMBOL`: the label at `DT_MIPS_GP_VALUE`.
pub const MIPS_GP_VALUE_SYMBOL: &str = "_mips_gp_value";
/// `MIPS_GP0_VALUE_SYMBOL`: the pinned label at the `.reginfo` `ri_gp_value`.
pub const MIPS_GP0_VALUE_SYMBOL: &str = "_mips_gp0_value";

/// `PT_MIPS_REGINFO`.
pub const PT_MIPS_REGINFO: i32 = 0x7000_0000;
/// `PT_MIPS_OPTIONS`.
pub const PT_MIPS_OPTIONS: i32 = 0x7000_0002;
/// `SHT_MIPS_OPTIONS`.
pub const SHT_MIPS_OPTIONS: i32 = 0x7000_000d;
/// `DT_MIPS_OPTIONS`.
pub const DT_MIPS_OPTIONS: i64 = 0x7000_0029;
/// `ODK_REGINFO`.
const ODK_REGINFO: u8 = 1;
/// `SHT_MIPS_REGINFO`.
pub const SHT_MIPS_REGINFO: i32 = 0x7000_0006;
/// `DT_MIPS_LOCAL_GOTNO`.
pub const DT_MIPS_LOCAL_GOTNO: i64 = 0x7000_000a;
/// `DT_MIPS_GOTSYM`.
pub const DT_MIPS_GOTSYM: i64 = 0x7000_0013;
/// `DT_MIPS_GP_VALUE`.
pub const DT_MIPS_GP_VALUE: i64 = 0x7000_0030;
/// `DT_MIPS_PLTGOT`.
pub const DT_MIPS_PLTGOT: i64 = 0x7000_0032;

/// `STO_MIPS_PLT`: PLT entry related dynamic table record.
pub const STO_MIPS_PLT: u8 = 0x08;
/// `STO_MIPS_MICROMIPS`.
pub const STO_MIPS_MICROMIPS: u8 = 0x80;
/// `STO_MIPS_MIPS16`.
pub const STO_MIPS_MIPS16: u8 = 0xf0;

/// `SHN_MIPS_ACOMMON`.
pub const SHN_MIPS_ACOMMON: u16 = 0xff00;
/// `SHN_MIPS_TEXT`.
pub const SHN_MIPS_TEXT: u16 = 0xff01;
/// `SHN_MIPS_DATA`.
pub const SHN_MIPS_DATA: u16 = 0xff02;

/// The context register `ISA_MODE` (MIPS16 / microMIPS mode), when the language has it.
const ISA_MODE_REGISTER: &str = "ISA_MODE";

/// The MIPS ELF extension.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MipsElfExtension;

impl MipsElfExtension {
    /// A new extension.
    pub fn new() -> Self {
        MipsElfExtension
    }
}

/// `MIPS_ElfExtension.getRelocationClass`: a MIPS ELF64 image reads its relocations as `MIPS_Elf64Relocation`
/// (`initElfRelocation`): `r_info` is a big-endian record `r_sym` (4 bytes), `r_ssym` (1), `r_type3`, `r_type2`,
/// `r_type1` whose byte order follows the file's, so the symbol index, the special symbol index and the (up to three)
/// packed types are re-decoded from it. `None` for any other image.
pub fn get_relocation_class(elf_header: &ElfHeader) -> Option<crate::format::elf::extend::elf_load_adapter::ElfRelocationFactory> {
    if elf_header.e_machine() as u16 == EM_MIPS && elf_header.is64_bit() {
        Some(mips64_relocation)
    } else {
        None
    }
}

/// `MIPS_Elf64Relocation.initElfRelocation` over the standard `Elf64_Rel`/`Elf64_Rela` entry.
fn mips64_relocation(mut relocation: ElfRelocation, elf_header: &ElfHeader) -> ElfRelocation {
    let decoded = decode_mips64_info(relocation.get_relocation_info(), elf_header.is_little_endian());
    relocation.set_decoded_info(decoded);
    relocation
}

/// Splits the `r_info` of a MIPS ELF64 relocation read as a 64-bit integer in the file's byte order.
fn decode_mips64_info(info: i64, little_endian: bool) -> DecodedRelocationInfo {
    let mut info = info;
    if little_endian {
        // revert to big-endian byte order
        info = info.swap_bytes();
    }
    // the symbol index is the first four bytes of the record, in the file's byte order
    let r_sym_bytes = ((info as u64 >> 32) as u32).to_be_bytes();
    let symbol_index = if little_endian { u32::from_le_bytes(r_sym_bytes) } else { u32::from_be_bytes(r_sym_bytes) } as i32;
    DecodedRelocationInfo {
        symbol_index,
        special_symbol_index: ((info as i32 as u32) >> 24 & 0xff) as i32,
        type_: (info & 0xff_ffff) as i32,
    }
}

impl ElfExtension for MipsElfExtension {
    /// `canHandle(ElfHeader)`.
    fn can_handle_header(&self, elf: &ElfHeader) -> bool {
        elf.e_machine() as u16 == EM_MIPS
    }

    /// `canHandle(ElfLoadHelper)`: a MIPS image whose program language is of the `MIPS` processor.
    fn can_handle_load_helper(&self, elf_load_helper: &dyn ElfLoadHelper) -> bool {
        self.can_handle_header(elf_load_helper.get_elf_header())
            && elf_load_helper
                .get_program()
                .as_program_db()
                .and_then(|db| db.get_language().processor_name())
                .is_some_and(|name| name == "MIPS")
    }

    /// `addDynamicTypes`: the `DT_MIPS_*` types `MIPS_ElfExtension` declares.
    fn add_dynamic_types(&self, dynamic_type_map: &mut std::collections::HashMap<i32, ElfDynamicType>) {
        const MIPS_DYNAMIC_TYPES: &[(i32, &str, &str, ElfDynamicValueType)] = &[
        (0x70000001, "DT_MIPS_RLD_VERSION", "32 bit version number for runtime linker interface", ElfDynamicValueType::Value),
        (0x70000002, "DT_MIPS_TIME_STAMP", "Time stamp", ElfDynamicValueType::Value),
        (0x70000003, "DT_MIPS_ICHECKSUM", "Checksum of external strings and common sizes", ElfDynamicValueType::Value),
        (0x70000004, "DT_MIPS_IVERSION", "Index of version string in string table", ElfDynamicValueType::String),
        (0x70000005, "DT_MIPS_FLAGS", "32 bits of flags", ElfDynamicValueType::Value),
        (0x70000006, "DT_MIPS_BASE_ADDRESS", "Base address of the segment", ElfDynamicValueType::Address),
        (0x70000007, "DT_MIPS_MSYM", "", ElfDynamicValueType::Value),
        (0x70000008, "DT_MIPS_CONFLICT", "Address of .conflict section", ElfDynamicValueType::Address),
        (0x70000009, "DT_MIPS_LIBLIST", "Address of .liblist section", ElfDynamicValueType::Address),
        (0x7000000a, "DT_MIPS_LOCAL_GOTNO", "Number of local global offset table entries", ElfDynamicValueType::Value),
        (0x7000000b, "DT_MIPS_CONFLICTNO", "Number of entries in the .conflict section", ElfDynamicValueType::Value),
        (0x70000010, "DT_MIPS_LIBLISTNO", "Number of entries in the .liblist section", ElfDynamicValueType::Value),
        (0x70000011, "DT_MIPS_SYMTABNO", "Number of entries in the .dynsym section", ElfDynamicValueType::Value),
        (0x70000012, "DT_MIPS_UNREFEXTNO", "Index of first external dynamic symbol not referenced locally", ElfDynamicValueType::Value),
        (0x70000013, "DT_MIPS_GOTSYM", "Index of first dynamic symbol in global offset table", ElfDynamicValueType::Value),
        (0x70000014, "DT_MIPS_HIPAGENO", "Number of page table entries in global offset table", ElfDynamicValueType::Value),
        (0x70000016, "DT_MIPS_RLD_MAP", "Address of run time loader map, used for debugging", ElfDynamicValueType::Address),
        (0x70000017, "DT_MIPS_DELTA_CLASS", "Delta C++ class definition", ElfDynamicValueType::Value),
        (0x70000018, "DT_MIPS_DELTA_CLASS_NO", "Number of entries in DT_MIPS_DELTA_CLASS", ElfDynamicValueType::Value),
        (0x70000019, "DT_MIPS_DELTA_INSTANCE", "Delta C++ class instances", ElfDynamicValueType::Value),
        (0x7000001a, "DT_MIPS_DELTA_INSTANCE_NO", "Number of entries in DT_MIPS_DELTA_INSTANCE", ElfDynamicValueType::Value),
        (0x7000001b, "DT_MIPS_DELTA_RELOC", "Delta relocations", ElfDynamicValueType::Address),
        (0x7000001c, "DT_MIPS_DELTA_RELOC_NO", "Number of entries in DT_MIPS_DELTA_RELOC", ElfDynamicValueType::Value),
        (0x7000001d, "DT_MIPS_DELTA_SYM", "Delta symbols that Delta relocations refer to", ElfDynamicValueType::Address),
        (0x7000001e, "DT_MIPS_DELTA_SYM_NO", "Number of entries in DT_MIPS_DELTA_SYM", ElfDynamicValueType::Value),
        (0x70000020, "DT_MIPS_DELTA_CLASSSYM", "Delta symbols that hold class declarations", ElfDynamicValueType::Value),
        (0x70000021, "DT_MIPS_DELTA_CLASSSYM_NO", "Number of entries in DT_MIPS_DELTA_CLASSSYM", ElfDynamicValueType::Value),
        (0x70000022, "DT_MIPS_CXX_FLAGS", "Flags indicating information about C++ flavor", ElfDynamicValueType::Value),
        (0x70000023, "DT_MIPS_PIXIE_INIT", "Pixie information", ElfDynamicValueType::Value),
        (0x70000024, "DT_MIPS_SYMBOL_LIB", "Address of .MIPS.symlib", ElfDynamicValueType::Value),
        (0x70000025, "DT_MIPS_LOCALPAGE_GOTIDX", "The GOT index of the first PTE for a segment", ElfDynamicValueType::Value),
        (0x70000026, "DT_MIPS_LOCAL_GOTIDX", "GOT index of the first PTE for a local symbol", ElfDynamicValueType::Value),
        (0x70000027, "DT_MIPS_HIDDEN_GOTIDX", "The GOT index of the first PTE for a hidden symbol", ElfDynamicValueType::Value),
        (0x70000028, "DT_MIPS_PROTECTED_GOTIDX", "The GOT index of the first PTE for a protected symbol", ElfDynamicValueType::Value),
        (0x70000029, "DT_MIPS_OPTIONS", "Address of `.MIPS.options'", ElfDynamicValueType::Address),
        (0x7000002a, "DT_MIPS_INTERFACE", "Address of `.interface'", ElfDynamicValueType::Address),
        (0x7000002b, "DT_MIPS_DYNSTR_ALIGN", "", ElfDynamicValueType::Value),
        (0x7000002c, "DT_MIPS_INTERFACE_SIZE", "Size of the .interface section", ElfDynamicValueType::Value),
        (0x7000002d, "DT_MIPS_RLD_TEXT_RESOLVE_ADDR", "Size of rld_text_resolve function stored in the GOT", ElfDynamicValueType::Address),
        (0x7000002e, "DT_MIPS_PERF_SUFFIX", "Default suffix of DSO to be added by rld on dlopen() calls", ElfDynamicValueType::Value),
        (0x7000002f, "DT_MIPS_COMPACT_SIZE", "Size of compact relocation section (O32)", ElfDynamicValueType::Value),
        (0x70000030, "DT_MIPS_GP_VALUE", "GP value for auxiliary GOTs", ElfDynamicValueType::Address),
        (0x70000031, "DT_MIPS_AUX_DYNAMIC", "Address of auxiliary .dynamic", ElfDynamicValueType::Address),
        (0x70000032, "DT_MIPS_PLTGOT", "Address of the base of the PLTGOT", ElfDynamicValueType::Address),
        (0x70000034, "DT_MIPS_RWPLT", "Points to the base of a writable PLT", ElfDynamicValueType::Address),
        (0x70000035, "DT_MIPS_RLD_MAP_REL", "Relative offset of run time loader map, used for debugging", ElfDynamicValueType::Value),
        ];
        for (value, name, description, value_type) in MIPS_DYNAMIC_TYPES {
            // Java's `addDynamicType` rejects a duplicate and logs it; the defaults declare none of these.
            let _ = add_dynamic_type(ElfDynamicType::new(*value, *name, *description, *value_type), dynamic_type_map);
        }
    }

    /// `getDataTypeSuffix`.
    fn get_data_type_suffix(&self) -> Option<&'static str> {
        Some("_MIPS")
    }

    /// `creatingFunction`: an odd function address is MIPS16 / microMIPS code; it is aligned down and
    /// `ISA_MODE` is set to 1 there.
    fn creating_function(&self, elf_load_helper: &dyn ElfLoadHelper, function_address: Address) -> Address {
        if !has_isa_mode(elf_load_helper) {
            return function_address;
        }
        if function_address.offset() & 1 != 0 {
            let aligned = function_address.previous().unwrap_or(function_address);
            set_isa_mode(elf_load_helper, &aligned);
            return aligned;
        }
        function_address
    }

    /// `calculateSymbolAddress`: `SHN_MIPS_ACOMMON`, `SHN_MIPS_TEXT` and `SHN_MIPS_DATA` symbols sit at
    /// their value in the default space.
    fn calculate_symbol_address(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        elf_symbol: &ElfSymbol,
    ) -> Result<Option<Address>, NoValueException> {
        if !elf_symbol.has_processor_specific_symbol_section_index() {
            return Ok(None);
        }
        let index = elf_symbol.get_section_header_index();
        if index == SHN_MIPS_ACOMMON || index == SHN_MIPS_TEXT || index == SHN_MIPS_DATA {
            // `getDefaultAddress` adds the image base adjustment, as `getValue() + getImageBaseWordAdjustmentOffset()` does
            return Ok(Some(elf_load_helper.get_default_address(elf_symbol.get_value() as i64)));
        }
        Ok(None)
    }

    /// `evaluateElfSymbol`.
    fn evaluate_elf_symbol(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        elf_symbol: &ElfSymbol,
        address: Address,
        is_external: bool,
    ) -> Option<Address> {
        update_non_relocatable_got_entries(elf_load_helper, elf_symbol, &address);
        if is_external {
            return Some(address);
        }
        match elf_symbol.get_name_as_string() {
            Some(name) if !name.trim().is_empty() => {}
            _ => return Some(address),
        }
        let mut address = address;
        if elf_symbol.is_function() {
            if has_isa_mode(elf_load_helper) {
                address = apply_isa_mode(elf_load_helper, elf_symbol, address);
            }
            if elf_symbol.get_other() & STO_MIPS_PLT != 0 {
                let name = elf_symbol.get_name_as_string().unwrap_or_default().to_string();
                elf_load_helper.create_external_function_linkage(&name, address.clone(), None);
            }
        }
        Some(address)
    }

    /// `processElf`: the MIPS headers (`.reginfo`) and the dynamic table's `DT_MIPS_GP_VALUE`.
    fn process_elf(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        _monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        process_mips_headers(elf_load_helper);
        process_mips_dynamics(elf_load_helper);
        Ok(())
    }

    /// The MIPS part of `processGotPlt`: `fixupGot` then `fixupMipsGot`.
    fn process_got_plt(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        fixup_got(elf_load_helper, monitor)?;
        fixup_mips_got(elf_load_helper, monitor)
    }
}

/// Whether the program's language has the `ISA_MODE` context register.
fn has_isa_mode(elf_load_helper: &dyn ElfLoadHelper) -> bool {
    let program = elf_load_helper.get_program();
    let context = program.get_program_context();
    context.is_some_and(|context| context.get_register(ISA_MODE_REGISTER).is_some())
}

/// `setValue(ISA_MODE, address, address, 1)`; a context change exception is ignored (there should be no
/// instructions at the time of import).
fn set_isa_mode(elf_load_helper: &dyn ElfLoadHelper, address: &Address) {
    let program = elf_load_helper.get_program();
    let Some(mut context) = program.get_program_context() else { return };
    let Some(register) = context.get_register(ISA_MODE_REGISTER) else { return };
    let _ = context.set_value(&register, address, address, Some(1));
}

/// `applyIsaMode`: bit 0 of the symbol value, or a MIPS16 / microMIPS `st_other`, marks 16-bit code.
fn apply_isa_mode(elf_load_helper: &dyn ElfLoadHelper, elf_symbol: &ElfSymbol, address: Address) -> Address {
    let mips_mode = elf_symbol.get_other() & 0xf0;
    let mut address = address;
    let enable_isa = if address.offset() & 1 != 0 {
        address = address.previous().unwrap_or(address);
        true
    } else {
        mips_mode == STO_MIPS_MIPS16 || mips_mode == STO_MIPS_MICROMIPS
    };
    if enable_isa {
        set_isa_mode(elf_load_helper, &address);
    }
    address
}

/// `updateNonRelocatebleGotEntries`: the `.got` entry of a dynamic symbol that is external (its index is
/// at or above `DT_MIPS_GOTSYM`) is set to the symbol's address when it is zero.
fn update_non_relocatable_got_entries(elf_load_helper: &dyn ElfLoadHelper, elf_symbol: &ElfSymbol, address: &Address) {
    let elf = elf_load_helper.get_elf_header();
    if elf.is_relocatable() {
        return;
    }
    let Some(dynamic_symbols) = elf.get_dynamic_symbol_table() else { return };
    let symbol_index = elf_symbol.get_symbol_table_index() as i32;
    // `elfSymbol.getSymbolTable().isDynamic()`: the symbol is the dynamic table's own
    if dynamic_symbols.get_symbol(symbol_index) != Some(elf_symbol) {
        return;
    }
    let Some(got_base_offset) = elf_load_helper.get_got_value() else { return };
    let Some(dynamic_table) = elf.get_dynamic_table() else { return };
    if !dynamic_table.contains_dynamic_value(DT_MIPS_LOCAL_GOTNO) || !dynamic_table.contains_dynamic_value(DT_MIPS_GOTSYM) {
        return;
    }
    let (Ok(got_local_entry_count), Ok(got_symbol_index)) =
        (dynamic_table.get_dynamic_value(DT_MIPS_LOCAL_GOTNO), dynamic_table.get_dynamic_value(DT_MIPS_GOTSYM))
    else {
        return;
    };
    if i64::from(symbol_index) < got_symbol_index {
        return; // assume non-external symbol
    }
    let got_index = got_local_entry_count + (i64::from(symbol_index) - got_symbol_index);
    let got_base = elf_load_helper.get_default_address(got_base_offset - elf_load_helper.get_image_base_word_adjustment_offset());
    // Need to apply adjusted address since fixupGot will re-adjust for image base shift
    let image_shift = elf_load_helper.get_image_base_word_adjustment_offset();
    let symbol_offset = address.offset().wrapping_sub(image_shift);
    if let Err(message) = set_table_entry_if_zero(elf_load_helper, &got_base, got_index, symbol_offset) {
        elf_load_helper.log(&format!("Failed to update .got table entry: {message}"));
    }
}

/// `processMipsHeaders`: the `PT_MIPS_OPTIONS` / `SHT_MIPS_OPTIONS` / `DT_MIPS_OPTIONS` option records and the
/// `PT_MIPS_REGINFO` / `SHT_MIPS_REGINFO` record.
fn process_mips_headers(elf_load_helper: &dyn ElfLoadHelper) {
    let elf = elf_load_helper.get_elf_header();
    let mut options_addr: Option<Address> = None;
    let mut reg_info_addr: Option<Address> = None;
    for header in elf.get_program_headers() {
        let header_type = header.get_type();
        if header_type == PT_MIPS_OPTIONS {
            options_addr = elf_load_helper.find_load_address(header, 0);
        } else if header_type == PT_MIPS_REGINFO {
            reg_info_addr = elf_load_helper.find_load_address(header, 0);
        }
    }
    for header in elf.get_sections() {
        let header_type = header.get_type();
        if header_type == SHT_MIPS_OPTIONS {
            options_addr = elf_load_helper.find_load_address(header, 0);
        } else if header_type == SHT_MIPS_REGINFO {
            reg_info_addr = elf_load_helper.find_load_address(header, 0);
        }
    }
    if options_addr.is_none() {
        if let Some(dynamic_table) = elf.get_dynamic_table() {
            if dynamic_table.contains_dynamic_value(DT_MIPS_OPTIONS) {
                if let Ok(value) = dynamic_table.get_dynamic_value(DT_MIPS_OPTIONS) {
                    options_addr = Some(elf_load_helper.get_default_address(elf.adjust_address_for_prelink(value)));
                }
            }
        }
    }
    if let Some(addr) = options_addr {
        process_mips_options(elf_load_helper, &addr);
    }
    if let Some(addr) = reg_info_addr {
        process_mips_reg_info(elf_load_helper, &addr);
    }
}

/// `processMipsOptions`: each option record of the `.MIPS.options` block gets an `ElfNN_MipsOptionHeader`; an
/// `ODK_REGINFO` record is followed by the register info structure, any other record's description bytes by a byte
/// array.
fn process_mips_options(elf_load_helper: &dyn ElfLoadHelper, options_addr: &Address) {
    let elf64 = elf_load_helper.get_elf_header().is64_bit();
    let prefix = if elf64 { "Elf64" } else { "Elf32" };
    let kinds = [
        "ODK_NULL",
        "ODK_REGINFO",
        "ODK_EXCEPTIONS",
        "ODK_PAD",
        "ODK_HWPATCH",
        "ODK_FILL",
        "ODK_TAGS",
        "ODK_HWAND",
        "ODK_HWOR",
        "ODK_GP_GROUP",
        "ODK_IDENT",
        "ODK_PAGESIZE",
    ];
    let make_header = || -> Option<Box<dyn crate::program::model::data::data_type::DataType>> {
        let kind = enum_type(&format!("{prefix}_MipsOptionKind"), 1, kinds.iter().enumerate().map(|(i, n)| (*n, i as i64)));
        let mut header = ElfStruct::new(&format!("{prefix}_MipsOptionHeader"));
        header.add(kind, "kind").ok()?;
        header.add(byte(), "size").ok()?;
        header.add(word(), "section").ok()?;
        header.add(dword(), "info").ok()?;
        Some(header.finish())
    };
    const HEADER_LENGTH: i64 = 8;
    let program = elf_load_helper.get_program();
    let Some(memory) = program.get_memory() else { return };
    let mut limit: i64 = memory
        .get_block(options_addr)
        .map_or(0, |block| block.get_end().offset().wrapping_sub(options_addr.offset()) as i64 + 1);
    let mut next = options_addr.clone();
    let mut option_data_size: i64 = 0;
    while limit >= HEADER_LENGTH {
        let Ok(moved) = next.add_no_wrap(option_data_size) else { return };
        next = moved;
        let Ok(kind) = memory.get_byte(&next) else { return };
        if kind == 0 {
            break;
        }
        let Some(header) = make_header() else { return };
        let header_length = i64::from(header.get_length());
        elf_load_helper.create_data(next.clone(), header);
        let Ok(size_byte) = next.add_no_wrap(1).map_err(|_| ()).and_then(|a| memory.get_byte(&a).map_err(|_| ())) else { return };
        let size = i64::from(size_byte) - header_length;
        option_data_size = size + size % 8;
        let Ok(moved) = next.add_no_wrap(header_length) else { return };
        next = moved;
        if kind == ODK_REGINFO {
            process_mips_reg_info(elf_load_helper, &next);
        } else if option_data_size > 0 {
            // consume unprocessed option description bytes
            if let Ok(bytes) = array(byte(), option_data_size as i32, 1) {
                elf_load_helper.create_data(next.clone(), bytes);
            }
        }
        limit -= HEADER_LENGTH + option_data_size;
    }
}

/// `buildRegInfoStructure`.
fn build_reg_info_structure(elf64: bool) -> Option<Box<dyn crate::program::model::data::data_type::DataType>> {
    let prefix = if elf64 { "Elf64" } else { "Elf32" };
    const GPRS: [&str; 32] = [
        "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2", "s3",
        "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra",
    ];
    let names: Vec<(String, i64)> = GPRS.iter().enumerate().map(|(i, r)| (format!("gpr_{r}"), 1i64 << i)).collect();
    let gpr_mask = enum_type(&format!("{prefix}_GPRMask_MIPS"), 4, names.iter().map(|(n, v)| (n.as_str(), *v)));
    let mut s = ElfStruct::new(&format!("{prefix}_RegInfo_MIPS"));
    s.add(gpr_mask, "ri_gprmask").ok()?;
    if elf64 {
        s.add(dword(), "ri_pad").ok()?;
    }
    s.add(array(dword(), 4, 4).ok()?, "ri_cprmask").ok()?;
    if elf64 {
        s.add(qword(), "ri_gp_value").ok()?;
    } else {
        s.add(dword(), "ri_gp_value").ok()?;
    }
    Some(s.finish())
}

/// `processMipsRegInfo`: the register info record is marked up and its `ri_gp_value` becomes the pinned
/// `_mips_gp0_value` label (when it is the only gp0 value).
fn process_mips_reg_info(elf_load_helper: &dyn ElfLoadHelper, reg_info_addr: &Address) {
    let elf = elf_load_helper.get_elf_header();
    let is64 = elf.is64_bit();
    let program = elf_load_helper.get_program();
    // existing gp0 symbols (`SymbolUtilities.getLabelOrFunctionSymbol` reports a second one as an error)
    let existing: Vec<Address> = program
        .get_symbol_table()
        .and_then(|table| table.get_symbols_by_name(MIPS_GP0_VALUE_SYMBOL).ok())
        .map(|symbols| symbols.iter().map(|s| s.get_address()).collect())
        .unwrap_or_default();
    let multiple_gp0 = existing.len() > 1;
    let other_gp0_value = existing.first().map(|a| a.offset());

    let Some(structure) = build_reg_info_structure(is64) else { return };
    elf_load_helper.create_data(reg_info_addr.clone(), structure);

    // ri_gp_value: the last 4 (ELF32) or 8 (ELF64) bytes of the record
    let value_size: i64 = if is64 { 8 } else { 4 };
    let record_len: i64 = if is64 { 32 } else { 24 };
    let Ok(value_addr) = reg_info_addr.add_no_wrap(record_len - value_size) else { return };
    let mut bytes = vec![0u8; value_size as usize];
    {
        let Some(memory) = program.get_memory() else { return };
        if memory.get_bytes(&value_addr, &mut bytes) != bytes.len() {
            return; // No memory defined - possible *.debug file
        }
    }
    let gp0 = bytes.iter().enumerate().fold(0u64, |acc, (i, b)| {
        let shift = if elf.is_big_endian() { (bytes.len() - 1 - i) * 8 } else { i * 8 };
        acc | (u64::from(*b) << shift)
    });
    if multiple_gp0 || other_gp0_value.is_some() {
        if multiple_gp0 || Some(gp0 as i64) != other_gp0_value {
            elf_load_helper.log(&format!("Multiple gp0 values defined (not supported): 0x{gp0:x}"));
        }
        return;
    }
    let gp_addr = elf_load_helper.get_default_address(gp0 as i64 - elf_load_helper.get_image_base_word_adjustment_offset());
    if elf_load_helper.create_symbol(gp_addr, MIPS_GP0_VALUE_SYMBOL, false, true, None).is_ok() {
        elf_load_helper.log(&format!("{MIPS_GP0_VALUE_SYMBOL}=0x{gp0:x}"));
    }
}

/// `processMipsDyanmics`: `DT_MIPS_GP_VALUE` becomes the `_mips_gp_value` label.
fn process_mips_dynamics(elf_load_helper: &dyn ElfLoadHelper) {
    let elf = elf_load_helper.get_elf_header();
    let Some(dynamic_table) = elf.get_dynamic_table() else { return };
    if !dynamic_table.contains_dynamic_value(DT_MIPS_GP_VALUE) {
        return;
    }
    let Ok(value) = dynamic_table.get_dynamic_value(DT_MIPS_GP_VALUE) else { return };
    let gp_value = elf.adjust_address_for_prelink(value);
    let gp_addr = elf_load_helper.get_default_address(gp_value);
    if elf_load_helper.create_symbol(gp_addr, MIPS_GP_VALUE_SYMBOL, false, false, None).is_ok() {
        elf_load_helper.log(&format!("{MIPS_GP_VALUE_SYMBOL}=0x{gp_value:x}"));
    }
}

/// `fixupGot`: the local GOT entries are pointers (re-based when the image moved), then those of the
/// global dynamic symbols; an undefined function symbol's entry also gets its external function linkage.
fn fixup_got(elf_load_helper: &dyn ElfLoadHelper, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
    let elf = elf_load_helper.get_elf_header();
    let (Some(dynamic_table), Some(dynamic_symbols)) = (elf.get_dynamic_table(), elf.get_dynamic_symbol_table()) else {
        return Ok(());
    };
    if !dynamic_table.contains_dynamic_value(DT_MIPS_LOCAL_GOTNO) || !dynamic_table.contains_dynamic_value(DT_MIPS_GOTSYM) {
        return Ok(());
    }
    let Some(got_base_offset) = elf_load_helper.get_got_value() else { return Ok(()) };
    let image_shift = elf_load_helper.get_image_base_word_adjustment_offset();
    let got_base = elf_load_helper.get_default_address(got_base_offset - image_shift);
    let (Ok(got_local_entry_count), Ok(got_symbol_index)) =
        (dynamic_table.get_dynamic_value(DT_MIPS_LOCAL_GOTNO), dynamic_table.get_dynamic_value(DT_MIPS_GOTSYM))
    else {
        return Ok(());
    };
    let symbols = dynamic_symbols.get_symbols();
    let pointer = || Box::new(PointerDataType::new(None));

    // process local symbol got entries
    for i in 0..got_local_entry_count {
        monitor.check_cancelled()?;
        match adjust_table_entry_if_non_zero(elf_load_helper, &got_base, i, image_shift) {
            Ok(entry) => {
                elf_load_helper.create_data(entry, pointer());
            }
            Err(message) => {
                elf_load_helper.log(&format!("Failed to adjust GOT: {message}"));
                return Ok(());
            }
        }
    }

    // process global/external symbol got entries
    let mut got_index = got_local_entry_count;
    for symbol in symbols.iter().skip(got_symbol_index.max(0) as usize) {
        monitor.check_cancelled()?;
        let entry = match adjust_table_entry_if_non_zero(elf_load_helper, &got_base, got_index, image_shift) {
            Ok(entry) => entry,
            Err(message) => {
                elf_load_helper.log(&format!("Failed to adjust GOT: {message}"));
                return Ok(());
            }
        };
        got_index += 1;
        elf_load_helper.create_data(entry.clone(), pointer());
        if symbol.is_function() && symbol.get_section_header_index() == 0 {
            // ensure that external function/thunk are created in absence of sections
            if let Some(name) = symbol.get_name_as_string().filter(|n| !n.trim().is_empty()) {
                if let Some(ref_addr) = read_pointer(elf_load_helper, &entry) {
                    elf_load_helper.create_external_function_linkage(name, ref_addr, Some(entry));
                }
            }
        }
    }
    Ok(())
}

/// `fixupMipsGot`: the `DT_MIPS_PLTGOT` entries of the global undefined function symbols below
/// `DT_MIPS_GOTSYM` become pointers.
fn fixup_mips_got(elf_load_helper: &dyn ElfLoadHelper, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
    let elf = elf_load_helper.get_elf_header();
    let (Some(dynamic_table), Some(dynamic_symbols)) = (elf.get_dynamic_table(), elf.get_dynamic_symbol_table()) else {
        return Ok(());
    };
    if !dynamic_table.contains_dynamic_value(DT_MIPS_PLTGOT) || !dynamic_table.contains_dynamic_value(DT_MIPS_GOTSYM) {
        return Ok(());
    }
    let program = elf_load_helper.get_program();
    let Some(plt_got_base) = program
        .get_symbol_table()
        .and_then(|table| table.get_symbols_by_name("__DT_MIPS_PLTGOT").ok())
        .and_then(|symbols| if symbols.len() == 1 { symbols.first().map(|s| s.get_address()) } else { None })
    else {
        return Ok(()); // unexpected
    };
    let Ok(got_symbol_index) = dynamic_table.get_dynamic_value(DT_MIPS_GOTSYM) else { return Ok(()) };
    let image_shift = elf_load_helper.get_image_base_word_adjustment_offset();
    let mut got_entry_index = 1;
    for symbol in dynamic_symbols.get_symbols().iter().take(got_symbol_index.max(0) as usize) {
        monitor.check_cancelled()?;
        if !symbol.is_function() || !symbol.is_global() || symbol.get_section_header_index() != 0 {
            continue;
        }
        got_entry_index += 1;
        match adjust_table_entry_if_non_zero(elf_load_helper, &plt_got_base, got_entry_index, image_shift) {
            Ok(entry) => {
                elf_load_helper.create_data(entry, Box::new(PointerDataType::new(None)));
            }
            Err(message) => {
                elf_load_helper.log(&format!("Failed to adjust MIPS GOT: {message}"));
                return Ok(());
            }
        }
    }
    Ok(())
}

/// The size in bytes of a table entry.
fn entry_size(elf_load_helper: &dyn ElfLoadHelper) -> i64 {
    if elf_load_helper.get_elf_header().is64_bit() {
        8
    } else {
        4
    }
}

/// Reads a table entry as an unsigned value.
fn read_entry(elf_load_helper: &dyn ElfLoadHelper, entry: &Address) -> Result<u64, String> {
    let size = entry_size(elf_load_helper) as usize;
    let mut bytes = vec![0u8; size];
    let program = elf_load_helper.get_program();
    let memory = program.get_memory().ok_or("program has no memory")?;
    if memory.get_bytes(entry, &mut bytes) != size {
        return Err(format!("no memory at {entry}"));
    }
    let big_endian = elf_load_helper.get_elf_header().is_big_endian();
    Ok(bytes.iter().enumerate().fold(0u64, |acc, (i, b)| {
        let shift = if big_endian { (size - 1 - i) * 8 } else { i * 8 };
        acc | (u64::from(*b) << shift)
    }))
}

/// Writes a table entry.
fn write_entry(elf_load_helper: &dyn ElfLoadHelper, entry: &Address, value: u64) -> Result<(), String> {
    let size = entry_size(elf_load_helper) as usize;
    let big_endian = elf_load_helper.get_elf_header().is_big_endian();
    let bytes: Vec<u8> = if big_endian {
        value.to_be_bytes()[8 - size..].to_vec()
    } else {
        value.to_le_bytes()[..size].to_vec()
    };
    let program = elf_load_helper.get_program();
    let mut memory = program.get_memory_mut().ok_or("program has no memory")?;
    memory.set_bytes(entry, &bytes).map_err(|e| e.to_string())
}

/// The pointer stored at a GOT entry, as an address of the default space.
fn read_pointer(elf_load_helper: &dyn ElfLoadHelper, entry: &Address) -> Option<Address> {
    let value = read_entry(elf_load_helper, entry).ok()?;
    Some(elf_load_helper.get_default_address(value as i64 - elf_load_helper.get_image_base_word_adjustment_offset()))
}

/// `adjustTableEntryIfNonZero`: the entry address, after adding `adjustment` to a nonzero value.
fn adjust_table_entry_if_non_zero(
    elf_load_helper: &dyn ElfLoadHelper,
    table_base: &Address,
    entry_index: i64,
    adjustment: i64,
) -> Result<Address, String> {
    let size = entry_size(elf_load_helper);
    let entry = table_base.add_no_wrap(entry_index * size).map_err(|e| e.to_string())?;
    if adjustment != 0 {
        let offset = read_entry(elf_load_helper, &entry)?;
        let new_value = if size == 8 { offset.wrapping_add(adjustment as u64) } else { u64::from((offset as u32).wrapping_add(adjustment as u32)) };
        if offset != 0 && offset != new_value {
            elf_load_helper.add_artificial_reloc_table_entry(entry.clone(), size as i32);
            write_entry(elf_load_helper, &entry, new_value)?;
        }
    }
    Ok(entry)
}

/// `setTableEntryIfZero`.
fn set_table_entry_if_zero(
    elf_load_helper: &dyn ElfLoadHelper,
    table_base: &Address,
    entry_index: i64,
    value: i64,
) -> Result<(), String> {
    let size = entry_size(elf_load_helper);
    let entry = table_base.add_no_wrap(entry_index * size).map_err(|e| e.to_string())?;
    let offset = read_entry(elf_load_helper, &entry)?;
    if offset == 0 && value != 0 {
        elf_load_helper.add_artificial_reloc_table_entry(entry.clone(), size as i32);
        write_entry(elf_load_helper, &entry, value as u64)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The first relocation of `shapes-mips64-O2.o` (`r_sym` 0x46, `r_ssym` 0, `r_type3` HI16, `r_type2` SUB,
    /// `r_type1` GPREL16): 46 00 00 00 | 00 05 18 07 in a little-endian file.
    #[test]
    fn packed_mips64_info_decodes_little_endian() {
        let info = i64::from_le_bytes([0x46, 0, 0, 0, 0x00, 0x05, 0x18, 0x07]);
        let d = decode_mips64_info(info, true);
        assert_eq!((d.symbol_index, d.special_symbol_index), (0x46, 0));
        assert_eq!(d.type_, 0x05_18_07);
    }

    /// The same record in a big-endian file: `r_sym` is the high word, `r_type1` the low byte.
    #[test]
    fn packed_mips64_info_decodes_big_endian() {
        let info = i64::from_be_bytes([0, 0, 0, 0x46, 0x02, 0x05, 0x18, 0x07]);
        let d = decode_mips64_info(info, false);
        assert_eq!((d.symbol_index, d.special_symbol_index), (0x46, 2));
        assert_eq!(d.type_, 0x05_18_07);
    }

    use super::*;

    #[test]
    fn the_extension_names_its_data_types_with_the_mips_suffix() {
        assert_eq!(MipsElfExtension::new().get_data_type_suffix(), Some("_MIPS"));
    }

    #[test]
    fn the_reg_info_structure_is_24_bytes_for_elf32_and_32_for_elf64() {
        let elf32 = build_reg_info_structure(false).expect("elf32");
        assert_eq!(elf32.get_name(), "Elf32_RegInfo_MIPS");
        assert_eq!(elf32.get_length(), 24);
        let elf64 = build_reg_info_structure(true).expect("elf64");
        assert_eq!(elf64.get_name(), "Elf64_RegInfo_MIPS");
        assert_eq!(elf64.get_length(), 32);
    }

    #[test]
    fn the_mips_dynamic_and_symbol_constants_have_the_abi_values() {
        assert_eq!(DT_MIPS_LOCAL_GOTNO, 0x7000000a);
        assert_eq!(DT_MIPS_GOTSYM, 0x70000013);
        assert_eq!(DT_MIPS_GP_VALUE, 0x70000030);
        assert_eq!(DT_MIPS_PLTGOT, 0x70000032);
        assert_eq!(PT_MIPS_REGINFO, 0x70000000);
        assert_eq!(SHT_MIPS_REGINFO, 0x70000006);
        assert_eq!(STO_MIPS_MIPS16 & 0xf0, 0xf0);
    }

    #[test]
    fn the_extension_adds_the_dt_mips_types_to_the_dynamic_type_map() {
        let mut map = std::collections::HashMap::new();
        crate::format::elf::elf_dynamic_type::add_default_types(&mut map);
        let before = map.len();
        MipsElfExtension::new().add_dynamic_types(&mut map);
        assert_eq!(map.len() - before, 46);
        let base = &map[&0x7000_0006];
        assert_eq!(base.name, "DT_MIPS_BASE_ADDRESS");
        assert_eq!(base.value_type, ElfDynamicValueType::Address);
        assert_eq!(map[&0x7000_0004].value_type, ElfDynamicValueType::String);
        assert_eq!(map[&0x7000_0035].name, "DT_MIPS_RLD_MAP_REL");
        assert_eq!(map[&0x7000_0035].value_type, ElfDynamicValueType::Value);
    }
}
