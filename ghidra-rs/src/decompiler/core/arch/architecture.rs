//! The decompiler's description of the machine being analysed (`architecture.hh/.cc`).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::decompiler::core::address::{calc_mask, Address, Range, RangeList, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatFormatSet;
use crate::decompiler::core::inject::{ExecutableEnv, InjectContext, InjectKind, PcodeInjectLibrary};
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::transform::LanedRegister;
use crate::decompiler::core::userop::{SegmentExecutor, SegmentOp, UserOpManage, UserPcodeOp};
use crate::decompiler::core::fspec::{AssignContext, ModelId, ParameterPieces, PrototypePieces, ProtoModel};
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::space::{AddrSpace, SpaceId, SpaceKind, SpaceType};
use crate::decompiler::core::space_manager::{AddrSpaceManager, ResolvedAddress, TruncationTag};
use crate::decompiler::core::string_manager::{CharType, StringManager};
use crate::decompiler::core::typeop::TypeOpTable;
use crate::decompiler::core::types::TypeFactory;
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{
    ELEM_AGGRESSIVETRIM,
    ATTRIB_ALIGN, ATTRIB_BIGENDIAN, ATTRIB_DELAY, ATTRIB_GROWTH, ATTRIB_NAME, ATTRIB_PARENT, ATTRIB_REGISTER,
    ATTRIB_REVERSEJUSTIFY, ATTRIB_SIGNEXT, ATTRIB_SPACE, ATTRIB_STYLE, ATTRIB_UNIQBASE, ATTRIB_VOLATILE, ELEM_COMPILER_SPEC, ELEM_DEADCODEDELAY,
    ELEM_DEFAULT_PROTO, ELEM_EVAL_CALLED_PROTOTYPE, ELEM_EVAL_CURRENT_PROTOTYPE, ELEM_FUNCPTR, ELEM_GLOBAL,
    ELEM_INFERPTRBOUNDS, ELEM_JUMPASSIST, ELEM_MODELALIAS, ELEM_NOHIGHPTR, ELEM_PREFERSPLIT, ELEM_PROCESSOR_SPEC,
    ELEM_PROTOTYPE, ELEM_READONLY, ELEM_REGISTER, ELEM_REGISTER_DATA, ELEM_RESOLVEPROTOTYPE, ELEM_RETURNADDRESS, ELEM_SEGMENTOP, ELEM_SLEIGH,
    ELEM_SPACEBASE, ELEM_STACKPOINTER, ELEM_TRUNCATE_SPACE, ELEM_CALLFIXUP, ELEM_CALLOTHERFIXUP, ELEM_VOLATILE,
};
use crate::program::model::pcode::packed::PackedDecode;

use crate::decompiler::core::heritage::{PreferSplitManager, PreferSplitRecord};

use super::context_ghidra::ContextGhidra;
use super::ids::ATTRIB_VECTOR_LANE_SIZES;
use super::load_image_program::ProgramLoadImage;
use super::program::{DecompilerProgram, InstrPcode, InstrPcodeError};

/// Tagged regions of the *unique* space (`Translate::UniqueLayout`).
///
/// Everything below [`UniqueLayout::Analysis`] is claimed by SLEIGH's static temporaries, the
/// run-time temporaries of the p-code generator, and p-code injection; decompiler analysis
/// allocates its own temporaries from `Analysis` up. The two never overlap as long as the
/// language's unique base stays below `Analysis`, which [`Architecture::from_program`] checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniqueLayout {
    /// The run-time temporary for boolean inversion.
    RuntimeBooleanInvert,
    /// The run-time temporary storing the return value.
    RuntimeReturnLocation,
    /// The run-time temporary storing an effective address.
    RuntimeBitrangeEa,
    /// Temporaries for compiling p-code snippets.
    Inject,
    /// Temporaries for decompiler analysis (an absolute offset).
    Analysis,
}

impl UniqueLayout {
    /// The offset constant of the C++ enum.
    pub const fn offset(self) -> u64 {
        match self {
            UniqueLayout::RuntimeBooleanInvert => 0,
            UniqueLayout::RuntimeReturnLocation => 0x80,
            UniqueLayout::RuntimeBitrangeEa => 0x100,
            UniqueLayout::Inject => 0x200,
            UniqueLayout::Analysis => 0x1000_0000,
        }
    }
}

/// Split combined structure fields (`OptionSplitDatatypes::option_struct`).
pub const SPLIT_STRUCT: u32 = 1;
/// Split combined array elements (`OptionSplitDatatypes::option_array`).
pub const SPLIT_ARRAY: u32 = 2;
/// Split combined `LOAD` and `STORE` operations (`OptionSplitDatatypes::option_pointer`).
pub const SPLIT_POINTER: u32 = 4;

/// The machine a function is decompiled for, built from a [`DecompilerProgram`].
///
/// This is the part of C++ `Architecture` (with `ArchitectureGhidra`, `GhidraTranslate`,
/// `ContextGhidra` and `LoadImageGhidra` folded in) that does not need data types, symbols,
/// prototypes or p-code injection. Those arrive with the tasks that port them; see
/// [`Architecture::from_program`] for what is and is not initialised.
pub struct Architecture<'a> {
    program: &'a dyn DecompilerProgram,
    archid: String,
    spaces: AddrSpaceManager,
    big_endian: bool,
    unique_base: u64,
    floats: Arc<FloatFormatSet>,
    inst: Vec<Option<OpBehavior>>,
    context: ContextGhidra<'a>,
    loader: ProgramLoadImage<'a>,
    pointer_size: u32,
    infer_ptr_spaces: Vec<SpaceId>,
    global_ranges: RangeList,
    readonly_ranges: RangeList,
    /// `splitrecords`: the registers to split in two before heritage (`<prefersplit>`), sorted.
    split_records: Vec<PreferSplitRecord>,
    models: Vec<ProtoModel>,
    model_names: BTreeMap<String, ModelId>,
    default_model: Option<ModelId>,
    eval_current: Option<ModelId>,
    eval_called: Option<ModelId>,
    default_return_addr: Option<VarnodeData>,
    userops: UserOpManage,
    inject: PcodeInjectLibrary,
    volatile_ranges: RangeList,
    lanerecords: Vec<LanedRegister>,
    funcptr_align: i32,
    nan_ignore_all: bool,
    aggressive_ext_trim: bool,
    split_datatype_config: u32,
    max_jumptable_size: u32,
    /// `readonlypropagate`: read-only memory is a constant (the `readonly` option).
    readonly_propagate: bool,
    /// `stringManager`: the cache of strings found in the image and the internal strings that
    /// `Funcdata::getInternalString` registers (`StringManagerUnicode`, 2048 characters).
    strings: StringManager,

    /// `trim_recurse_max`: how many levels to let parameter trims recurse.
    trim_recurse_max: i32,
    /// `max_implied_ref`: the most reads an implied varnode may have.
    max_implied_ref: i32,
    /// `max_term_duplication`: the most terms duplicated without a new variable.
    max_term_duplication: i32,
    /// `max_instructions`: the most instructions processed in one function.
    max_instructions: u32,
    /// `infer_pointers`: infer pointers from constants that are likely addresses (`inferconstptr`).
    infer_pointers: bool,
    /// `analyze_for_loops`: attempt conversion of `while` loops to `for` loops (`analyzeforloops`).
    analyze_for_loops: bool,
    /// `nan_ignore_compare`: ignore the NaN operations that guard floating-point comparisons.
    nan_ignore_compare: bool,
    /// `alias_block_level`: aliases blocked by 0=none, 1=struct, 2=array, 3=all (`aliasblock`).
    alias_block_level: i32,
}

/// The number of characters `StringManagerUnicode` keeps (`sleigh_arch.cc`).
const MAX_STRING_CHARS: i32 = 2048;

impl<'a> Architecture<'a> {
    /// Build the architecture of `program` (`Architecture::init`).
    ///
    /// The steps of `init`, in C++ order, and what became of them:
    ///
    /// | `init` step | here |
    /// |---|---|
    /// | `buildLoader`, `resolveArchitecture` (`archid` = `ghidra`) | done: [`ProgramLoadImage`] |
    /// | `buildSpecFile` | the program hands over its `<sleigh>` and `<compiler_spec>` documents |
    /// | `buildContext` | done: [`ContextGhidra`] |
    /// | `buildTypegrp`, `buildCoreTypes` | D3a/D3b (`TypeFactory`) |
    /// | `buildCommentDB`, `buildStringManager`, `buildConstantPool` | D15 (comments, strings, cpool seams) |
    /// | `buildDatabase` (global `Scope`) | D11a |
    /// | `restoreFromSpec`: translator decode, `copySpaces`, `fspec`/`iop`/`join` spaces | done |
    /// | `restoreFromSpec`: `userops.initialize` | done: [`userops`](Self::userops) |
    /// | `restoreFromSpec`: `buildPcodeInjectLibrary` | done: [`inject_library`](Self::inject_library) |
    /// | `parseProcessorConfig` | done for `<data_space>` (via [`DecompilerProgram::default_data_space`]); `<segmentop>`, `<jumpassist>`, `<volatile>` (op names and ranges) and `<register_data>` (laned registers, volatile registers) are decoded from [`DecompilerProgram::processor_spec`] (the volatile ranges are kept in [`volatile_ranges`](Self::volatile_ranges) for D11, the lane records in [`laned_registers`](Self::laned_registers)); `<incidentalcopy>` and `<inferptrbounds>` of the processor specification wait for D11 (symbol properties) |
    /// | `setDefaultFloatFormats` | done: [`DecompilerProgram::float_formats`] |
    /// | `parseCompilerConfig` | done for `<stackpointer>`, `<spacebase>`, `<readonly>`, `<global>`, `<nohighptr>`, `<deadcodedelay>`, `<inferptrbounds>`; `<returnaddress>`, `<default_proto>`, `<prototype>`, `<resolveprototype>`, `<eval_current_prototype>`, `<eval_called_prototype>` and `<modelalias>` (D8: the [`ProtoModel`] list, see [`models`](Self::models)); `<data_organization>`/`<enum>` wait for D3a, `<callfixup>`/`<callotherfixup>`/`<segmentop>` are decoded into the injection library and user-op manager, `<prefersplit>` fills [`split_records`](Self::split_records) (S2), `<funcptr>` and `<aggressivetrim>` (the `signext` attribute), `<context_data>` is ignored as `ContextGhidra` ignores it. Elements not listed are skipped |
    /// | `buildAction` (`ActionDatabase`) | D17 |
    /// | `print->initializeFromArchitecture` | later (printc) |
    /// | `symboltab->adjustCaches`, `buildSymbols` | D11 |
    /// | `postSpecFile` (`cacheAddrSpaceProperties`) | done; `initializeSegments` is [`resolve_constant`](Self::resolve_constant) |
    /// | `buildInstructions` (`TypeOp::registerInstructions`) | the `OpBehavior` half is done ([`behavior`](Self::behavior)); the `TypeOp` half is [`build_type_ops`](Self::build_type_ops) (D6b), which waits for the architecture to own a `TypeFactory` |
    /// | `fillinReadOnlyFromLoader` | the read-only ranges are collected in [`readonly_ranges`](Self::readonly_ranges) (loader and `<readonly>`); entering them into the symbol table is D11 |
    ///
    /// # Errors
    /// Fails if the specification documents are malformed, name an unknown space or register,
    /// or if the language's unique space overlaps the range reserved for analysis temporaries
    /// ([`UniqueLayout::Analysis`]).
    pub fn from_program(program: &'a dyn DecompilerProgram) -> CoreResult<Self> {
        let floats = Arc::new(program.float_formats());
        let mut arch = Architecture {
            program,
            archid: "ghidra".to_string(),
            spaces: AddrSpaceManager::new(),
            big_endian: false,
            unique_base: 0,
            inst: OpBehavior::register_instructions(Some(Arc::clone(&floats))),
            floats,
            context: ContextGhidra::new(program),
            loader: ProgramLoadImage::new(program),
            pointer_size: 0,
            infer_ptr_spaces: Vec::new(),
            global_ranges: RangeList::new(),
            readonly_ranges: RangeList::new(),
            split_records: Vec::new(),
            models: Vec::new(),
            model_names: BTreeMap::new(),
            default_model: None,
            eval_current: None,
            eval_called: None,
            default_return_addr: None,
            userops: UserOpManage::new(),
            inject: PcodeInjectLibrary::new(0),
            volatile_ranges: RangeList::new(),
            lanerecords: Vec::new(),
            funcptr_align: 0,
            nan_ignore_all: false,
            aggressive_ext_trim: false,
            split_datatype_config: SPLIT_STRUCT | SPLIT_ARRAY | SPLIT_POINTER,
            max_jumptable_size: 1024,
            readonly_propagate: false,
            strings: StringManager::new(MAX_STRING_CHARS),

            trim_recurse_max: 5,
            max_implied_ref: 2, // 2 is best, in specific cases a higher number might be good
            max_term_duplication: 2, // 2 and 3 (4) are reasonable
            max_instructions: 100_000,
            infer_pointers: true,
            analyze_for_loops: true,
            nan_ignore_compare: true, // Ignore only NaN operations associated with floating-point comparisons
            alias_block_level: 2, // Block structs and arrays by default, but not more primitive data-types
        };
        arch.restore_from_spec()?;
        arch.cache_addr_space_properties();
        use crate::decompiler::core::load_image::LoadImage;
        arch.loader.get_readonly(&mut arch.readonly_ranges);
        Ok(arch)
    }

    /// `restoreFromSpec`, without the parts that wait for later tasks.
    fn restore_from_spec(&mut self) -> CoreResult<()> {
        let program = self.program;

        // GhidraTranslate::initialize / decode: the <sleigh> document.
        let tspec = program.translator_spec()?;
        let empty = AddrSpaceManager::new();
        let decoder = PackedDecode::new(empty.marshal_factory(), tspec);
        self.decode_translator(&decoder)?;

        // modifySpaces/copySpaces are the identity here: the manager was decoded in place.
        let n = self.spaces.num_spaces();
        let fspec = AddrSpace::fspec(self.next_index(n)?);
        self.spaces.insert_space(fspec)?;
        let n = self.spaces.num_spaces();
        let iop = AddrSpace::iop(self.next_index(n)?);
        self.spaces.insert_space(iop)?;
        let n = self.spaces.num_spaces();
        let join = AddrSpace::join(self.next_index(n)?, self.big_endian);
        self.spaces.insert_space(join)?;

        // userops.initialize, then buildPcodeInjectLibrary (the library is created empty)
        self.userops.initialize(program)?;

        // parseProcessorConfig: <data_space>
        let data_space = program.default_data_space()?;
        self.spaces.set_default_data_space(data_space)?;
        let pspec = program.processor_spec()?;
        if !pspec.is_empty() {
            let decoder = PackedDecode::new(self.spaces.marshal_factory(), pspec);
            self.decode_processor_spec(&decoder)?;
        }

        // parseCompilerConfig
        let cspec = program.compiler_spec()?;
        let decoder = PackedDecode::new(self.spaces.marshal_factory(), cspec);
        self.decode_compiler_spec(&decoder)?;

        // Translate::setDefaultFloatFormats and TypeFactory::setupSizes (pointer size)
        let data = self.spaces.default_data_space().ok_or_else(|| CoreError::low("No default data space"))?;
        self.pointer_size = self.spaces.space(data).addr_size();
        Ok(())
    }

    fn next_index(&self, n: usize) -> CoreResult<SpaceId> {
        if n > SpaceId::MAX_INDEX as usize {
            return Err(CoreError::low("Too many address spaces"));
        }
        Ok(SpaceId(n as u8))
    }

    /// `GhidraTranslate::decode`: the `<sleigh>` element.
    fn decode_translator(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_SLEIGH)?;
        self.big_endian = decoder.read_bool_with_id(ATTRIB_BIGENDIAN)?;
        let uniq = decoder.read_unsigned_integer_with_id(ATTRIB_UNIQBASE)?;
        if uniq >= UniqueLayout::Analysis.offset() {
            return Err(CoreError::low(format!(
                "The unique space base 0x{uniq:x} reaches the range reserved for decompiler analysis (0x{:x})",
                UniqueLayout::Analysis.offset()
            )));
        }
        self.unique_base = uniq;
        self.spaces.decode_spaces(decoder)?;
        while decoder.peek_element()? == ELEM_TRUNCATE_SPACE.id {
            let tag = TruncationTag::decode(decoder)?;
            self.spaces.truncate_space(&tag)?;
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// `parseProcessorConfig`, for the elements that build user-op descriptions: `<segmentop>`,
    /// `<jumpassist>` and `<volatile>`. The other elements are skipped (D4 and later tasks).
    fn decode_processor_spec(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let program = self.program;
        let elem = decoder.open_element_with_id(ELEM_PROCESSOR_SPEC)?;
        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_SEGMENTOP.id {
                self.userops.decode_segment_op(decoder, &mut self.spaces, program, &mut self.inject)?;
            } else if sub == ELEM_JUMPASSIST.id {
                self.userops.decode_jump_assist(decoder, &mut self.inject)?;
            } else if sub == ELEM_VOLATILE.id {
                // decodeVolatile: the two op names, then the volatile ranges
                let id = decoder.open_element()?;
                self.userops.decode_volatile(decoder)?;
                while decoder.peek_element()? != 0 {
                    let r = Range::decode(decoder, &self.spaces, program)?;
                    self.volatile_ranges.insert_range(r.space, r.first, r.last);
                }
                decoder.close_element(id)?;
            } else if sub == ELEM_REGISTER_DATA.id {
                self.decode_register_data(decoder)?;
            } else {
                let id = decoder.open_element()?;
                decoder.close_element_skipping(id)?;
            }
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// `decodeRegisterData`: the `<register_data>` element. A `<register>` with a
    /// `vector_lane_sizes` attribute adds to the laned-register records (one per register size,
    /// the union of the lane sizes of every register of that size); one with `volatile` joins the
    /// volatile ranges. Other registers of the list are skipped.
    fn decode_register_data(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let program = self.program;
        let mut masks: BTreeMap<i32, u32> = BTreeMap::new();
        let elem = decoder.open_element_with_id(ELEM_REGISTER_DATA)?;
        while decoder.peek_element()? != 0 {
            let sub = decoder.open_element_with_id(ELEM_REGISTER)?;
            let mut is_volatile = false;
            let mut lane_sizes = String::new();
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_VECTOR_LANE_SIZES.id {
                    lane_sizes = decoder.read_string()?;
                } else if attrib == ATTRIB_VOLATILE.id {
                    is_volatile = decoder.read_bool()?;
                }
            }
            if !lane_sizes.is_empty() || is_volatile {
                decoder.rewind_attributes();
                let storage = VarnodeData::decode_from_attributes(decoder, &mut self.spaces, program)?;
                if !lane_sizes.is_empty() {
                    let record = LanedRegister::parse_sizes(storage.size as i32, &lane_sizes)?;
                    *masks.entry(record.whole_size()).or_insert(0) |= record.size_bit_mask();
                }
                if is_volatile {
                    let last = storage.offset.wrapping_add(u64::from(storage.size)).wrapping_sub(1);
                    self.volatile_ranges.insert_range(storage.space, storage.offset, last);
                }
            }
            decoder.close_element(sub)?;
        }
        decoder.close_element(elem)?;
        self.lanerecords = masks
            .into_iter()
            .filter(|&(_, mask)| mask != 0)
            .map(|(size, mask)| LanedRegister::new(size, mask))
            .collect();
        Ok(())
    }

    /// `parseCompilerConfig`, for the elements this task owns.
    fn decode_compiler_spec(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let program = self.program;
        let elem = decoder.open_element_with_id(ELEM_COMPILER_SPEC)?;
        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_STACKPOINTER.id {
                self.decode_stack_pointer(decoder)?;
            } else if sub == ELEM_SPACEBASE.id {
                self.decode_spacebase(decoder)?;
            } else if sub == ELEM_READONLY.id {
                let id = decoder.open_element()?;
                while decoder.peek_element()? != 0 {
                    let r = Range::decode(decoder, &self.spaces, program)?;
                    self.readonly_ranges.insert_range(r.space, r.first, r.last);
                }
                decoder.close_element(id)?;
            } else if sub == ELEM_GLOBAL.id {
                // C++ keeps the ranges as `RangeProperties` until every space exists. Here the
                // compiler specification arrives packed, where a range's space is a typed
                // address-space attribute that `RangeProperties` (which reads the space as a
                // string, as the XML form allows) cannot read, so the ranges are decoded at once.
                // A range in the `stack` space created below is therefore not supported.
                let id = decoder.open_element()?;
                while decoder.peek_element()? != 0 {
                    let r = Range::decode(decoder, &self.spaces, program)?;
                    self.infer_ptr_spaces.push(r.space);
                    self.global_ranges.insert_range(r.space, r.first, r.last);
                }
                decoder.close_element(id)?;
            } else if sub == ELEM_NOHIGHPTR.id {
                let id = decoder.open_element()?;
                while decoder.peek_element()? != 0 {
                    let r = Range::decode(decoder, &self.spaces, program)?;
                    self.spaces.add_no_high_ptr(&r);
                }
                decoder.close_element(id)?;
            } else if sub == ELEM_PREFERSPLIT.id {
                self.decode_prefer_split(decoder)?;
            } else if sub == ELEM_DEADCODEDELAY.id {
                let id = decoder.open_element()?;
                let spc = self.spaces.decode_space_ref_with_id(decoder, ATTRIB_SPACE)?;
                let delay = decoder.read_signed_integer_with_id(ATTRIB_DELAY)?;
                decoder.close_element(id)?;
                if delay < 0 {
                    return Err(CoreError::low("Bad <deadcodedelay> tag"));
                }
                self.spaces.set_deadcode_delay(spc, delay as i32);
            } else if sub == ELEM_INFERPTRBOUNDS.id {
                let id = decoder.open_element()?;
                while decoder.peek_element()? != 0 {
                    let r = Range::decode(decoder, &self.spaces, program)?;
                    self.spaces.set_infer_ptr_bounds(&r);
                }
                decoder.close_element(id)?;
            } else if sub == ELEM_AGGRESSIVETRIM.id {
                self.decode_aggressive_trim(decoder)?;
            } else if sub == ELEM_FUNCPTR.id {
                self.decode_func_ptr_align(decoder)?;
            } else if sub == ELEM_RETURNADDRESS.id {
                self.decode_return_address(decoder)?;
            } else if sub == ELEM_DEFAULT_PROTO.id {
                self.decode_default_proto(decoder)?;
            } else if sub == ELEM_PROTOTYPE.id || sub == ELEM_RESOLVEPROTOTYPE.id {
                self.decode_proto(decoder)?;
            } else if sub == ELEM_EVAL_CALLED_PROTOTYPE.id || sub == ELEM_EVAL_CURRENT_PROTOTYPE.id {
                self.decode_proto_eval(decoder)?;
            } else if sub == ELEM_SEGMENTOP.id {
                self.userops.decode_segment_op(decoder, &mut self.spaces, program, &mut self.inject)?;
            } else if sub == ELEM_CALLFIXUP.id {
                let src = format!("{} : compiler spec", self.archid);
                self.inject.decode_inject(&src, "", InjectKind::CallFixup, decoder)?;
            } else if sub == ELEM_CALLOTHERFIXUP.id {
                self.userops.decode_call_other_fixup(decoder, &mut self.inject)?;
            } else if sub == ELEM_MODELALIAS.id {
                let id = decoder.open_element()?;
                let alias_name = decoder.read_string_with_id(ATTRIB_NAME)?;
                let parent_name = decoder.read_string_with_id(ATTRIB_PARENT)?;
                decoder.close_element(id)?;
                self.create_model_alias(&alias_name, &parent_name)?;
            } else {
                let id = decoder.open_element()?;
                decoder.close_element_skipping(id)?;
            }
        }
        decoder.close_element(elem)?;
        PreferSplitManager::initialize(&mut self.split_records);

        Ok(())
    }

    /// `decodePreferSplit`: a `<prefersplit>` element marks registers that the decompiler splits
    /// in half when it first sees them.
    fn decode_prefer_split(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let program = self.program;
        let elem = decoder.open_element_with_id(ELEM_PREFERSPLIT)?;
        let style = decoder.read_string_with_id(ATTRIB_STYLE)?;
        if style != "inhalf" {
            return Err(CoreError::low(format!("Unknown prefersplit style: {style}")));
        }
        while decoder.peek_element()? != 0 {
            let storage = VarnodeData::decode(decoder, &mut self.spaces, program)?;
            self.split_records.push(PreferSplitRecord::in_half(storage));
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// `decodeAggressiveTrim`: an `<aggressivetrim>` element configures how aggressively the
    /// decompiler trims inputs that look like they are sign extended (`signext`).
    fn decode_aggressive_trim(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_AGGRESSIVETRIM)?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_SIGNEXT.id {
                self.aggressive_ext_trim = decoder.read_bool()?;
            }
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// `decodeFuncPtrAlign`: a `<funcptr>` element turns on alignment analysis of function
    /// pointers; some architectures have aligned function pointers and encode extra information
    /// in the unused bits.
    fn decode_func_ptr_align(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_FUNCPTR)?;
        let mut align = decoder.read_signed_integer_with_id(ATTRIB_ALIGN)?;
        decoder.close_element(elem)?;
        if align == 0 {
            self.funcptr_align = 0; // No alignment
            return Ok(());
        }
        let mut bits = 0;
        while align & 1 == 0 {
            // Find the position of the first 1 bit
            bits += 1;
            align >>= 1;
        }
        self.funcptr_align = bits;
        Ok(())
    }

    /// `decodeReturnAddress`: the default location of the return address, for models that do not
    /// state their own.
    fn decode_return_address(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let program = self.program;
        let elem = decoder.open_element_with_id(ELEM_RETURNADDRESS)?;
        if decoder.peek_element()? != 0 {
            if self.default_return_addr.is_some() {
                return Err(CoreError::low("Multiple <returnaddress> tags in .cspec"));
            }
            self.default_return_addr = Some(VarnodeData::decode(decoder, &mut self.spaces, program)?);
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// `decodeProto`: a `<prototype>` or `<resolveprototype>` element. The model is added to the
    /// architecture.
    fn decode_proto(&mut self, decoder: &dyn Decoder) -> CoreResult<ModelId> {
        let program = self.program;
        let elem_id = decoder.peek_element()?;
        let model = if elem_id == ELEM_PROTOTYPE.id {
            let mut model = ProtoModel::new(&self.spaces);
            model.decode(decoder, &mut self.spaces, program, self.default_return_addr.as_ref(), &mut self.inject)?;
            model
        } else if elem_id == ELEM_RESOLVEPROTOTYPE.id {
            let mut model = ProtoModel::new_merged(&self.spaces);
            let names = &self.model_names;
            model.decode_merged(decoder, &self.spaces, &self.models, &|n: &str| names.get(n).copied())?;
            model
        } else {
            return Err(CoreError::low("Expecting <prototype> or <resolveprototype> tag"));
        };
        if self.model_names.contains_key(model.name()) {
            return Err(CoreError::low(format!("Duplicate ProtoModel name: {}", model.name())));
        }
        Ok(self.add_model(model))
    }

    /// `decodeProtoEval`: an `<eval_called_prototype>` or `<eval_current_prototype>` element.
    fn decode_proto_eval(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let elem_id = decoder.open_element()?;
        let model_name = decoder.read_string_with_id(ATTRIB_NAME)?;
        let res = self
            .model_by_name(&model_name)
            .ok_or_else(|| CoreError::low(format!("Unknown prototype model name: {model_name}")))?;
        if elem_id == ELEM_EVAL_CALLED_PROTOTYPE.id {
            if self.eval_called.is_some() {
                return Err(CoreError::low("Duplicate <eval_called_prototype> tag"));
            }
            self.eval_called = Some(res);
        } else {
            if self.eval_current.is_some() {
                return Err(CoreError::low("Duplicate <eval_current_prototype> tag"));
            }
            self.eval_current = Some(res);
        }
        decoder.close_element(elem_id)?;
        Ok(())
    }

    /// `decodeDefaultProto`: the `<default_proto>` element, holding the default model.
    fn decode_default_proto(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_DEFAULT_PROTO)?;
        while decoder.peek_element()? != 0 {
            if self.default_model.is_some() {
                return Err(CoreError::low("More than one default prototype model"));
            }
            let model = self.decode_proto(decoder)?;
            self.set_default_model(model);
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    // ------------------------------------------------------------------------------------
    // Prototype models
    // ------------------------------------------------------------------------------------

    /// All the prototype models, in the order they were decoded or created. A [`ModelId`] is an
    /// index into this slice.
    pub fn models(&self) -> &[ProtoModel] {
        &self.models
    }

    /// The model with the given id.
    pub fn model(&self, id: ModelId) -> &ProtoModel {
        &self.models[id.index()]
    }

    /// The model with the given name, if the architecture has one (`getModel`).
    pub fn model_by_name(&self, name: &str) -> Option<ModelId> {
        self.model_names.get(name).copied()
    }

    /// `true` if the architecture supports a model with the given name (`hasModel`).
    pub fn has_model(&self, name: &str) -> bool {
        self.model_names.contains_key(name)
    }

    /// The model to assume when none is known (`defaultfp`).
    pub fn default_model(&self) -> Option<ModelId> {
        self.default_model
    }

    /// The model to assume when recovering the prototype of the function being decompiled
    /// (`evalfp_current`).
    pub fn eval_current_model(&self) -> Option<ModelId> {
        self.eval_current
    }

    /// Set the model assumed when recovering the prototype of the function being decompiled
    /// (`evalfp_current`, as `OptionProtoEval` does).
    pub fn set_eval_current_model(&mut self, model: Option<ModelId>) {
        self.eval_current = model;
    }

    /// The model to assume when recovering the prototype of a called function
    /// (`evalfp_called`).
    pub fn eval_called_model(&self) -> Option<ModelId> {
        self.eval_called
    }

    /// The location of the return address that models without one of their own use
    /// (`defaultReturnAddr`).
    pub fn default_return_addr(&self) -> Option<&VarnodeData> {
        self.default_return_addr.as_ref()
    }

    /// Make `model` the default model (`setDefaultModel`); the default is not printed in
    /// function declarations, the previous default is.
    pub fn set_default_model(&mut self, model: ModelId) {
        if let Some(old) = self.default_model {
            self.models[old.index()].set_print_in_decl(true);
        }
        self.models[model.index()].set_print_in_decl(false);
        self.default_model = Some(model);
    }

    /// Clone the named model, attaching it to another name (`createModelAlias`).
    ///
    /// # Errors
    /// Fails if the parent does not exist, is merged, or is itself an alias, or the alias name is
    /// taken.
    pub fn create_model_alias(&mut self, alias_name: &str, parent_name: &str) -> CoreResult<ModelId> {
        let parent = self
            .model_by_name(parent_name)
            .ok_or_else(|| CoreError::low(format!("Requesting non-existent prototype model: {parent_name}")))?;
        let model = &self.models[parent.index()];
        if model.is_merged() {
            return Err(CoreError::low(format!("Cannot make alias of merged model: {parent_name}")));
        }
        if model.alias_parent().is_some() {
            return Err(CoreError::low(format!("Cannot make alias of an alias: {parent_name}")));
        }
        if self.has_model(alias_name) {
            return Err(CoreError::low(format!("Duplicate ProtoModel name: {alias_name}")));
        }
        let alias = ProtoModel::copy_with_name(alias_name, model, parent);
        Ok(self.add_model(alias))
    }

    /// Create a model for an unrecognised name that clones the behavior of the default model
    /// (`createUnknownModel`). Later queries of the name return the new model.
    ///
    /// # Errors
    /// Fails if there is no default model, or the name is taken.
    pub fn create_unknown_model(&mut self, model_name: &str) -> CoreResult<ModelId> {
        let default = self
            .default_model
            .ok_or_else(|| CoreError::low("Cannot create an unknown prototype model without a default model"))?;
        if self.has_model(model_name) {
            return Err(CoreError::low(format!("Duplicate ProtoModel name: {model_name}")));
        }
        let mut model = ProtoModel::new_unknown(model_name, &self.models[default.index()], default);
        if model_name == "unknown" {
            // "unknown" is a reserved/internal name: don't print it in declarations
            model.set_print_in_decl(false);
        }
        Ok(self.add_model(model))
    }

    fn add_model(&mut self, model: ProtoModel) -> ModelId {
        let id = ModelId(self.models.len() as u32);
        self.model_names.insert(model.name().to_string(), id);
        self.models.push(model);
        id
    }

    /// Calculate the storage locations of a function prototype under a model
    /// (`ProtoModel::assignParameterStorage`, which reaches the address spaces and data-types
    /// through the architecture). The output storage comes first in `res`.
    ///
    /// # Errors
    /// [`CoreError::ParamUnassigned`] if a parameter cannot be given storage.
    pub fn assign_parameter_storage(
        &mut self,
        model: ModelId,
        types: &mut TypeFactory,
        proto: &PrototypePieces,
        res: &mut Vec<ParameterPieces>,
        ignore_output_error: bool,
    ) -> CoreResult<()> {
        let mut ctx = AssignContext { spaces: &mut self.spaces, regs: self.program, types };
        self.models[model.index()].assign_parameter_storage(proto, &mut ctx, res, ignore_output_error)
    }

    /// `decodeStackPointer`: create the stack space and its base register.
    fn decode_stack_pointer(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_STACKPOINTER)?;
        let mut register_name = String::new();
        let mut stack_growth = true; // default stack growth is in the negative direction
        let mut reverse_justify = false;
        let mut base_space: Option<SpaceId> = None;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_REVERSEJUSTIFY.id {
                reverse_justify = decoder.read_bool()?;
            } else if attrib == ATTRIB_GROWTH.id {
                stack_growth = decoder.read_string()? == "negative";
            } else if attrib == ATTRIB_SPACE.id {
                base_space = Some(self.spaces.decode_space_ref(decoder)?);
            } else if attrib == ATTRIB_REGISTER.id {
                register_name = decoder.read_string()?;
            }
        }
        let base_space = base_space
            .ok_or_else(|| CoreError::low("stackpointer element missing \"space\" attribute"))?;
        let point = self.register(&register_name)?;
        decoder.close_element(elem)?;

        // If creating a stackpointer to a truncated space, make sure to truncate the stackpointer
        let base = self.spaces.space(base_space);
        let trunc_size = if base.is_truncated() && point.size > base.addr_size() {
            base.addr_size()
        } else {
            point.size
        };
        self.add_spacebase(base_space, "stack", point, trunc_size, reverse_justify, stack_growth, true)?;
        // The decoder resolves spaces against the table it was built with: refresh it so that
        // later elements (prototype entries, `<returnaddress>`) can name the stack space.
        decoder.set_address_factory(self.spaces.marshal_factory_with_stack());
        Ok(())
    }

    /// `decodeSpacebase`: a new index register and the space associated with it.
    fn decode_spacebase(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_SPACEBASE)?;
        let name = decoder.read_string_with_id(ATTRIB_NAME)?;
        let register_name = decoder.read_string_with_id(ATTRIB_REGISTER)?;
        let base_space = self.spaces.decode_space_ref_with_id(decoder, ATTRIB_SPACE)?;
        decoder.close_element(elem)?;
        let point = self.register(&register_name)?;
        self.add_spacebase(base_space, &name, point, point.size, false, false, false)?;
        decoder.set_address_factory(self.spaces.marshal_factory_with_stack());
        Ok(())
    }

    fn register(&self, name: &str) -> CoreResult<VarnodeData> {
        self.program
            .get_register(name)
            .ok_or_else(|| CoreError::low(format!("No register named {name}")))
    }

    /// Create a new virtual space whose addresses are offsets from a base register
    /// (`addSpacebase`).
    ///
    /// * `base_space` is the space underlying the new one
    /// * `ptr_data` is the register acting as the pointer into it, `trunc_size` the (possibly
    ///   truncated) number of its bytes that fit the space
    /// * `is_formal` marks the *formal* stack space
    ///
    /// Only meant for initialisation.
    #[allow(clippy::too_many_arguments)]
    pub fn add_spacebase(
        &mut self,
        base_space: SpaceId,
        name: &str,
        ptr_data: VarnodeData,
        trunc_size: u32,
        reverse_justified: bool,
        stack_growth: bool,
        is_formal: bool,
    ) -> CoreResult<SpaceId> {
        let index = self.next_index(self.spaces.num_spaces())?;
        let delay = self.spaces.space(ptr_data.space).delay() + 1;
        let spc = AddrSpace::space_base(
            name,
            index,
            trunc_size,
            self.spaces.space(base_space),
            delay,
            is_formal,
            self.big_endian,
        );
        let id = self.spaces.insert_space(spc)?;
        if reverse_justified {
            self.spaces.set_reverse_justified(id);
        }
        self.spaces.add_spacebase_pointer(id, ptr_data, trunc_size, stack_growth)?;
        Ok(id)
    }

    /// Determine the spaces in which constant pointers can be inferred
    /// (`cacheAddrSpaceProperties`): the default code and data spaces and every space named by
    /// a `<global>` range, minus register-like, spacebase, other and overlay spaces, the default
    /// data space first. The `SegmentOp` part (marking near pointers) waits for D15.
    fn cache_addr_space_properties(&mut self) {
        let mut copy: Vec<SpaceId> = std::mem::take(&mut self.infer_ptr_spaces);
        copy.extend(self.spaces.default_code_space());
        copy.extend(self.spaces.default_data_space());
        copy.sort();
        copy.dedup();
        for spc in copy {
            let s = self.spaces.space(spc);
            if s.no_high_ptr_possible() || s.space_type() == SpaceType::SpaceBase {
                continue; // don't put in a register space or a spacebase space
            }
            if s.is_other_space() || s.is_overlay() {
                continue;
            }
            self.infer_ptr_spaces.push(spc);
        }
        for spc in self.infer_ptr_spaces.clone() {
            if let Some(inner) = self.segment_op(spc).map(SegmentOp::inner_size) {
                self.spaces.mark_near_pointers(spc, inner);
            }
        }
        if let Some(def) = self.spaces.default_data_space() {
            if let Some(pos) = self.infer_ptr_spaces.iter().position(|&s| s == def) {
                if pos > 0 {
                    self.infer_ptr_spaces.swap(0, pos);
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------
    // Accessors
    // ------------------------------------------------------------------------------------

    /// The program this architecture was built from.
    pub fn program(&self) -> &'a dyn DecompilerProgram {
        self.program
    }

    /// The architecture identifier, always `ghidra` (`archid`).
    pub fn arch_id(&self) -> &str {
        &self.archid
    }

    /// The address spaces (`Architecture` is an `AddrSpaceManager` in C++).
    pub fn spaces(&self) -> &AddrSpaceManager {
        &self.spaces
    }

    /// The address spaces, mutably (join records are created while decompiling).
    pub fn spaces_mut(&mut self) -> &mut AddrSpaceManager {
        &mut self.spaces
    }

    /// `true` if the processor is big endian (`Translate::isBigEndian`).
    pub fn is_big_endian(&self) -> bool {
        self.big_endian
    }

    /// The first free offset of the unique space after SLEIGH's static temporaries
    /// (`Translate::getUniqueBase`).
    pub fn unique_base(&self) -> u64 {
        self.unique_base
    }

    /// The absolute offset of a tagged region of the unique space (`getUniqueStart`).
    pub fn unique_start(&self, layout: UniqueLayout) -> u64 {
        if layout == UniqueLayout::Analysis {
            layout.offset()
        } else {
            layout.offset() + self.unique_base
        }
    }

    /// The default space for code (`getDefaultCodeSpace`).
    pub fn default_code_space(&self) -> SpaceId {
        self.spaces.default_code_space().expect("built with a default code space")
    }

    /// The default space for data (`getDefaultDataSpace`).
    pub fn default_data_space(&self) -> SpaceId {
        self.spaces.default_data_space().expect("built with a default data space")
    }

    /// The formal stack space created from the compiler specification's `<stackpointer>`
    /// (`getStackSpace`), if it has one.
    pub fn stack_space(&self) -> Option<SpaceId> {
        self.spaces.stack_space()
    }

    /// The number of bytes of a pointer to the default data space.
    pub fn pointer_size(&self) -> u32 {
        self.pointer_size
    }

    /// The spaces in which constant pointers can be inferred, the default data space first
    /// (`inferPtrSpaces`).
    pub fn infer_ptr_spaces(&self) -> &[SpaceId] {
        &self.infer_ptr_spaces
    }

    /// The ranges named by `<global>` elements; D11 puts them in the global scope.
    pub fn global_ranges(&self) -> &RangeList {
        &self.global_ranges
    }

    /// The ranges known to be read-only (`<readonly>` and the load image).
    pub fn readonly_ranges(&self) -> &RangeList {
        &self.readonly_ranges
    }

    /// The registers to split in two before heritage, in the order `PreferSplitManager` needs
    /// (`splitrecords`, from `<prefersplit>`).
    pub fn split_records(&self) -> &[PreferSplitRecord] {
        &self.split_records
    }

    /// The ranges no pointer into which is ever seen (`<nohighptr>`), kept by the space manager.
    pub fn no_high_ptr(&self) -> &RangeList {
        self.spaces.no_high_ptr()
    }

    /// Are pointers possible to the `size` bytes at `loc` (`Address::highPtrPossible`)?
    pub fn high_ptr_possible(&self, loc: &Address, size: i32) -> bool {
        self.spaces.high_ptr_possible(loc, size)
    }

    /// The floating-point formats (`Translate::getFloatFormat`).
    pub fn float_formats(&self) -> &Arc<FloatFormatSet> {
        &self.floats
    }

    /// How many bits of alignment a function pointer has (`funcptr_align`), 0 for none.
    pub fn funcptr_align(&self) -> i32 {
        self.funcptr_align
    }

    /// Do read-only memory locations propagate as constants (`readonlypropagate`, default false)?
    pub fn readonly_propagate(&self) -> bool {
        self.readonly_propagate
    }

    /// Set whether read-only memory propagates as constants (the `readonly` option, `OptionReadOnly`).
    pub fn set_readonly_propagate(&mut self, val: bool) {
        self.readonly_propagate = val;
    }

    /// Enter the read-only ranges of the load image into the property database of `db`
    /// (`fillinReadOnlyFromLoader`), so that varnodes there are marked read-only.
    pub fn fill_in_read_only_from_loader(&self, db: &mut crate::decompiler::core::database::Database) {
        for r in self.readonly_ranges.iter() {
            db.set_property_range(crate::decompiler::core::ir::varnode_flags::READONLY, &r, &self.spaces);
        }
    }

    /// Enter the volatile ranges of the processor specification into the property database of `db`:
    /// `Architecture::decodeVolatile` (the `<volatile>` ranges) and `decodeRegisterData` (a register
    /// with `volatile="true"`) both call `symboltab->setPropertyRange(Varnode::volatil, range)`.
    /// Varnodes there are then volatile, so a read goes through the volatile read operator.
    pub fn fill_in_volatile(&self, db: &mut crate::decompiler::core::database::Database) {
        for r in self.volatile_ranges.iter() {
            db.set_property_range(crate::decompiler::core::ir::varnode_flags::VOLATIL, &r, &self.spaces);
        }
    }

    /// The maximum number of entries in a single jump table (`max_jumptable_size`, default 1024).
    pub fn max_jumptable_size(&self) -> u32 {
        self.max_jumptable_size
    }

    /// Set the maximum number of entries in a single jump table (the `jumptablemax` option).
    pub fn set_max_jumptable_size(&mut self, val: u32) {
        self.max_jumptable_size = val;
    }

    /// The behavior objects of every op-code, indexed by [`OpCode::ordinal`] (the `inst` table).
    pub fn behaviors(&self) -> &[Option<OpBehavior>] {
        &self.inst
    }

    /// The behavior object evaluating `opc` on constants (the `inst` table), if there is one.
    pub fn behavior(&self, opc: OpCode) -> Option<&OpBehavior> {
        self.inst.get(opc.ordinal()).and_then(Option::as_ref)
    }

    /// Build the op-code information of every op-code (`TypeOp::registerInstructions`, the
    /// `TypeOp` half of `buildInstructions`), over the data-types `types` of this architecture and
    /// its float formats. The architecture does not own a [`TypeFactory`] yet, so the caller keeps
    /// the table.
    pub fn build_type_ops(&self, types: &TypeFactory) -> TypeOpTable {
        TypeOpTable::register_instructions(types, Some(Arc::clone(&self.floats)))
    }

    /// The tracked-register context database (`context`).
    pub fn context(&self) -> &ContextGhidra<'a> {
        &self.context
    }

    /// The load image (`loader`).
    pub fn loader(&self) -> &ProgramLoadImage<'a> {
        &self.loader
    }

    /// The p-code of the instruction at `addr` (`Translate::oneInstruction`'s source).
    pub fn instruction_pcode(&self, addr: &Address) -> Result<InstrPcode, InstrPcodeError> {
        self.program.instruction_pcode(addr)
    }

    /// `true` if `spc` is the stack space created from `<stackpointer>`.
    pub fn is_stack_space(&self, spc: SpaceId) -> bool {
        matches!(self.spaces.space(spc).kind(), SpaceKind::SpaceBase { .. })
            && self.spaces.space(spc).is_formal_stack_space()
    }

    // ------------------------------------------------------------------------------------
    // User-defined ops and p-code injection (D15a)
    // ------------------------------------------------------------------------------------

    /// The descriptions of the user-defined p-code ops (`userops`).
    pub fn userops(&self) -> &UserOpManage {
        &self.userops
    }

    /// The user-op descriptions, mutably: for registering built-ins and further descriptions.
    pub fn userops_mut(&mut self) -> &mut UserOpManage {
        &mut self.userops
    }

    /// The p-code injection payloads (`pcodeinjectlib`).
    pub fn inject_library(&self) -> &PcodeInjectLibrary {
        &self.inject
    }

    /// The ranges the processor specification marks volatile (`<volatile>` and the volatile
    /// registers of `<register_data>`), to be entered in the symbol table as `Varnode::volatil`
    /// properties.
    pub fn volatile_ranges(&self) -> &RangeList {
        &self.volatile_ranges
    }

    /// The vector registers that have preferred lane sizes (`lanerecords`), one record per
    /// register size, in increasing order of size.
    pub fn laned_registers(&self) -> &[LanedRegister] {
        &self.lanerecords
    }

    /// The laned-register record of storage of `size` bytes at `loc` (`getLanedRegister`), if
    /// there is one. Records are keyed by size alone, so `loc` is not consulted.
    pub fn laned_register(&self, _loc: &Address, size: i32) -> Option<&LanedRegister> {
        self.lanerecords
            .binary_search_by(|r| r.whole_size().cmp(&size))
            .ok()
            .map(|i| &self.lanerecords[i])
    }

    /// Does the `nanignore` option make every `FLOAT_NAN` evaluate to false (`nan_ignore_all`)?
    pub fn nan_ignore_all(&self) -> bool {
        self.nan_ignore_all
    }

    /// Set the `nan_ignore_all` property (the `nanignore` option).
    pub fn set_nan_ignore_all(&mut self, val: bool) {
        self.nan_ignore_all = val;
    }

    /// Do the NaN operations that guard floating-point comparisons evaluate to false
    /// (`nan_ignore_compare`, default `true`)?
    pub fn nan_ignore_compare(&self) -> bool {
        self.nan_ignore_compare
    }

    /// Set [`nan_ignore_compare`](Self::nan_ignore_compare) (the `nanignore` option).
    pub fn set_nan_ignore_compare(&mut self, val: bool) {
        self.nan_ignore_compare = val;
    }

    /// How many levels a parameter trim may recurse (`trim_recurse_max`, default 5).
    pub fn trim_recurse_max(&self) -> i32 {
        self.trim_recurse_max
    }

    /// Set [`trim_recurse_max`](Self::trim_recurse_max).
    pub fn set_trim_recurse_max(&mut self, val: i32) {
        self.trim_recurse_max = val;
    }

    /// The most reads a varnode may have and still be an implied expression (`max_implied_ref`,
    /// default 2).
    pub fn max_implied_ref(&self) -> i32 {
        self.max_implied_ref
    }

    /// Set [`max_implied_ref`](Self::max_implied_ref).
    pub fn set_max_implied_ref(&mut self, val: i32) {
        self.max_implied_ref = val;
    }

    /// The most terms an expression may have and still be duplicated into each use
    /// (`max_term_duplication`, default 2).
    pub fn max_term_duplication(&self) -> i32 {
        self.max_term_duplication
    }

    /// Set [`max_term_duplication`](Self::max_term_duplication).
    pub fn set_max_term_duplication(&mut self, val: i32) {
        self.max_term_duplication = val;
    }

    /// The most instructions that can be processed in one function (`max_instructions`, default 100000).
    pub fn max_instructions(&self) -> u32 {
        self.max_instructions
    }

    /// Set [`max_instructions`](Self::max_instructions) (the `maxinstruction` option).
    pub fn set_max_instructions(&mut self, val: u32) {
        self.max_instructions = val;
    }

    /// Should pointers be inferred from constants that look like addresses (`infer_pointers`,
    /// default `true`, the `inferconstptr` option)?
    pub fn infer_pointers(&self) -> bool {
        self.infer_pointers
    }

    /// Set [`infer_pointers`](Self::infer_pointers).
    pub fn set_infer_pointers(&mut self, val: bool) {
        self.infer_pointers = val;
    }

    /// Should `while` loops be converted to `for` loops where possible (`analyze_for_loops`,
    /// default `true`, the `analyzeforloops` option)?
    pub fn analyze_for_loops(&self) -> bool {
        self.analyze_for_loops
    }

    /// Set [`analyze_for_loops`](Self::analyze_for_loops).
    pub fn set_analyze_for_loops(&mut self, val: bool) {
        self.analyze_for_loops = val;
    }

    /// Which locked data-types block aliases of stack locations (`alias_block_level`):
    /// 0=none, 1=struct, 2=array (the default), 3=all.
    pub fn alias_block_level(&self) -> i32 {
        self.alias_block_level
    }

    /// Set [`alias_block_level`](Self::alias_block_level) (the `aliasblock` option).
    pub fn set_alias_block_level(&mut self, val: i32) {
        self.alias_block_level = val;
    }

    /// Aggressively trim inputs that look like they are sign extended (`aggressive_ext_trim`).
    pub fn aggressive_ext_trim(&self) -> bool {
        self.aggressive_ext_trim
    }

    /// Set [`aggressive_ext_trim`](Self::aggressive_ext_trim) (the `<aggressivetrim>` element).
    pub fn set_aggressive_ext_trim(&mut self, on: bool) {
        self.aggressive_ext_trim = on;
    }

    /// The data-type splitting toggles (`split_datatype_config`): [`SPLIT_STRUCT`],
    /// [`SPLIT_ARRAY`], [`SPLIT_POINTER`].
    pub fn split_datatype_config(&self) -> u32 {
        self.split_datatype_config
    }

    /// Set [`split_datatype_config`](Self::split_datatype_config) (`OptionSplitDatatypes`).
    pub fn set_split_datatype_config(&mut self, config: u32) {
        self.split_datatype_config = config;
    }

    /// The size in bytes of the smallest laned register, or -1 if there is none
    /// (`getMinimumLanedRegisterSize`).
    pub fn minimum_laned_register_size(&self) -> i32 {
        self.lanerecords.first().map_or(-1, LanedRegister::whole_size)
    }

    /// The segment op registered for a space, if it can resolve constants: it has a
    /// `<constresolve>` register (`getSegmentOp`).
    pub fn segment_op(&self, spc: SpaceId) -> Option<&SegmentOp> {
        let (_, seg) = self.userops.segment_op(spc.index())?;
        seg.resolve().map(|_| seg)
    }

    /// Resolve a native constant into an address of `spc` (`AddrSpaceManager::resolveConstant`
    /// as the architecture answers it).
    ///
    /// A space with a segment op gets the `SegmentedResolver` that `initializeSegments` installs:
    /// the constant is a *near* pointer if `sz` is no larger than the op's inner size (its
    /// segment is then the tracked value of the op's `<constresolve>` register at `point`, and
    /// with no such register the constant cannot be resolved), and a *far* pointer
    /// otherwise (segment and offset are the two halves of the constant). The address is the
    /// result of the op's script on the pair; an unresolvable near pointer gives the invalid
    /// address. Other spaces are the manager's default. C++ installs the resolvers into the
    /// space manager; they need the architecture's user-op, injection and context state, so
    /// the architecture answers the query itself.
    ///
    /// # Errors
    /// The segment op's script cannot be built or fails to run.
    pub fn resolve_constant(&self, spc: SpaceId, val: u64, sz: i32, point: &Address) -> CoreResult<ResolvedAddress> {
        let Some((_, seg)) = self.userops.segment_op(spc.index()) else {
            return Ok(self.spaces.resolve_constant(spc, val, sz, point));
        };
        let inner = seg.inner_size();
        let inner_mask = calc_mask(inner);
        let word_size = self.spaces.space(spc).word_size();
        let (full_encoding, segment, offset) = if (0..=inner).contains(&sz) {
            let Some(register) = seg.resolve() else {
                return Ok(ResolvedAddress { address: Address::invalid(), full_encoding: val });
            };
            let base = self.context.tracked_value(&self.spaces, register, point);
            let shifted = u32::try_from(8 * inner).ok().and_then(|n| base.checked_shl(n)).unwrap_or(0);
            (shifted.wrapping_add(val & inner_mask), base, val)
        } else {
            let shifted = u32::try_from(8 * inner).ok().and_then(|n| val.checked_shr(n)).unwrap_or(0);
            (val, shifted & calc_mask(seg.base_size()), val & inner_mask)
        };
        let resolved = seg.execute(&[segment, offset], &self.inject, &self.executable_env())?;
        Ok(ResolvedAddress {
            address: Address::new(spc, AddrSpace::address_to_byte(resolved, word_size)),
            full_encoding,
        })
    }

    /// What running an executable p-code script needs (`ExecutablePcode::glb`).
    pub fn executable_env(&self) -> ExecutableEnv<'_> {
        ExecutableEnv { program: self.program, spaces: &self.spaces, loader: &self.loader }
    }

    /// The segment-op runner the emulator uses (`EmulatePcodeOp::executeSegmentOp`).
    pub fn segment_executor(&self) -> SegmentExecutor<'_> {
        SegmentExecutor { userops: &self.userops, inject: &self.inject, env: self.executable_env() }
    }

    /// The p-code of the injection payload with the given id, resolved in `context`
    /// (`InjectPayload::inject`). The ops carry the sequence numbers `(base address, index)`.
    ///
    /// # Errors
    /// There is no such payload, or the program cannot produce its p-code.
    pub fn inject(&self, id: i32, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        self.inject.inject(id, context, self.program)
    }

    /// Make sure an active record exists for the given built-in user-op (`registerBuiltin`), the
    /// data-type built-ins being made from `types`.
    ///
    /// # Errors
    /// `id` is not a built-in id, or a data-type cannot be built.
    pub fn register_builtin_userop(&mut self, id: u32, types: &mut TypeFactory) -> CoreResult<&UserPcodeOp> {
        let data = self.spaces.default_data_space().ok_or_else(|| CoreError::low("No default data space"))?;
        let word_size = self.spaces.space(data).word_size();
        self.userops.register_builtin(id, types, word_size)
    }

    /// The architecture's string manager (`Architecture::stringManager`).
    pub fn string_manager(&self) -> &StringManager {
        &self.strings
    }

    /// Associate string data at a code address with a constant (`registerInternalStringData` of
    /// the architecture's string manager). The non-zero hash it returns is the offset of the
    /// constant under which the string can be found again; 0 if `buf` is not a legal string of
    /// `char_type` characters.
    ///
    /// # Errors
    /// A codepoint that cannot be written as UTF-8.
    pub fn register_internal_string_data(&mut self, addr: &Address, buf: &[u8], char_type: CharType) -> CoreResult<u64> {
        self.strings.register_internal_string_data(addr, buf, char_type, &self.spaces)
    }
}
