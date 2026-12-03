//! [`DecompilerProgram`] over a [`LoadImageXml`]: the program of a decompiler data test, with no
//! program database behind it (`XmlArchitecture` of `xml_arch.cc`, minus `sleigh.cc`: p-code
//! comes from this crate's sleigh engine).
//!
//! The language is named by the image's `arch` attribute, `<language id>:<compiler spec id>`
//! (`x86:LE:64:default:gcc`). Symbols of the image are *functions*
//! (`Architecture::readLoaderSymbols` adds each to its scope as one); a `::` in a name puts it in
//! namespaces. Everything else a program could know (references, data, externals, tracked
//! registers) is nothing. See `docs/decompiler-shapes.md`, section DX.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::decompiler::core::address::{Address, RangeList, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatFormatSet;
use crate::decompiler::core::global_context::{TrackedContext, TrackedSet};
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::load_image::{DataUnavailError, LoadImage};
use crate::decompiler::core::load_image_xml::LoadImageXml;
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::program::disassemble::disassembler::{DisassembledBlock, Disassembler};
use crate::program::model::address::AddressFactory;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::lang::{BasicCompilerSpec, CompilerSpec, Language, LanguageID};
use crate::program::model::listing::Instruction;
use crate::program::model::mem::ByteMemBufferImpl;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{ATTRIB_BIGENDIAN, ATTRIB_UNIQBASE, ELEM_SLEIGH, ELEM_TRUNCATE_SPACE};
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};
use crate::program::model::pcode::{OpCode as ModelOpCode};
use crate::program::util::default_language_service::DefaultLanguageService;
use crate::util::task::DummyMonitor;

use super::inject_expand::{expand_inject, InstructionFacts};
use super::model_spaces::ModelSpaces;
use super::program::{DecompilerProgram, InstrPcode, InstrPcodeError};
use super::program_db::{encode_processor_spec, encode_translator};
use super::symbol_query::{Hole, MappedSymbol, NamespaceNode, ProgramFunction, SymbolBody, SymbolQuery};
use crate::decompiler::core::space_manager::TruncationTag;

/// The most bytes handed to the disassembler for one instruction.
const MAX_INSTRUCTION_BYTES: usize = 64;
/// The first function symbol id (ids are made up: the image has none).
const FIRST_FUNCTION_ID: u64 = 0x10000;

/// A function the image names (`Scope::addFunction` of `readLoaderSymbols`).
#[derive(Clone, Debug)]
struct XmlFunction {
    /// The name without its namespaces.
    name: String,
    /// The id of the innermost namespace, 0 for the global one.
    namespace: u64,
    id: u64,
}

/// A namespace scope made by a `::` in a symbol name (`findCreateScopeFromSymbolName`).
#[derive(Clone, Debug)]
struct XmlNamespace {
    name: String,
    parent: u64,
}

/// The program of a decompiler data test.
pub struct XmlTestProgram {
    language: Arc<SleighLanguage>,
    factory: Arc<dyn AddressFactory>,
    cspec: Arc<BasicCompilerSpec>,
    convert: ModelSpaces,
    floats: FloatFormatSet,
    image: LoadImageXml,
    readonly: RangeList,
    functions: BTreeMap<Address, XmlFunction>,
    /// Namespaces by id (ids start at 1; 0 is the global namespace).
    namespaces: HashMap<u64, XmlNamespace>,
    /// Context register settings over address ranges (`set context`), in the order made.
    context_settings: Vec<ContextSetting>,
    /// The tracked registers of every address that has no range of its own (`set track` without a range).
    tracked_default: TrackedSet,
    /// Tracked registers over `[first, end)` ranges (`set track` with a range); the later one wins.
    tracked_ranges: Vec<(Address, u64, TrackedSet)>,
}

/// A value of a context register over an inclusive range of one space.
struct ContextSetting {
    value: RegisterValue,
    first: Address,
    last: u64,
}

impl XmlTestProgram {
    /// A program over `image` in the language named by the image's `arch` attribute, found in
    /// `service`.
    ///
    /// # Errors
    /// Fails if the attribute does not have the form `<language id>:<compiler spec id>`, the
    /// language or compiler spec is unknown or does not load, or as [`XmlTestProgram::new`].
    pub fn from_image(service: &DefaultLanguageService, image: LoadImageXml) -> CoreResult<Self> {
        let arch = image.arch_type();
        let (language_id, cspec_id) = arch
            .rsplit_once(':')
            .ok_or_else(|| CoreError::low(format!("Bad architecture \"{arch}\": expected <language id>:<compiler spec id>")))?;
        let id = LanguageID::new(language_id)
            .map_err(|e| CoreError::low(format!("Bad language id \"{language_id}\": {e}")))?;
        let language = service
            .get_sleigh_language(&id)
            .map_err(|e| CoreError::low(format!("Cannot load language {language_id}: {e}")))?;
        Self::new(language, cspec_id, image)
    }

    /// A program over `image`, decoded as `language` with its compiler spec `cspec_id`.
    /// `image` is opened here, against the spaces of the language.
    ///
    /// # Errors
    /// Fails if the language has no such compiler spec, its spaces cannot be given decompiler
    /// indices, its unique space reaches the range reserved for the decompiler, or the image
    /// does not open ([`LoadImageXml::open`]).
    pub fn new(language: Arc<SleighLanguage>, cspec_id: &str, mut image: LoadImageXml) -> CoreResult<Self> {
        use crate::program::model::lang::CompilerSpecID;
        let cspec = language
            .get_basic_compiler_spec_by_id(&CompilerSpecID::new(Some(cspec_id)))
            .map_err(|e| CoreError::low(format!("No compiler spec {cspec_id} in the language: {e}")))?;
        let factory: Arc<dyn AddressFactory> = SleighLanguage::get_address_factory(&language);
        let unique_base = language.get_unique_base();
        if unique_base >= super::UniqueLayout::Analysis.offset() {
            return Err(CoreError::low(format!(
                "The unique space base 0x{unique_base:x} reaches the range reserved for decompiler analysis (0x{:x})",
                super::UniqueLayout::Analysis.offset()
            )));
        }
        let floats = FloatFormatSet::with_defaults();
        let behaviors = OpBehavior::register_instructions(Some(Arc::new(floats.clone())));
        let convert = ModelSpaces::new(&*factory, behaviors)?;

        // The spaces as the decompiler will number them, to open the image against
        let mut spec = PackedEncode::new(Vec::<u8>::new());
        encode_translator(&language, &*factory, unique_base, &mut spec)?;
        let manager = decode_spaces(spec.into_inner())?;
        image.open(&manager)?;

        let mut readonly = RangeList::new();
        image.get_readonly(&mut readonly);
        let (functions, namespaces) = Self::collect_symbols(&image);
        Ok(XmlTestProgram { language, factory, cspec, convert, floats, image, readonly, functions, namespaces, context_settings: Vec::new(), tracked_default: TrackedSet::new(), tracked_ranges: Vec::new() })
    }

    /// The functions named by the image's symbols, with the namespaces their names imply.
    fn collect_symbols(image: &LoadImageXml) -> (BTreeMap<Address, XmlFunction>, HashMap<u64, XmlNamespace>) {
        let mut functions = BTreeMap::new();
        let mut namespaces: HashMap<u64, XmlNamespace> = HashMap::new();
        let mut by_path: HashMap<(u64, String), u64> = HashMap::new();
        for (index, symbol) in image.symbols().enumerate() {
            let mut parts: Vec<&str> = symbol.name.split("::").collect();
            let name = parts.pop().unwrap_or_default().to_string();
            let mut parent = 0u64;
            for part in parts {
                let next_id = namespaces.len() as u64 + 1;
                let id = *by_path.entry((parent, part.to_string())).or_insert(next_id);
                namespaces.entry(id).or_insert_with(|| XmlNamespace { name: part.to_string(), parent });
                parent = id;
            }
            functions.insert(symbol.address, XmlFunction { name, namespace: parent, id: FIRST_FUNCTION_ID + index as u64 });
        }
        (functions, namespaces)
    }

    /// Give the context register `name` (such as ARM's `TMode`) the value `value` from offset
    /// `first` to `last` inclusive of the space called `space`, for the instructions decoded from now on (the `set context` console
    /// command). Later settings win where ranges overlap.
    ///
    /// # Errors
    /// Fails if the language has no such context register.
    pub fn set_context(&mut self, name: &str, value: u64, space: &str, first: u64, last: u64) -> CoreResult<()> {
        let space = self
            .factory
            .get_address_space_by_name(space)
            .and_then(|s| self.convert.space_id_of(&s))
            .ok_or_else(|| CoreError::low(format!("Unknown address space: {space}")))?;
        let first = Address::new(space, first);
        let register = Language::get_register_by_name(&*self.language, name)
            .filter(|r| r.is_processor_context())
            .ok_or_else(|| CoreError::low(format!("Unknown context register: {name}")))?;
        self.context_settings.push(ContextSetting { value: RegisterValue::with_value(register, value as u128), first, last });
        Ok(())
    }

    /// Give the register `name` the value `value` at the entry of functions (`set track NAME VALUE`
    /// without a range, `IfcSettrackedrange`), or only in the range `first` up to but not including `last`
    /// (each an address such as `0x410040` in the default code space, or `r0x484` with a space shortcut
    /// character, `r` for `ram` and `s` for `stack`). A range starts from the default set and adds the register.
    ///
    /// # Errors
    /// Fails if the language has no such register or an address is not valid.
    pub fn set_tracked(&mut self, name: &str, value: u64, range: Option<(&str, &str)>) -> CoreResult<()> {
        let register = RegisterLookup::get_register(self, name)
            .ok_or_else(|| CoreError::low(format!("Unknown register name: {name}")))?;
        let context = TrackedContext { loc: register, val: value };
        let Some((first, last)) = range else {
            self.tracked_default.push(context);
            return Ok(());
        };
        let first = self.parse_set_address(first)?;
        let last = self.parse_set_address(last)?;
        if last <= first {
            return Err(CoreError::low("Bad address range"));
        }
        let mut set = self.tracked_default.clone();
        set.push(context);
        self.tracked_ranges.push((first, last.offset, set));
        Ok(())
    }

    /// An address of a `set track` command: an offset in the default code space, or a space shortcut
    /// character (`r` for `ram`, `s` for `stack`) and an offset.
    fn parse_set_address(&self, text: &str) -> CoreResult<Address> {
        let bad = || CoreError::low(format!("Bad address: {text}"));
        let (space, digits) = match text.chars().next().ok_or_else(bad)? {
            c if c.is_ascii_digit() => {
                let default = self.factory.get_default_address_space().ok_or_else(bad)?;
                (self.convert.space_id_of(&default).ok_or_else(bad)?, text)
            }
            'r' => (self.space_by_name("ram").ok_or_else(bad)?, &text[1..]),
            's' => (self.space_by_name("stack").ok_or_else(bad)?, &text[1..]),
            _ => return Err(bad()),
        };
        let offset = match digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => digits.parse().ok(),
        };
        Ok(Address::new(space, offset.ok_or_else(bad)?))
    }

    /// The context settings that cover `addr`, combined.
    fn context_at(&self, addr: &Address) -> Option<RegisterValue> {
        self.context_settings
            .iter()
            .filter(|s| s.first.space == addr.space && s.first.offset <= addr.offset && addr.offset <= s.last)
            .map(|s| s.value.clone())
            .reduce(|acc, next| acc.combine_values(&next))
    }

    /// The decompiler index of the language's space called `name`.
    pub fn space_by_name(&self, name: &str) -> Option<SpaceId> {
        let space = self.factory.get_address_space_by_name(name)?;
        self.convert.space_id_of(&space)
    }

    /// The image the program reads.
    pub fn image(&self) -> &LoadImageXml {
        &self.image
    }

    /// The names of the namespaces down to the one with this id, outermost first.
    fn path_of(&self, mut id: u64) -> Option<Vec<NamespaceNode>> {
        let mut path = Vec::new();
        while id != 0 {
            let ns = self.namespaces.get(&id)?;
            path.push(NamespaceNode { id, name: ns.name.clone() });
            id = ns.parent;
        }
        path.reverse();
        Some(path)
    }

    fn function_symbol(&self, addr: &Address, f: &XmlFunction) -> MappedSymbol {
        MappedSymbol {
            namespace: f.namespace,
            body: SymbolBody::Function { name: f.name.clone(), id: f.id, entry: *addr, size: 1 },
        }
    }

    /// The model address of `addr` and the one-instruction block pseudo-disassembled from the
    /// image bytes there, under the context settings that cover it.
    fn pseudo_block(&self, addr: &Address) -> Option<(crate::program::model::address::Address, DisassembledBlock)> {
        let model = self.convert.to_model_address(addr)?;
        let bytes = self.instruction_bytes(addr)?;
        let buffer = ByteMemBufferImpl::new(model.clone(), bytes, self.language.is_big_endian());
        let mut disassembler = Disassembler::get_disassembler(
            Arc::clone(&self.language),
            Arc::clone(&self.factory),
            Arc::new(DummyMonitor),
            None,
        );
        let block = disassembler.pseudo_disassemble_block(Box::new(buffer), self.context_at(addr).as_ref(), 1)?;
        Some((model, block))
    }

    /// The longest run of image bytes starting at `addr`.
    fn instruction_bytes(&self, addr: &Address) -> Option<Vec<u8>> {
        let mut buf = [0u8; MAX_INSTRUCTION_BYTES];
        (1..=MAX_INSTRUCTION_BYTES)
            .rev()
            .find(|&n| self.image.load_fill(&mut buf[..n], addr).is_ok())
            .map(|n| buf[..n].to_vec())
    }
}

/// The spaces of a packed `<sleigh>` document, as the decompiler numbers them.
fn decode_spaces(translator_spec: Vec<u8>) -> CoreResult<AddrSpaceManager> {
    let mut manager = AddrSpaceManager::new();
    let decoder = PackedDecode::new(AddrSpaceManager::new().marshal_factory(), translator_spec);
    let elem = decoder.open_element_with_id(ELEM_SLEIGH)?;
    decoder.read_bool_with_id(ATTRIB_BIGENDIAN)?;
    decoder.read_unsigned_integer_with_id(ATTRIB_UNIQBASE)?;
    manager.decode_spaces(&decoder)?;
    while decoder.peek_element()? == ELEM_TRUNCATE_SPACE.id {
        let tag = TruncationTag::decode(&decoder)?;
        manager.truncate_space(&tag)?;
    }
    decoder.close_element(elem)?;
    Ok(manager)
}

impl RegisterLookup for XmlTestProgram {
    fn get_register(&self, name: &str) -> Option<VarnodeData> {
        let reg = Language::get_register_by_name(&*self.language, name)?;
        let space = self.convert.space_id_of(&reg.address_space())?;
        Some(VarnodeData::new(space, self.convert.offset_of(reg.address()), reg.minimum_byte_size().max(0) as u32))
    }

    fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        let addr = self.convert.to_model_address(&Address::new(space, offset))?;
        let reg = Language::get_register_at(&*self.language, &addr, size)?;
        Some(reg.name().to_string())
    }

    fn get_exact_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        let name = self.get_register_name(space, offset, size)?;
        let exact = self.get_register(&name)?;
        (exact.size as i32 == size).then_some(name)
    }
}

impl DecompilerProgram for XmlTestProgram {
    fn translator_spec(&self) -> CoreResult<Vec<u8>> {
        let mut encoder = PackedEncode::new(Vec::<u8>::new());
        encode_translator(&self.language, &*self.factory, self.language.get_unique_base(), &mut encoder)?;
        Ok(encoder.into_inner())
    }

    fn compiler_spec(&self) -> CoreResult<Vec<u8>> {
        let mut encoder = PackedEncode::new(Vec::<u8>::new());
        CompilerSpec::encode(&*self.cspec, &mut encoder)?;
        Ok(encoder.into_inner())
    }

    /// The language's processor specification (`.pspec`): the laned registers (`XMM0`'s lanes make
    /// `ActionLaneDivide` split 16-byte copies), volatile ranges, segment ops and jump-assist
    /// scripts that `XmlArchitecture::buildSpecFile` hands to `parseProcessorConfig`.
    fn processor_spec(&self) -> CoreResult<Vec<u8>> {
        encode_processor_spec(&self.cspec, &self.language)
    }

    fn default_data_space(&self) -> CoreResult<SpaceId> {
        let space = Language::get_default_data_space(&*self.language);
        self.convert.space_id_of(&space).ok_or_else(|| {
            CoreError::low(format!("default data space {} is unknown to the decompiler", space.name()))
        })
    }

    fn float_formats(&self) -> FloatFormatSet {
        self.floats.clone()
    }

    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        self.image.load_fill(buf, addr)
    }

    fn readonly_ranges(&self) -> RangeList {
        self.readonly.clone()
    }

    fn instruction_pcode(&self, addr: &Address) -> Result<InstrPcode, InstrPcodeError> {
        let printed = || format!("{:?}:0x{:x}", addr.space, addr.offset);
        let (model, block) = self.pseudo_block(addr).ok_or_else(|| InstrPcodeError::BadData(printed()))?;
        let instruction = block
            .get_instruction_at(&model)
            .ok_or_else(|| InstrPcodeError::BadData(printed()))?;
        let length = Instruction::get_default_fall_through_offset(instruction).max(0) as u32;
        let ops = Instruction::get_pcode_with_overrides(instruction, false);
        if ops.len() == 1 && ops[0].opcode == ModelOpCode::Unimplemented {
            return Err(InstrPcodeError::Unimplemented { length, message: printed() });
        }
        let raw = ops
            .iter()
            .enumerate()
            .map(|(i, op)| self.convert.raw_op(op, *addr, i as u32))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(InstrPcode { length, ops: raw })
    }

    /// The payload `name` of the image's compiler spec expanded in `context`
    /// (`DecompileCallback.getPcodeInject`). The instruction a call-fixup or callother-fixup
    /// replaces is the one pseudo-disassembled from the image, as in
    /// [`instruction_pcode`](DecompilerProgram::instruction_pcode); the image has no
    /// references, so `inst_ref` is unavailable.
    fn inject_pcode(&self, name: &str, kind: InjectKind, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        expand_inject(&self.convert, &self.cspec, name, kind, context, |base| {
            let at = || format!("{:?}:0x{:x}", base.space, base.offset);
            let (model, block) = self
                .pseudo_block(base)
                .ok_or_else(|| CoreError::low(format!("pcode inject error at {}: instruction not found", at())))?;
            let instruction = block
                .get_instruction_at(&model)
                .ok_or_else(|| CoreError::low(format!("pcode inject error at {}: instruction not found", at())))?;
            let next = self
                .convert
                .to_address(&model.add_wrap(i64::from(Instruction::get_default_fall_through_offset(instruction))))
                .ok_or_else(|| CoreError::low("the instruction falls through to an address the decompiler cannot name"))?;
            Ok(InstructionFacts { next, refaddr: None })
        })
    }

    fn tracked_registers(&self, addr: &Address) -> TrackedSet {
        self.tracked_ranges
            .iter()
            .rev()
            .find(|(first, end, _)| first.space == addr.space && first.offset <= addr.offset && addr.offset < *end)
            .map_or_else(|| self.tracked_default.clone(), |(_, _, set)| set.clone())
    }

    fn context_value(&self, _name: &str, _addr: &Address) -> Option<u64> {
        None
    }

    fn user_op_name(&self, index: i32) -> Option<String> {
        Language::get_user_defined_op_name(&*self.language, index)
    }

    fn mapped_symbols(&self, addr: &Address) -> CoreResult<Option<SymbolQuery>> {
        if self.convert.to_model_address(addr).is_none() {
            return Ok(None);
        }
        if let Some(f) = self.functions.get(addr) {
            return Ok(Some(SymbolQuery::Symbol(self.function_symbol(addr, f))));
        }
        Ok(Some(SymbolQuery::Hole(Hole {
            first: *addr,
            last: addr.offset,
            read_only: self.readonly.in_range(addr, 1),
            volatile: false,
        })))
    }

    fn external_ref(&self, _addr: &Address) -> CoreResult<Option<MappedSymbol>> {
        Ok(None)
    }

    fn code_label(&self, addr: &Address, _current_function: Option<&Address>) -> Option<String> {
        let f = self.functions.get(addr)?;
        let mut label = String::new();
        for node in self.path_of(f.namespace)? {
            label.push_str(&node.name);
            label.push('_');
        }
        label.push_str(&f.name);
        Some(label)
    }

    fn namespace_path(&self, id: u64) -> Option<Vec<NamespaceNode>> {
        self.path_of(id)
    }

    fn is_name_used(&self, name: &str, start_id: u64, stop_id: u64) -> bool {
        let mut path = Vec::new();
        let mut id = start_id;
        while id != 0 && id != stop_id {
            path.push(id);
            let Some(ns) = self.namespaces.get(&id) else { break };
            id = ns.parent;
        }
        self.functions.values().any(|f| f.name == name && f.namespace != 0 && path.contains(&f.namespace))
    }

    fn function_at(&self, addr: &Address) -> Option<ProgramFunction> {
        let f = self.functions.get(addr)?;
        Some(ProgramFunction {
            name: f.name.clone(),
            id: f.id,
            entry: *addr,
            body: vec![(*addr, addr.offset)],
            is_thunk: false,
            is_external: false,
            is_no_return: false,
            calling_convention: None,
        })
    }
}

