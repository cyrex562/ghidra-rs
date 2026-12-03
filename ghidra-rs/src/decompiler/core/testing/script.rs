//! The console commands that set up a data test (`ifacedecomp.cc`, `testfunction.cc`).
//!
//! A data test is a `<script>` of console commands run by the C++ test harness before it compares the
//! printed C with the `<stringmatch>` patterns:
//!
//! ```text
//! parse line struct myfoo { int4 a; int4 b; };
//! parse line extern void receive(myfoo *ptr);
//! map addr r0x301020 int4 glob
//! lo fu receive
//! decompile
//! print C
//! ```
//!
//! [`ScriptSetup::run`] executes the commands that leave decompiler state behind, in script order and
//! up to one `decompile`: the data-types, the function symbols and their prototypes, the global and the
//! function-local symbols, the architecture options, the overrides. A command's effect on "the current
//! function" (`IfaceDecompData::fd`, the function `lo fu` or `map fun` selected last) is *recorded* on
//! that function and replayed on its [`Funcdata`] when [`ScriptSetup::create_function`] builds it,
//! because the local scope a `map addr` writes into only exists once the `Funcdata` does. Everything
//! the other functions' calls need to see (their prototypes, `inline`, `noreturn`, call fixups) is given
//! to flow through [`ScriptFunctions`].
//!
//! | console command | C++ | here |
//! |---|---|---|
//! | `parse line` | `IfcParseLine::execute`, `parse_C` | [`c_parse::parse_c`], then `Architecture::setPrototype` |
//! | `map addr` / `map address` | `IfcMapaddress` | global or local symbol |
//! | `map fun` / `map function` | `IfcMapfunction` | function symbol, becomes current |
//! | `map hash`, `map label`, `map convert`, `map unionfacet` | `IfcMaphash`, ... | local symbols of the current function |
//! | `map param`, `map return` | `IfcMapParam`, `IfcMapReturn` | the current function's prototype |
//! | `map externalref` | `IfcMapexternalref` | external reference symbol |
//! | `load function` | `IfcFuncload` | selects a function symbol |
//! | `option` | `IfcOption`, `OptionDatabase` | [`OptionDatabase`], plus `inline`, `noreturn` |
//! | `override flow`, `override destination`, `override prototype`, `force goto` | `IfcFlowOverride`, `IfcDestinationOverride`, `IfcProtooverride`, `IfcForcegoto` | the function's [`Override`] |
//! | `volatile`, `readonly` | `IfcVolatile`, `IfcReadonly` | memory properties of the symbol table |
//! | `pointer setting` | `IfcPointerSetting` | relative or space pointer data-type |
//! | `force datatype` | `IfcForceDatatypeFormat` | display format of a data-type |
//! | `fixup apply` | `IfcFixupApply` | call-fixup of a function's prototype |
//! | `comment instr` | `IfcCommentInstr` | kept for the printer, see [`ScriptSetup::instruction_comments`] |
//!
//! `set context` and `set track` act on the program before the architecture is built:
//! [`apply_program_commands`].

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use thiserror::Error;

use crate::decompiler::core::address::{Address, Range, SeqNum};
use crate::decompiler::core::arch::{Architecture, OptionDatabase, XmlTestProgram};
use crate::decompiler::core::database::symbol::{category, dispflags};
use crate::decompiler::core::database::{Database, FuncId, ScopeId, SymbolId};
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::flow::{FlowCallee, FlowFunctions};
use crate::decompiler::core::fspec::{piece_flags, ParameterPieces, PrototypePieces, ProtoEnvMut};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::inject::InjectKind;
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::types::{Metatype, ProtoId, TypeFactory, TypeId};

use super::c_parse::{self, ParsedLine};
use crate::decompiler::core::fspec::FuncProto;

/// Why a console command could not be carried out (`IfaceParseError`, `IfaceExecutionError`).
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ScriptError {
    /// The command line is malformed.
    #[error("{0}")]
    Parse(String),
    /// The command is well-formed but cannot be carried out.
    #[error("{0}")]
    Execution(String),
}

fn parse_err<T>(msg: impl Into<String>) -> Result<T, ScriptError> {
    Err(ScriptError::Parse(msg.into()))
}

fn exec_err<T>(msg: impl Into<String>) -> Result<T, ScriptError> {
    Err(ScriptError::Execution(msg.into()))
}

impl From<c_parse::ParseError> for ScriptError {
    fn from(e: c_parse::ParseError) -> Self {
        ScriptError::Parse(format!("Error in C syntax: {e}"))
    }
}

impl From<CoreError> for ScriptError {
    fn from(e: CoreError) -> Self {
        ScriptError::Execution(e.to_string())
    }
}

/// An option of the printer (`option integerformat dec`): the command applies to the
/// [`PrintC`](crate::decompiler::core::print::printc) the harness builds, not to the architecture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrintOption {
    /// The option name.
    pub name: String,
    /// Its parameters.
    pub params: Vec<String>,
}

/// A comment of `comment instr ADDR TEXT` (`IfcCommentInstr`): `text` is attached to the instruction at
/// `address` of the function at `function`, as a `Comment::user2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionComment {
    /// The entry point of the function the comment is made in.
    pub function: Address,
    /// The address of the instruction.
    pub address: Address,
    /// The comment.
    pub text: String,
}

/// A command that edits the local scope of a function.
#[derive(Clone, Debug)]
enum LocalCommand {
    /// `map addr` of a current function
    MapAddr { addr: Address, name: String, ty: TypeId },
    /// `map hash ADDR HASH TYPE NAME`
    MapHash { addr: Address, hash: u64, name: String, ty: TypeId },
    /// `map label NAME ADDR`
    Label { name: String, addr: Address },
    /// `map convert FORMAT VALUE ADDR HASH`
    Convert { format: u32, value: u64, addr: Address, hash: u64 },
    /// `map unionfacet UNION FIELD ADDR HASH`
    UnionFacet { name: String, ty: TypeId, field: i32, addr: Address, hash: u64 },
}

/// A command that changes the prototype of a function.
#[derive(Clone, Debug)]
enum ProtoCommand {
    /// `parse line extern ...`
    Pieces(PrototypePieces),
    /// `map param INDEX ADDR TYPE NAME`
    Param { index: usize, name: String, piece: ParameterPieces },
    /// `map return ADDR TYPE`
    Output(ParameterPieces),
}

/// A command that adds to the overrides of a function (`Funcdata::getOverride`).
#[derive(Clone, Debug)]
enum OverrideCommand {
    Flow(Address, String),
    Destination(Address, String, Address),
    ForceGoto(Address, Address),
    Proto(Address, PrototypePieces),
}

/// A function the script knows: a function symbol of the global scope or of a namespace, and what the
/// commands recorded for it.
#[derive(Clone, Debug)]
struct FunctionRecord {
    /// The base name of the symbol (without namespaces).
    name: String,
    /// The scope that holds the symbol.
    scope: ScopeId,
    symbol: SymbolId,
    address: Address,
    no_code: bool,
    inline: bool,
    no_return: bool,
    inject_id: Option<i32>,
    protos: Vec<ProtoCommand>,
    locals: Vec<LocalCommand>,
    overrides: Vec<OverrideCommand>,
}

/// The other functions of the program as flow sees them: every function symbol of the script with the
/// prototype the commands gave it, and the prototypes of the function-pointer data-types the C parser built.
#[derive(Debug, Default)]
pub struct ScriptFunctions {
    callees: BTreeMap<Address, FlowCallee>,
    pointer_protos: Vec<FuncProto>,
}

impl ScriptFunctions {
    /// How many function symbols the script defines.
    pub fn len(&self) -> usize {
        self.callees.len()
    }

    /// Does the script define no function symbol?
    pub fn is_empty(&self) -> bool {
        self.callees.is_empty()
    }
}

impl FlowFunctions for ScriptFunctions {
    fn query_function(&self, _env: &mut FuncEnvMut<'_, '_>, addr: &Address) -> Result<Option<FlowCallee>, CoreError> {
        Ok(self.callees.get(addr).cloned())
    }

    fn query_pointer_prototype(&self, id: ProtoId) -> Option<FuncProto> {
        self.pointer_protos.get(id.0 as usize).cloned()
    }
}

/// A cursor over the rest of a command line, as the `istream` the console commands read.
struct Cursor<'s> {
    text: &'s str,
    pos: usize,
}

impl<'s> Cursor<'s> {
    fn new(text: &'s str) -> Self {
        Cursor { text, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.text[self.pos..].starts_with(|c: char| c.is_whitespace()) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }

    fn get(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    /// `s >> ws >> word`: the next run of non-blank characters, empty at the end.
    fn word(&mut self) -> &'s str {
        self.skip_ws();
        let start = self.pos;
        while self.text[self.pos..].starts_with(|c: char| !c.is_whitespace()) {
            self.pos += 1;
        }
        &self.text[start..self.pos]
    }

    /// The text that is left, without leading blanks.
    fn rest(&mut self) -> &'s str {
        self.skip_ws();
        &self.text[self.pos..]
    }

    fn is_eof(&mut self) -> bool {
        self.skip_ws();
        self.pos >= self.text.len()
    }

    /// `parse_toseparator`: letters, digits and underscores.
    fn to_separator(&mut self) -> &'s str {
        self.skip_ws();
        let start = self.pos;
        while self.text[self.pos..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            self.pos += 1;
        }
        &self.text[start..self.pos]
    }
}

/// A number with automatic base (`s.unsetf(ios::basefield); s >> value`).
fn parse_auto(text: &str) -> Option<u64> {
    let (neg, digits) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text),
    };
    let v = if let Some(h) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()?
    } else if digits.len() > 1 && digits.starts_with('0') {
        u64::from_str_radix(&digits[1..], 8).ok()?
    } else {
        digits.parse().ok()?
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

/// A hexadecimal number as `s >> hex >> value` reads it (an optional `0x`).
fn parse_hex(text: &str) -> Option<u64> {
    let t = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    u64::from_str_radix(t, 16).ok()
}

/// Read an address from the stream (`parse_machaddr`): `[space,offset(,size)]`, or a space shortcut
/// character followed by the offset (`r0x1000`, `s0xffffffe0`), or a plain offset in the default code
/// space. Returns the address and the size the text names, or the default size of an address.
fn parse_machaddr(cur: &mut Cursor<'_>, arch: &mut Architecture<'_>, ignore_colon: bool) -> Result<(Address, i32), ScriptError> {
    cur.skip_ws();
    let mut size = -1i32;
    let space;
    let mut token = String::new();
    match cur.peek() {
        Some('[') => {
            cur.get();
            let name = cur.to_separator();
            space = arch.spaces().space_by_name(name).ok_or_else(|| ScriptError::Parse("Bad address base".into()))?;
            cur.skip_ws();
            if cur.get() != Some(',') {
                return parse_err("Missing ',' in address");
            }
            token = cur.to_separator().to_string();
            cur.skip_ws();
            let mut tok = cur.get();
            if tok == Some(',') {
                // optional size specifier
                cur.skip_ws();
                let start = cur.pos;
                while cur.text[cur.pos..].starts_with(|c: char| c.is_ascii_alphanumeric()) {
                    cur.pos += 1;
                }
                size = parse_auto(&cur.text[start..cur.pos]).ok_or_else(|| ScriptError::Parse("Bad address size".into()))? as i32;
                cur.skip_ws();
                tok = cur.get();
            }
            if tok != Some(']') {
                return parse_err("Missing ']' in address");
            }
        }
        Some('{') => {
            space = arch.spaces().join_space().ok_or_else(|| ScriptError::Parse("Bad address base".into()))?;
            cur.get();
            while let Some(c) = cur.get() {
                if c == '}' {
                    break;
                }
                token.push(c);
            }
        }
        Some(first) => {
            if first == '0' {
                space = arch.default_code_space();
            } else {
                space = arch
                    .spaces()
                    .space_by_shortcut(first)
                    .ok_or_else(|| ScriptError::Parse(format!("Bad address: {first}")))?;
                cur.get();
            }
            cur.skip_ws();
            while let Some(c) = cur.peek() {
                if c.is_ascii_alphanumeric() || c == '_' || c == '+' || (c == ':' && !ignore_colon) {
                    token.push(c);
                    cur.get();
                } else {
                    break;
                }
            }
        }
        None => return parse_err("Bad address: end of line"),
    }
    let program = arch.program();
    let mut addr = Address::new(space, 0);
    let oversize = addr
        .read(arch.spaces_mut(), program, &token)
        .map_err(|_| ScriptError::Parse("Bad machine address".into()))?;
    Ok((addr, if size == -1 { oversize } else { size }))
}

/// The command words of the console, each of which is matched by a prefix (`IfaceStatus::runCommand`).
const COMMANDS: &[&[&str]] = &[
    &["parse", "line"],
    &["map", "address"],
    &["map", "function"],
    &["map", "hash"],
    &["map", "param"],
    &["map", "return"],
    &["map", "externalref"],
    &["map", "label"],
    &["map", "convert"],
    &["map", "unionfacet"],
    &["load", "function"],
    &["option"],
    &["override", "flow"],
    &["override", "destination"],
    &["override", "jumptable"],
    &["override", "prototype"],
    &["force", "goto"],
    &["force", "datatype"],
    &["force", "varnode"],
    &["volatile"],
    &["readonly"],
    &["pointer", "setting"],
    &["fixup", "apply"],
    &["comment", "instr"],
    &["set", "context"],
    &["set", "track"],
    &["adjust", "vma"],
    &["decompile"],
    &["print"],
    &["rename"],
    &["retype"],
    &["type", "varnode"],
    &["quit"],
];

/// What a command line says: which command and the text after the command words.
fn match_command(line: &str) -> Option<(&'static [&'static str], &str)> {
    let mut best: Option<(&'static [&'static str], usize)> = None;
    for cmd in COMMANDS {
        let mut pos = 0usize;
        let mut ok = true;
        for full in cmd.iter() {
            let rest = &line[pos..];
            let rest_trim = rest.trim_start();
            pos += rest.len() - rest_trim.len();
            let end = rest_trim.find(char::is_whitespace).unwrap_or(rest_trim.len());
            let word = &rest_trim[..end];
            if word.is_empty() || !full.starts_with(word) {
                ok = false;
                break;
            }
            pos += end;
        }
        if ok {
            match best {
                Some((_, n)) if n >= cmd.len() => {}
                _ => best = Some((cmd, pos)),
            }
        }
    }
    best.map(|(c, pos)| (c, &line[pos..]))
}

/// `set context` and `set track` act on the program before the architecture is made from it
/// (`IfcSetcontextrange`, `IfcSettrackedrange`): apply them to `program`.
///
/// # Errors
/// A `set context` that names a register the language does not have.
pub fn apply_program_commands(program: &mut XmlTestProgram, commands: &[String]) -> Result<(), ScriptError> {
    for command in commands {
        let Some((cmd, rest)) = match_command(command) else { continue };
        match cmd {
            ["set", "context"] => {
                let words: Vec<&str> = rest.split_whitespace().collect();
                if let [name, value, first, last] = words.as_slice() {
                    let (Some(value), Some((space, first)), Some((_, last))) =
                        (parse_auto(value), split_bracket(first), split_bracket(last))
                    else {
                        continue;
                    };
                    program.set_context(name, value, space, first, last)?;
                }
            }
            ["set", "track"] => {
                let mut cur = Cursor::new(rest);
                let name = cur.word().to_string();
                let value = parse_auto(cur.word()).ok_or_else(|| ScriptError::Parse("Missing context value".into()))?;
                let range = if cur.is_eof() {
                    None
                } else {
                    let (first, last) = (cur.word().to_string(), cur.word().to_string());
                    Some((first, last))
                };
                program.set_tracked(&name, value, range.as_ref().map(|(a, b)| (a.as_str(), b.as_str())))?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// `[space,offset]` of a `set context` range.
fn split_bracket(text: &str) -> Option<(&str, u64)> {
    let inner = text.strip_prefix('[')?.strip_suffix(']')?;
    let (space, offset) = inner.split_once(',')?;
    Some((space, parse_auto(offset)?))
}

/// The state the setup commands of a script leave, ready to build the function a `decompile` decompiles.
pub struct ScriptSetup {
    functions: Vec<FunctionRecord>,
    by_symbol: HashMap<SymbolId, usize>,
    current: Option<usize>,
    protos: Vec<PrototypePieces>,
    print_options: Vec<PrintOption>,
    comments: Vec<InstructionComment>,
    skipped: Vec<String>,
    flow: Arc<ScriptFunctions>,
}

impl ScriptSetup {
    /// Read the loader symbols into the global scope as function symbols
    /// (`Architecture::readLoaderSymbols`), then run `commands` in order.
    ///
    /// `glb` is the global scope of `db`, an internal scope; `db` must be able to name scopes by a hash
    /// of their names ([`Database::new`] with `true`) for symbols with namespaces. The commands that
    /// need the current function leave it for [`create_function`](Self::create_function). A command
    /// that has no effect on what the decompiler produces, or that this port does not have, is recorded
    /// in [`skipped`](Self::skipped).
    ///
    /// # Errors
    /// The first command that fails (`IfaceParseError`, `IfaceExecutionError`).
    pub fn run(
        program: &XmlTestProgram,
        arch: &mut Architecture<'_>,
        types: &mut TypeFactory,
        db: &mut Database,
        glb: ScopeId,
        commands: &[String],
    ) -> Result<ScriptSetup, ScriptError> {
        let mut setup = ScriptSetup {
            functions: Vec::new(),
            by_symbol: HashMap::new(),
            current: None,
            protos: Vec::new(),
            print_options: Vec::new(),
            comments: Vec::new(),
            skipped: Vec::new(),
            flow: Arc::new(ScriptFunctions::default()),
        };
        // Architecture::readLoaderSymbols
        for symbol in program.image().symbols() {
            let (scope, base) = db.find_create_scope_from_symbol_name(&symbol.name, Some(glb))?;
            let sym = db.add_function(scope, &symbol.address, &base, arch.spaces(), types)?;
            setup.add_record(db, scope, sym, base, symbol.address);
        }
        for command in commands {
            setup.execute(command.trim(), arch, types, db, glb)?;
        }
        setup.build_callees(arch, types, db)?;
        Ok(setup)
    }

    fn add_record(&mut self, db: &Database, scope: ScopeId, sym: SymbolId, name: String, address: Address) -> usize {
        let _ = db;
        let idx = self.functions.len();
        self.functions.push(FunctionRecord {
            name,
            scope,
            symbol: sym,
            address,
            no_code: false,
            inline: false,
            no_return: false,
            inject_id: None,
            protos: Vec::new(),
            locals: Vec::new(),
            overrides: Vec::new(),
        });
        self.by_symbol.insert(sym, idx);
        idx
    }

    /// The function symbol called `fullname` (a name with namespaces), as `queryFunction` finds it.
    fn find_function(&self, db: &Database, glb: ScopeId, fullname: &str) -> Result<usize, ScriptError> {
        let (scope, base) = db.resolve_scope_from_symbol_name(fullname, Some(glb));
        let Some(scope) = scope else { return exec_err(format!("Bad namespace: {fullname}")) };
        db.find_by_name(scope, &base)
            .into_iter()
            .find_map(|s| self.by_symbol.get(&s).copied())
            .map_or_else(|| exec_err(format!("Unknown function name: {fullname}")), Ok)
    }

    fn execute(
        &mut self,
        line: &str,
        arch: &mut Architecture<'_>,
        types: &mut TypeFactory,
        db: &mut Database,
        glb: ScopeId,
    ) -> Result<(), ScriptError> {
        if line.is_empty() {
            return Ok(());
        }
        let Some((cmd, rest)) = match_command(line) else {
            self.skipped.push(line.to_string());
            return Ok(());
        };
        let mut cur = Cursor::new(rest);
        match cmd {
            ["parse", "line"] => {
                if cur.is_eof() {
                    return parse_err("No input");
                }
                let first_new = self.protos.len();
                match c_parse::parse_c(arch, types, &mut self.protos, cur.rest())? {
                    ParsedLine::Prototype(pieces) => {
                        // Architecture::setPrototype
                        let idx = self.find_function(db, glb, &pieces.name)?;
                        self.functions[idx].protos.push(ProtoCommand::Pieces(pieces));
                    }
                    ParsedLine::TypeDefined => {}
                }
                let _ = first_new;
            }
            ["map", "address"] => {
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let (ty, name) = c_parse::parse_type(arch, types, &mut self.protos, cur.rest())?;
                match self.current {
                    Some(cur_fn) => self.functions[cur_fn].locals.push(LocalCommand::MapAddr { addr, name, ty }),
                    None => {
                        let mut flags = vf::NAMELOCK | vf::TYPELOCK;
                        flags |= db.get_property(&addr); // inherit existing properties
                        let (scope, base) = db.find_create_scope_from_symbol_name(&name, Some(glb))?;
                        let entry = db.add_symbol_at(scope, &base, ty, &addr, &Address::invalid(), arch.spaces(), types)?;
                        let sym = db.entry(entry).symbol();
                        db.set_attribute(sym, flags, types);
                        if db.scope(scope).parent().is_some() {
                            // a namespace scope: adjust its range
                            let (space, first, last) = {
                                let e = db.entry(db.first_whole_map(sym)?);
                                (e.addr().space, e.first(), e.last())
                            };
                            db.add_range(scope, space, first, last);
                        }
                    }
                }
            }
            ["map", "function"] => {
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let mut name = cur.word().to_string();
                if name.is_empty() {
                    name = format!("func_{:08x}", addr.offset); // Architecture::nameFunction
                }
                let (scope, base) = db.find_create_scope_from_symbol_name(&name, Some(glb))?;
                let sym = db.add_function(scope, &addr, &base, arch.spaces(), types)?;
                let idx = self.add_record(db, scope, sym, base, addr);
                self.current = Some(idx);
                if cur.word() == "nocode" {
                    self.functions[idx].no_code = true;
                }
            }
            ["map", "hash"] => {
                let cur_fn = self.current_function()?;
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let hash = parse_hex(cur.word()).ok_or_else(|| ScriptError::Parse("Bad hash".into()))?;
                let (ty, name) = c_parse::parse_type(arch, types, &mut self.protos, cur.rest())?;
                self.functions[cur_fn].locals.push(LocalCommand::MapHash { addr, hash, name, ty });
            }
            ["map", "param"] => {
                let cur_fn = self.current_function()?;
                let index = cur.word().parse::<usize>().map_err(|_| ScriptError::Parse("Bad parameter position".into()))?;
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let (ty, name) = c_parse::parse_type(arch, types, &mut self.protos, cur.rest())?;
                let piece = ParameterPieces { addr, ty: Some(ty), flags: piece_flags::TYPELOCK | piece_flags::NAMELOCK };
                self.functions[cur_fn].protos.push(ProtoCommand::Param { index, name, piece });
            }
            ["map", "return"] => {
                let cur_fn = self.current_function()?;
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let (ty, _) = c_parse::parse_type(arch, types, &mut self.protos, cur.rest())?;
                let piece = ParameterPieces { addr, ty: Some(ty), flags: piece_flags::TYPELOCK };
                self.functions[cur_fn].protos.push(ProtoCommand::Output(piece));
            }
            ["map", "externalref"] => {
                let (addr1, _) = parse_machaddr(&mut cur, arch, false)?;
                let (addr2, _) = parse_machaddr(&mut cur, arch, false)?;
                let name = cur.word().to_string();
                db.add_external_ref(glb, &addr1, &addr2, &name, arch.spaces(), types)?;
            }
            ["map", "label"] => {
                let name = cur.word().to_string();
                if name.is_empty() {
                    return parse_err("Need label name and address");
                }
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                match self.current {
                    Some(cur_fn) => self.functions[cur_fn].locals.push(LocalCommand::Label { name, addr }),
                    None => {
                        let sym = db.add_code_label(glb, &addr, &name, arch.spaces(), types)?;
                        db.set_attribute(sym, vf::NAMELOCK | vf::TYPELOCK, types);
                    }
                }
            }
            ["map", "convert"] => {
                let cur_fn = self.current_function()?;
                let format = match cur.word() {
                    "hex" => dispflags::FORCE_HEX,
                    "dec" => dispflags::FORCE_DEC,
                    "bin" => dispflags::FORCE_BIN,
                    "oct" => dispflags::FORCE_OCT,
                    "char" => dispflags::FORCE_CHAR,
                    _ => return parse_err("Bad convert format"),
                };
                let value = parse_hex(cur.word()).ok_or_else(|| ScriptError::Parse("Bad value".into()))?;
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let hash = parse_hex(cur.word()).ok_or_else(|| ScriptError::Parse("Bad hash".into()))?;
                self.functions[cur_fn].locals.push(LocalCommand::Convert { format, value, addr, hash });
            }
            ["map", "unionfacet"] => {
                let cur_fn = self.current_function()?;
                let union_name = cur.word().to_string();
                let Some(ty) = types.find_by_name(&union_name).filter(|&t| types.get(t).metatype() == Metatype::Union) else {
                    return parse_err(format!("Bad union data-type: {union_name}"));
                };
                let field: i32 = cur.word().parse().map_err(|_| ScriptError::Parse("Bad field index".into()))?;
                if field < -1 || field >= types.num_depend(ty) as i32 {
                    return parse_err("Bad field index");
                }
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let hash = parse_hex(cur.word()).ok_or_else(|| ScriptError::Parse("Bad hash".into()))?;
                let name = format!("unionfacet{}_{:x}", field + 1, addr.offset);
                self.functions[cur_fn].locals.push(LocalCommand::UnionFacet { name, ty, field, addr, hash });
            }
            ["load", "function"] => {
                let name = cur.word().to_string();
                self.current = Some(self.find_function(db, glb, &name)?);
            }
            ["option"] => {
                let name = cur.word().to_string();
                let params: Vec<String> = cur.rest().split_whitespace().map(str::to_string).collect();
                let p = |i: usize| params.get(i).map_or("", String::as_str);
                match name.as_str() {
                    "inline" | "noreturn" => {
                        // OptionInline, OptionNoReturn: a flag on the function's prototype
                        let idx = self.find_function(db, glb, p(0)).map_err(|_| ScriptError::Parse("Unknown function name".into()))?;
                        if name == "inline" {
                            self.functions[idx].inline = true;
                        } else {
                            self.functions[idx].no_return = true;
                        }
                    }
                    "integerformat" | "NoCastPrinting" | "maxlinewidth" | "indentincrement" | "commentindent" | "nullprinting"
                    | "inplaceops" | "convention" | "hideextensions" | "brace" | "namespacestrategy" | "docstruct" => {
                        self.print_options.push(PrintOption { name, params });
                    }
                    _ => {
                        OptionDatabase::set(arch, None, &name, p(0), p(1), p(2))?;
                    }
                }
            }
            ["override", "flow"] => {
                let cur_fn = self.current_function()?;
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let token = cur.word();
                if token.is_empty() {
                    return parse_err("Missing override type");
                }
                let kind = token.to_string();
                self.functions[cur_fn].overrides.push(OverrideCommand::Flow(addr, kind));
            }
            ["override", "destination"] => {
                let cur_fn = self.current_function()?;
                let (addr, _) = parse_machaddr(&mut cur, arch, false)?;
                let token = cur.word().to_string();
                if token.is_empty() {
                    return parse_err("Missing override type");
                }
                let (dest, _) = parse_machaddr(&mut cur, arch, false)?;
                self.functions[cur_fn].overrides.push(OverrideCommand::Destination(addr, token, dest));
            }
            ["override", "prototype"] => {
                let cur_fn = self.current_function()?;
                let (callpoint, _) = parse_machaddr(&mut cur, arch, false)?;
                let pieces = c_parse::parse_protopieces(arch, types, &mut self.protos, cur.rest())?;
                self.functions[cur_fn].overrides.push(OverrideCommand::Proto(callpoint, pieces));
            }
            ["force", "goto"] => {
                let cur_fn = self.current_function()?;
                let (target, _) = parse_machaddr(&mut cur, arch, false)?;
                let (dest, _) = parse_machaddr(&mut cur, arch, false)?;
                self.functions[cur_fn].overrides.push(OverrideCommand::ForceGoto(target, dest));
            }
            ["force", "datatype"] => {
                let type_name = cur.word().to_string();
                let Some(dt) = types.find_by_name(&type_name) else {
                    return exec_err(format!("Unknown data-type: {type_name}"));
                };
                let format = crate::decompiler::core::types::datatype::encode_integer_format(cur.word())?;
                types.set_display_format(dt, format);
            }
            ["volatile"] | ["readonly"] => {
                let (addr, size) = parse_machaddr(&mut cur, arch, false)?;
                if size == 0 {
                    return exec_err("Must specify a size");
                }
                let range = Range::new(addr.space, addr.offset, addr.offset + (size as u64 - 1));
                let flag = if cmd[0] == "volatile" { vf::VOLATIL } else { vf::READONLY };
                db.set_property_range(flag, &range, arch.spaces());
            }
            ["pointer", "setting"] => {
                let type_name = cur.word().to_string();
                let base_type = cur.word().to_string();
                let setting = cur.word().to_string();
                if setting == "offset" {
                    let off = parse_auto(cur.word()).map(|v| v as i64).unwrap_or(-1);
                    if off <= 0 {
                        return parse_err("Missing offset");
                    }
                    let bt = types.find_by_name(&base_type).filter(|&t| types.get(t).metatype() == Metatype::Struct);
                    let Some(bt) = bt else { return parse_err("Base-type must be a structure") };
                    let ptrto = types.get_ptr_to_from_parent(bt, off as i32)?;
                    let spc = arch.default_data_space();
                    let (addrsize, wordsize) = {
                        let s = arch.spaces().space(spc);
                        (s.addr_size() as i32, s.word_size())
                    };
                    types.get_type_pointer_rel_named(addrsize, bt, ptrto, wordsize, off as i32, &type_name)?;
                } else if setting == "space" {
                    let space_name = cur.word().to_string();
                    let Some(ptr_to) = types.find_by_name(&base_type) else {
                        return parse_err(format!("Unknown base data-type: {base_type}"));
                    };
                    let Some(spc) = arch.spaces().space_by_name(&space_name) else {
                        return parse_err(format!("Unknown space: {space_name}"));
                    };
                    types.get_type_pointer_with_space(arch.spaces(), ptr_to, spc, &type_name)?;
                } else {
                    return parse_err(format!("Unknown pointer setting: {setting}"));
                }
            }
            ["fixup", "apply"] => {
                let fixup = cur.word().to_string();
                let func = cur.word().to_string();
                let Some(id) = arch.inject_library().payload_id(InjectKind::CallFixup, &fixup) else {
                    return exec_err(format!("Unknown fixup: {fixup}"));
                };
                let idx = self.find_function(db, glb, &func)?;
                self.functions[idx].inject_id = Some(id);
            }
            ["comment", "instr"] => {
                let cur_fn = self.current_function()?;
                let (address, _) = parse_machaddr(&mut cur, arch, false)?;
                let text = cur.rest().to_string();
                let function = self.functions[cur_fn].address;
                self.comments.push(InstructionComment { function, address, text });
            }
            ["set", "context"] | ["set", "track"] => {} // applied to the program, see apply_program_commands
            ["decompile"] | ["print"] | ["quit"] => {}
            _ => self.skipped.push(line.to_string()),
        }
        Ok(())
    }

    fn current_function(&self) -> Result<usize, ScriptError> {
        self.current.map_or_else(|| exec_err("No function loaded"), Ok)
    }

    /// Give every function symbol the prototype the commands made, as the callee flow reads it.
    fn build_callees(&mut self, arch: &mut Architecture<'_>, types: &mut TypeFactory, db: &mut Database) -> Result<(), ScriptError> {
        let mut callees = BTreeMap::new();
        let mut env = ProtoEnvMut::new(arch, db, types);
        for rec in &self.functions {
            let mut proto = FuncProto::new();
            self.apply_prototype(rec, &mut proto, &mut env, true)?;
            callees.insert(
                rec.address,
                FlowCallee { id: FuncId::default(), address: rec.address, display_name: rec.name.clone(), proto },
            );
        }
        // the prototypes of the function-pointer data-types
        let mut pointer_protos = Vec::new();
        for pieces in &self.protos {
            let mut proto = FuncProto::new();
            if let Some(model) = pieces.model {
                let void = env.types.get_type_void()?;
                proto.set_internal(model, void, env.arch);
                proto.set_pieces(pieces, &mut env)?;
            }
            pointer_protos.push(proto);
        }
        self.flow = Arc::new(ScriptFunctions { callees, pointer_protos });
        Ok(())
    }

    /// Apply what the commands recorded for `rec` to `proto`. A prototype that is not yet backed by a
    /// scope (`internal`) is given an internal parameter store first.
    fn apply_prototype(
        &self,
        rec: &FunctionRecord,
        proto: &mut FuncProto,
        env: &mut ProtoEnvMut<'_, '_>,
        internal: bool,
    ) -> Result<(), ScriptError> {
        if internal {
            let model = env.arch.default_model().ok_or_else(|| ScriptError::Execution("Architecture has no default prototype".into()))?;
            let void = env.types.get_type_void()?;
            proto.set_internal(model, void, env.arch);
            // a function with no declared prototype has no model: calls take the default one later
            if rec.protos.is_empty() {
                proto.set_model(None, env.arch);
            }
        }
        for command in &rec.protos {
            match command {
                ProtoCommand::Pieces(pieces) => proto.set_pieces(pieces, env)?,
                ProtoCommand::Param { index, name, piece } => proto.set_param(*index, name, piece, env)?,
                ProtoCommand::Output(piece) => proto.set_output(piece)?,
            }
        }
        if rec.inline {
            proto.set_inline(true);
        }
        if rec.no_return {
            proto.set_no_return(true);
        }
        if let Some(id) = rec.inject_id {
            proto.set_inject_id(id);
        }
        Ok(())
    }

    /// The other functions of the program, for [`standard_database`](crate::decompiler::core::actions::standard_database).
    pub fn flow_functions(&self) -> Arc<ScriptFunctions> {
        Arc::clone(&self.flow)
    }

    /// The entry point of the current function: the one a `decompile` would decompile. `None` if no
    /// function is current or it has no code (`map fun ... nocode`).
    pub fn current_entry(&self) -> Option<Address> {
        let rec = &self.functions[self.current?];
        (!rec.no_code).then_some(rec.address)
    }

    /// The name of the current function.
    pub fn current_name(&self) -> Option<&str> {
        self.current.map(|i| self.functions[i].name.as_str())
    }

    /// Build the [`Funcdata`] of the current function with everything the commands recorded for it
    /// replayed: its prototype, local symbols and overrides.
    ///
    /// # Errors
    /// There is no current function, or a recorded command cannot be applied.
    pub fn create_function(&self, env: &mut FuncEnvMut<'_, '_>) -> Result<Funcdata, ScriptError> {
        let rec = &self.functions[self.current_function()?];
        let size = match *env.db.symbol(rec.symbol).kind() {
            crate::decompiler::core::database::symbol::SymbolKind::Function { consume_size, .. } => consume_size,
            _ => 0,
        };
        let mut fd = Funcdata::new(FuncId::default(), &rec.name, &rec.name, rec.scope, rec.address, Some(rec.symbol), size, env)?;
        fd.set_no_code(rec.no_code);
        self.apply_prototype(rec, fd.func_proto_mut(), env, false)?;
        let local = fd.scope_local().ok_or_else(|| ScriptError::Execution("The function has no local scope".into()))?;
        for command in &rec.locals {
            match command {
                LocalCommand::MapAddr { addr, name, ty } => {
                    let entry = env.db.add_symbol_at(local, name, *ty, addr, &Address::invalid(), env.arch.spaces(), env.types)?;
                    let sym = env.db.entry(entry).symbol();
                    env.db.set_attribute(sym, vf::NAMELOCK | vf::TYPELOCK, env.types);
                }
                LocalCommand::MapHash { addr, hash, name, ty } => {
                    let sym = env.db.add_dynamic_symbol(local, name, *ty, addr, *hash, env.types)?;
                    env.db.set_attribute(sym, vf::NAMELOCK | vf::TYPELOCK, env.types);
                }
                LocalCommand::Label { name, addr } => {
                    let sym = env.db.add_code_label(local, addr, name, env.arch.spaces(), env.types)?;
                    env.db.set_attribute(sym, vf::NAMELOCK | vf::TYPELOCK, env.types);
                }
                LocalCommand::Convert { format, value, addr, hash } => {
                    env.db.add_equate_symbol(local, "", *format, *value, addr, *hash, env.types)?;
                }
                LocalCommand::UnionFacet { name, ty, field, addr, hash } => {
                    let sym = env.db.add_union_facet_symbol(local, name, *ty, *field, addr, *hash, env.types)?;
                    env.db.set_attribute(sym, vf::TYPELOCK | vf::NAMELOCK, env.types);
                }
            }
        }
        for command in &rec.overrides {
            match command {
                OverrideCommand::Flow(addr, kind) => fd.override_mut().insert_flow_override(*addr, kind)?,
                OverrideCommand::Destination(addr, kind, dest) => {
                    fd.override_mut().insert_destination_override(*addr, *dest, kind)?
                }
                OverrideCommand::ForceGoto(target, dest) => fd.override_mut().insert_force_goto(*target, *dest),
                OverrideCommand::Proto(callpoint, pieces) => {
                    // a prototype whose storage is internal, not backed by a real scope
                    let model = pieces.model.ok_or_else(|| ScriptError::Execution("The prototype has no model".into()))?;
                    let mut proto = FuncProto::new();
                    let void = env.types.get_type_void()?;
                    proto.set_internal(model, void, env.arch);
                    proto.set_pieces(pieces, env)?;
                    fd.override_mut().insert_proto_override(*callpoint, proto);
                }
            }
        }
        Ok(fd)
    }

    /// Carry out an edit command on the function after it was decompiled: `rename`, `retype` and
    /// `force varnode` (`IfcRename`, `IfcRetype`, `IfcForceFormat`). They act on the symbols of the
    /// function's local scope and on its varnodes, which exist only once the function has been
    /// decompiled; `type varnode` (`IfcTypeVarnode`) is not carried out.
    ///
    /// # Errors
    /// The symbol or varnode is not found, or the command is malformed.
    pub fn apply_edit(&mut self, line: &str, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<(), ScriptError> {
        let Some((cmd, rest)) = match_command(line.trim()) else { return exec_err(format!("Unknown command: {line}")) };
        let mut cur = Cursor::new(rest);
        match cmd {
            ["rename"] => {
                let (old, new) = (cur.word().to_string(), cur.word().to_string());
                if old.is_empty() {
                    return parse_err("Missing old symbol name");
                }
                if new.is_empty() {
                    return parse_err("Missing new name");
                }
                let sym = Self::read_symbol(fd, env, &old)?;
                if env.db.symbol(sym).category() == category::FUNCTION_PARAMETER {
                    fd.func_proto_mut().set_input_lock(true, env);
                }
                fd.remap_conflict_symbol(env, sym)?;
                let scope = env.db.symbol(sym).scope();
                env.db.rename_symbol(scope, sym, &new)?;
                env.db.set_attribute(sym, vf::NAMELOCK | vf::TYPELOCK, env.types);
            }
            ["retype"] => {
                let name = cur.word().to_string();
                if name.is_empty() {
                    return parse_err("Must specify name of symbol");
                }
                let (ct, newname) = c_parse::parse_type(env.arch, env.types, &mut self.protos, cur.rest())?;
                let sym = Self::read_symbol(fd, env, &name)?;
                if env.db.symbol(sym).category() == category::FUNCTION_PARAMETER {
                    fd.func_proto_mut().set_input_lock(true, env);
                }
                fd.remap_conflict_symbol(env, sym)?;
                let scope = env.db.symbol(sym).scope();
                env.db.retype_symbol(scope, sym, ct, env.arch.spaces(), env.types)?;
                env.db.set_attribute(sym, vf::TYPELOCK, env.types);
                if !newname.is_empty() && newname != name {
                    env.db.rename_symbol(scope, sym, &newname)?;
                    env.db.set_attribute(sym, vf::NAMELOCK, env.types);
                }
            }
            ["force", "varnode"] => {
                let vn = Self::read_constant_varnode(fd, env, &mut cur)?;
                let meta = env.types.get(fd.graph.ir.vbank[vn].ty()).metatype();
                if !matches!(meta, Metatype::Int | Metatype::Uint | Metatype::Unknown) {
                    return exec_err("Can only force format on integer type constant");
                }
                fd.build_dynamic_symbol(env, vn)?;
                let high = fd.require_high(vn)?;
                let Some(sym) = fd.high_symbol(&env.view(), high)? else { return exec_err("Unable to create symbol") };
                let format = crate::decompiler::core::types::datatype::encode_integer_format(cur.word())?;
                env.db.set_display_format(sym, format);
                env.db.set_attribute(sym, vf::TYPELOCK, env.types);
            }
            _ => return exec_err(format!("Not an edit command: {line}")),
        }
        Ok(())
    }

    /// The symbol a command names, searched for from the function's local scope
    /// (`IfaceDecompData::readSymbol`); it must be the only one of the name.
    fn read_symbol(fd: &Funcdata, env: &FuncEnvMut<'_, '_>, name: &str) -> Result<SymbolId, ScriptError> {
        let Some(local) = fd.scope_local() else { return exec_err("The function has no local scope") };
        let syms = env.db.query_by_name(local, name);
        match syms.as_slice() {
            [] => exec_err(format!("No symbol named: {name}")),
            [one] => Ok(*one),
            _ => exec_err(format!("More than one symbol named: {name}")),
        }
    }

    /// A constant varnode of the decompiled function, named as `#0xaa(0x100619:7)`: the value, then
    /// the address and sequence number of the op that reads it (`IfaceDecompData::readVarnode`).
    fn read_constant_varnode(
        fd: &Funcdata,
        env: &FuncEnvMut<'_, '_>,
        cur: &mut Cursor<'_>,
    ) -> Result<crate::decompiler::core::ir::VarnodeId, ScriptError> {
        let text = cur.word();
        let Some(body) = text.strip_prefix('#') else { return exec_err("Can only force format on a constant") };
        let Some((value, point)) = body.split_once('(') else { return parse_err("Missing the op that reads the constant") };
        let point = point.strip_suffix(')').unwrap_or(point);
        let (Some(value), Some((addr, time))) = (parse_auto(value), point.split_once(':')) else {
            return parse_err("Bad varnode");
        };
        let (Some(offset), Some(time)) = (parse_auto(addr), parse_auto(time)) else { return parse_err("Bad varnode") };
        let space = env.arch.spaces().default_code_space().ok_or_else(|| ScriptError::Parse("No code space".into()))?;
        let Some(op) = fd.find_op(SeqNum::new(Address::new(space, offset), time as u32)) else {
            return exec_err("Requested op does not exist");
        };
        let obank = &fd.graph.ir.obank;
        let vbank = &fd.graph.ir.vbank;
        (0..obank[op].num_input())
            .filter_map(|i| obank[op].input(i))
            .find(|&vn| vbank[vn].is_constant() && vbank[vn].offset() == value)
            .map_or_else(|| exec_err("Could not find the constant varnode"), Ok)
    }

    /// The `option` commands that belong to the printer, in script order.
    pub fn print_options(&self) -> &[PrintOption] {
        &self.print_options
    }

    /// The `comment instr` commands, in script order.
    pub fn instruction_comments(&self) -> &[InstructionComment] {
        &self.comments
    }

    /// The command lines this setup did not carry out.
    pub fn skipped(&self) -> &[String] {
        &self.skipped
    }
}

/// One `decompile` of a script: where it is and which function it works on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecompilePoint {
    /// The number of commands that run before the `decompile`.
    pub commands_before: usize,
    /// The entry address of the function.
    pub entry: Address,
    /// The function's name.
    pub name: String,
}

/// Find the `decompile` commands of a script that decompile a function with code, and the function each
/// one works on (the current function of `IfaceDecompData`), from the image's symbols and the
/// script's own `map fun` / `load function` commands.
pub fn decompile_points(program: &XmlTestProgram, commands: &[String]) -> Vec<DecompilePoint> {
    let ram = program.space_by_name("ram");
    let mapped = |text: &str| -> Option<Address> {
        let hex = text.strip_prefix('r').unwrap_or(text);
        let offset = parse_hex(hex)?;
        Some(Address::new(ram?, offset))
    };
    // name -> (address, no code)
    let mut known: HashMap<String, (Address, bool)> = HashMap::new();
    for s in program.image().symbols() {
        known.insert(s.name.clone(), (s.address, false));
    }
    let mut current: Option<(String, Address, bool)> = None;
    let mut points = Vec::new();
    for (i, command) in commands.iter().enumerate() {
        let Some((cmd, rest)) = match_command(command.trim()) else { continue };
        let words: Vec<&str> = rest.split_whitespace().collect();
        match cmd {
            ["map", "function"] => {
                if let [addr, name, flags @ ..] = words.as_slice() {
                    if let Some(a) = mapped(addr) {
                        let no_code = flags.first() == Some(&"nocode");
                        known.insert((*name).to_string(), (a, no_code));
                        current = Some(((*name).to_string(), a, no_code));
                    }
                }
            }
            ["load", "function"] => {
                if let Some(name) = words.first() {
                    current = known.get(*name).map(|&(a, nc)| ((*name).to_string(), a, nc));
                }
            }
            ["decompile"] => {
                if let Some((name, entry, false)) = &current {
                    points.push(DecompilePoint { commands_before: i, entry: *entry, name: name.clone() });
                }
            }
            _ => {}
        }
    }
    points
}

/// Does the command line carry out an edit on a decompiled function (`rename`, `retype`,
/// `force varnode`, `type varnode`)?
fn is_edit_command(line: &str) -> bool {
    matches!(
        match_command(line.trim()).map(|(c, _)| c),
        Some(["rename"] | ["retype"] | ["force", "varnode"] | ["type", "varnode"])
    )
}

/// What the script does around one `decompile`: the decompilations of the same function before it,
/// with the edits that followed each, the edits that follow it, and what it prints.
///
/// The console runs a script once, so a `decompile` that follows an earlier `decompile` of the
/// function has the earlier result's symbols and the edits to them (`rename`, `retype`) behind it
/// (`IfcDecompile` clears the old analysis first); the tests build a world per `decompile`, so
/// they replay that history ([`ScriptSetup::apply_edit`]) before the decompilation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecompileSteps {
    /// For each earlier decompilation of the function, the edit commands that followed it.
    pub history: Vec<Vec<String>>,
    /// The edit commands that follow this decompilation, before the next one.
    pub after: Vec<String>,
    /// Does a `print C` follow this decompilation, before the next one?
    pub print_c: bool,
    /// Does a `print raw` follow it?
    pub print_raw: bool,
}

/// The [`DecompileSteps`] of the `decompile` at `point` of `commands`.
pub fn decompile_steps(program: &XmlTestProgram, commands: &[String], point: &DecompilePoint) -> DecompileSteps {
    let points = decompile_points(program, commands);
    // The commands of a decompilation run up to the next command that changes what is current
    let window_end = |from: usize| -> usize {
        (from + 1..commands.len())
            .find(|&i| {
                matches!(
                    match_command(commands[i].trim()).map(|(c, _)| c),
                    Some(["decompile"] | ["load", "function"] | ["map", "function"] | ["quit"])
                )
            })
            .unwrap_or(commands.len())
    };
    let edits_after = |p: &DecompilePoint| -> Vec<String> {
        commands[p.commands_before + 1..window_end(p.commands_before)]
            .iter()
            .filter(|c| is_edit_command(c))
            .map(|c| c.trim().to_string())
            .collect()
    };
    let mut steps = DecompileSteps::default();
    for earlier in points.iter().filter(|p| p.entry == point.entry && p.commands_before < point.commands_before) {
        steps.history.push(edits_after(earlier));
    }
    steps.after = edits_after(point);
    let end = window_end(point.commands_before);
    for command in &commands[(point.commands_before + 1).min(end)..end] {
        if let Some((["print"], rest)) = match_command(command.trim()) {
            match rest.split_whitespace().next() {
                Some("C") => steps.print_c = true,
                Some("raw" | "R") => steps.print_raw = true,
                _ => {}
            }
        }
    }
    steps
}
