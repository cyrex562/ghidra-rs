//! The C declaration parser of the console command `parse line` (`grammar.y`, `grammar.cc`).
//!
//! `grammar.y` is a bison grammar over ISO C declarations (`CParse`). It is used by the data tests to
//! declare the structures, unions, enumerations, typedefs and function prototypes of a program
//! (`parse line struct myfoo { int4 a; };`, `parse line extern void receive(myfoo *ptr);`) and to give the
//! type and name of a `map addr` / `map hash` / `map param` command (`parse_type`). The grammar is small
//! and needs one token of look-ahead, so it is a hand-written recursive-descent parser here rather than a
//! generated LALR table; the productions follow `grammar.y`:
//!
//! | `grammar.y` | here |
//! |---|---|
//! | `declaration`, `declaration_specifiers` | [`CParser::declaration`], [`CParser::specifiers`] |
//! | `struct_or_union_specifier`, `struct_declaration_list` | [`CParser::struct_or_union`] |
//! | `enum_specifier`, `enumerator_list` | [`CParser::enum_specifier`] |
//! | `declarator`, `direct_declarator`, `abstract_declarator` | [`CParser::declarator`] |
//! | `parameter_type_list`, `parameter_declaration` | [`CParser::parameters`], [`CParser::parameter`] |
//!
//! Data-types are built while parsing, as the semantic actions of the grammar do (`newStruct` creates
//! and fills the structure as soon as its `}` is read), so a later name in the same line sees them. The
//! identifiers of `lookupIdentifier` are classified the same way: a keyword, a name of a data-type the
//! factory knows, the name of a prototype model (a calling convention such as `__stdcall`), or a plain
//! identifier. Left out: string constants (the lexer rejects them, as `CParse::lex` does) and the
//! `initializer` productions that the grammar has commented out.

use std::collections::BTreeMap;
use std::fmt;

use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::fspec::{ModelId, PrototypePieces};
use crate::decompiler::core::types::datatype::{ProtoId, ProtoRef, ProtoSummary, TypeBitField, TypeField};
use crate::decompiler::core::types::{assign_enum_values, Metatype, TypeFactory, TypeId};

/// A syntax or semantic error in the text being parsed (`ParseError`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

type PResult<T> = Result<T, ParseError>;

fn err<T>(msg: impl Into<String>) -> PResult<T> {
    Err(ParseError(msg.into()))
}

fn low(e: crate::decompiler::core::error::CoreError) -> ParseError {
    ParseError(e.to_string())
}

/// The keyword and qualifier bits of a declaration (`CParse::f_typedef` and friends).
mod flag {
    pub const TYPEDEF: u32 = 1;
    pub const EXTERN: u32 = 2;
    pub const STATIC: u32 = 4;
    pub const AUTO: u32 = 8;
    pub const REGISTER: u32 = 0x10;
    pub const CONST: u32 = 0x20;
    pub const RESTRICT: u32 = 0x40;
    pub const VOLATILE: u32 = 0x80;
    pub const INLINE: u32 = 0x100;
    pub const STRUCT: u32 = 0x200;
    pub const UNION: u32 = 0x400;
    pub const ENUM: u32 = 0x800;
}

/// One token of the lexer (`GrammarToken`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Lex {
    Ident(String),
    Number(u64),
    Punct(char),
    DotDotDot,
    ScopeRes,
}

impl fmt::Display for Lex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Lex::Ident(s) => write!(f, "{s}"),
            Lex::Number(n) => write!(f, "{n}"),
            Lex::Punct(c) => write!(f, "{c}"),
            Lex::DotDotDot => f.write_str("..."),
            Lex::ScopeRes => f.write_str("::"),
        }
    }
}

/// The value of an integer token read with automatic base (`istream >> intb` with the base flags
/// cleared): `0x` hexadecimal, a leading `0` octal, else decimal; a leading `-` negates.
fn read_integer(text: &str) -> Option<u64> {
    let (neg, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let val = if let Some(hex) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()?
    } else if digits.len() > 1 && digits.starts_with('0') {
        u64::from_str_radix(&digits[1..], 8).ok()?
    } else {
        digits.parse::<u64>().ok()?
    };
    Some(if neg { val.wrapping_neg() } else { val })
}

/// Cut text into tokens (`GrammarLexer`, a finite-state machine over single characters).
fn tokenize(text: &str) -> PResult<Vec<Lex>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i] as char;
        match c {
            ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' => i += 1,
            '/' => match bytes.get(i + 1) {
                Some(b'*') => {
                    // a comment runs to the next "*/"
                    let mut j = i + 2;
                    loop {
                        if j + 1 >= bytes.len() {
                            return err("Incomplete token");
                        }
                        if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                            break;
                        }
                        j += 1;
                    }
                    i = j + 2;
                }
                Some(b'/') => {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                _ => return err("Syntax error"),
            },
            '.' => {
                if text[i..].starts_with("...") {
                    out.push(Lex::DotDotDot);
                    i += 3;
                } else {
                    return err("Syntax error");
                }
            }
            ':' => {
                if bytes.get(i + 1) == Some(&b':') {
                    out.push(Lex::ScopeRes);
                    i += 2;
                } else {
                    out.push(Lex::Punct(':'));
                    i += 1;
                }
            }
            '*' | ',' | '(' | ')' | '[' | ']' | '{' | '}' | ';' | '=' => {
                out.push(Lex::Punct(c));
                i += 1;
            }
            '-' | '0'..='9' => {
                let start = i;
                i += 1;
                while i < bytes.len() && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_') {
                    if bytes[i] == b'x' && (i - start != 1 || bytes[start] != b'0') {
                        return err("Syntax error"); // x only allowed as the 0x hex indicator
                    }
                    i += 1;
                }
                match read_integer(&text[start..i]) {
                    Some(v) => out.push(Lex::Number(v)),
                    None => return err("Syntax error"),
                }
            }
            '"' => return err("Illegal string constant"),
            '\'' => {
                // a character constant: one character or a backslash escape
                let rest = text[i + 1..].as_bytes();
                let (val, used) = match rest {
                    [b'\\', e, b'\'', ..] => (
                        match e {
                            b'n' => 10,
                            b'0' => 0,
                            b'a' => 7,
                            b'b' => 8,
                            b't' => 9,
                            b'v' => 11,
                            b'f' => 12,
                            b'r' => 13,
                            other => *other as u64,
                        },
                        4,
                    ),
                    [ch, b'\'', ..] => (*ch as u64, 3),
                    _ => return err("Syntax error"),
                };
                out.push(Lex::Number(val));
                i += used;
            }
            'a'..='z' | 'A'..='Z' | '_' => {
                let start = i;
                while i < bytes.len() && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                out.push(Lex::Ident(text[start..i].to_string()));
            }
            _ => return err("Illegal character"),
        }
    }
    Ok(out)
}

/// What an identifier means to the grammar (`CParse::lookupIdentifier`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Word {
    Storage(u32),
    Qualifier(u32),
    /// The `inline` keyword, or the name of a prototype model
    FunctionSpec(String),
    Struct,
    Union,
    Enum,
    TypeName(TypeId),
    Identifier(String),
}

fn keyword(nm: &str) -> Option<u32> {
    Some(match nm {
        "typedef" => flag::TYPEDEF,
        "extern" => flag::EXTERN,
        "static" => flag::STATIC,
        "auto" => flag::AUTO,
        "register" => flag::REGISTER,
        "const" => flag::CONST,
        "restrict" => flag::RESTRICT,
        "volatile" => flag::VOLATILE,
        "inline" => flag::INLINE,
        "struct" => flag::STRUCT,
        "union" => flag::UNION,
        "enum" => flag::ENUM,
        _ => return None,
    })
}

/// A function or array or pointer layer around a base data-type (`TypeModifier`).
#[derive(Clone, Debug)]
enum Modifier {
    Pointer,
    Array(i32),
    /// The parameters as written (a lone `void` is dropped where the layer is used) and whether `...` ended them.
    Function { params: Vec<Declarator>, dotdotdot: bool },
}

/// A declared name with its base type, modifiers and flags (`TypeDeclarator`).
#[derive(Clone, Debug, Default)]
struct Declarator {
    ident: String,
    basetype: Option<TypeId>,
    mods: Vec<Modifier>,
    model: String,
    flags: u32,
    num_bits: i32,
}

/// The declaration specifiers in front of a declarator (`TypeSpecifiers`).
#[derive(Default)]
struct Specifiers {
    type_specifier: Option<TypeId>,
    function_specifier: String,
    flags: u32,
}

/// What a successful `parse line` asks the caller to do.
#[derive(Clone, Debug)]
pub enum ParsedLine {
    /// The line declared the prototype of a function (`extern`): the caller attaches it to the symbol.
    Prototype(PrototypePieces),
    /// A data-type was defined (struct, union, enum or typedef) and is already in the factory.
    TypeDefined,
}

/// The recursive-descent parser (`CParse`) over one line of text.
struct CParser<'p, 'a> {
    arch: &'p Architecture<'a>,
    types: &'p mut TypeFactory,
    /// The prototypes of function-pointer data-types made so far; a [`ProtoId`] indexes it.
    protos: &'p mut Vec<PrototypePieces>,
    toks: Vec<Lex>,
    pos: usize,
}

impl<'p, 'a> CParser<'p, 'a> {
    fn new(
        arch: &'p Architecture<'a>,
        types: &'p mut TypeFactory,
        protos: &'p mut Vec<PrototypePieces>,
        text: &str,
    ) -> PResult<Self> {
        Ok(CParser { arch, types, protos, toks: tokenize(text)?, pos: 0 })
    }

    fn peek(&self) -> Option<&Lex> {
        self.toks.get(self.pos)
    }

    fn peek_at(&self, ahead: usize) -> Option<&Lex> {
        self.toks.get(self.pos + ahead)
    }

    fn next(&mut self) -> Option<Lex> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn at_punct(&self, c: char) -> bool {
        self.peek() == Some(&Lex::Punct(c))
    }

    fn eat_punct(&mut self, c: char) -> bool {
        if self.at_punct(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, c: char) -> PResult<()> {
        if self.eat_punct(c) {
            Ok(())
        } else {
            self.syntax_error()
        }
    }

    fn syntax_error<T>(&self) -> PResult<T> {
        match self.peek() {
            Some(t) => err(format!("Syntax error at token '{t}'")),
            None => err("Syntax error at end of input"),
        }
    }

    /// Classify the identifier `nm` (`lookupIdentifier`).
    fn classify(&self, nm: &str) -> Word {
        if let Some(f) = keyword(nm) {
            return match f {
                flag::TYPEDEF | flag::EXTERN | flag::STATIC | flag::AUTO | flag::REGISTER => Word::Storage(f),
                flag::CONST | flag::RESTRICT | flag::VOLATILE => Word::Qualifier(f),
                flag::INLINE => Word::FunctionSpec(nm.to_string()),
                flag::STRUCT => Word::Struct,
                flag::UNION => Word::Union,
                _ => Word::Enum,
            };
        }
        if let Some(t) = self.types.find_by_name(nm) {
            return Word::TypeName(t);
        }
        if self.arch.has_model(nm) {
            return Word::FunctionSpec(nm.to_string());
        }
        Word::Identifier(nm.to_string())
    }

    fn peek_word(&self) -> Option<Word> {
        match self.peek() {
            Some(Lex::Ident(s)) => Some(self.classify(s)),
            _ => None,
        }
    }

    /// `IDENTIFIER (SCOPERES IDENTIFIER)*` (`var_identifier`). The first name must be a plain identifier.
    fn var_identifier(&mut self) -> PResult<String> {
        let Some(Lex::Ident(first)) = self.peek().cloned() else { return self.syntax_error() };
        if !matches!(self.classify(&first), Word::Identifier(_)) {
            return self.syntax_error();
        }
        self.pos += 1;
        let mut name = first;
        while self.peek() == Some(&Lex::ScopeRes) {
            let Some(Lex::Ident(part)) = self.peek_at(1).cloned() else { return self.syntax_error() };
            if !matches!(self.classify(&part), Word::Identifier(_)) {
                return self.syntax_error();
            }
            self.pos += 2;
            name.push_str("::");
            name.push_str(&part);
        }
        Ok(name)
    }

    /// `declaration_specifiers` (`only_type_and_qualifiers` restricts to `specifier_qualifier_list`).
    fn specifiers(&mut self, only_type_and_qualifiers: bool) -> PResult<Specifiers> {
        let mut spec = Specifiers::default();
        let mut any = false;
        while let Some(word) = self.peek_word() {
            match word {
                Word::Storage(f) if !only_type_and_qualifiers => {
                    self.pos += 1;
                    spec.flags |= f;
                }
                Word::Qualifier(f) => {
                    self.pos += 1;
                    spec.flags |= f;
                }
                Word::FunctionSpec(name) if !only_type_and_qualifiers => {
                    self.pos += 1;
                    match keyword(&name) {
                        Some(f) => spec.flags |= f, // a reserved specifier
                        None => {
                            if !spec.function_specifier.is_empty() {
                                return err("Multiple parameter models");
                            }
                            spec.function_specifier = name;
                        }
                    }
                }
                Word::TypeName(_) | Word::Struct | Word::Union | Word::Enum => {
                    let t = self.type_specifier()?;
                    if spec.type_specifier.is_some() {
                        return err("Multiple type specifiers");
                    }
                    spec.type_specifier = Some(t);
                }
                _ => break,
            }
            any = true;
        }
        if !any {
            return self.syntax_error();
        }
        Ok(spec)
    }

    /// `type_specifier`: a data-type name, or a `struct`, `union` or `enum` specifier.
    fn type_specifier(&mut self) -> PResult<TypeId> {
        match self.peek_word() {
            Some(Word::TypeName(t)) => {
                self.pos += 1;
                Ok(t)
            }
            Some(Word::Struct) => {
                self.pos += 1;
                self.struct_or_union(false)
            }
            Some(Word::Union) => {
                self.pos += 1;
                self.struct_or_union(true)
            }
            Some(Word::Enum) => {
                self.pos += 1;
                self.enum_specifier()
            }
            _ => self.syntax_error(),
        }
    }

    /// The tag of a `struct` / `union` / `enum`: a plain identifier, if there is one.
    fn tag(&mut self) -> Option<String> {
        if let Some(Lex::Ident(s)) = self.peek().cloned() {
            if matches!(self.classify(&s), Word::Identifier(_)) {
                self.pos += 1;
                return Some(s);
            }
        }
        None
    }

    fn struct_or_union(&mut self, is_union: bool) -> PResult<TypeId> {
        let tag = self.tag();
        if !self.eat_punct('{') {
            // `STRUCT IDENTIFIER`: a reference to a structure that exists (`oldStruct`, `oldUnion`)
            let Some(name) = tag else { return self.syntax_error() };
            let want = if is_union { Metatype::Union } else { Metatype::Struct };
            return match self.types.find_by_name(&name) {
                Some(t) if self.types.get(t).metatype() == want => Ok(t),
                _ => err(if is_union {
                    "Identifier does not represent a union as required"
                } else {
                    "Identifier does not represent a struct as required"
                }),
            };
        }
        let mut decls = Vec::new();
        loop {
            // struct_declaration: specifier_qualifier_list struct_declarator_list ';'
            let spec = self.specifiers(true)?;
            loop {
                let mut dec = self.declarator(false)?;
                if self.eat_punct(':') {
                    let Some(Lex::Number(bits)) = self.next() else { return self.syntax_error() };
                    dec.num_bits = bits as i32;
                }
                dec.merge(&spec);
                decls.push(dec);
                if !self.eat_punct(',') {
                    break;
                }
            }
            self.expect_punct(';')?;
            if self.eat_punct('}') {
                break;
            }
        }
        let name = tag.unwrap_or_default();
        if is_union {
            self.new_union(&name, &decls)
        } else {
            self.new_struct(&name, &decls)
        }
    }

    /// Build a new structure (`CParse::newStruct`).
    fn new_struct(&mut self, ident: &str, decls: &[Declarator]) -> PResult<TypeId> {
        let res = self.types.get_type_struct(ident).map_err(low)?;
        let big_endian = {
            let spc = self.arch.default_data_space();
            self.arch.spaces().space(spc).is_big_endian()
        };
        let mut sublist: Vec<TypeField> = Vec::new();
        let mut bitlist: Vec<TypeBitField> = Vec::new();
        for decl in decls {
            if !decl.is_valid(self.types)? {
                let _ = self.types.destroy_type(res);
                return err("Invalid structure declarator");
            }
            let ty = decl.build_type(self)?;
            if decl.num_bits != 0 {
                bitlist.push(TypeBitField::new(sublist.len() as i32, decl.num_bits, big_endian, &decl.ident, ty));
            } else {
                sublist.push(TypeField::new(0, -1, &decl.ident, ty));
            }
        }
        if let Err(e) = self.types.assign_raw_struct_fields(res, &mut sublist, &mut bitlist) {
            let _ = self.types.destroy_type(res);
            return err(e.to_string());
        }
        Ok(res)
    }

    /// Build a new union (`CParse::newUnion`).
    fn new_union(&mut self, ident: &str, decls: &[Declarator]) -> PResult<TypeId> {
        let res = self.types.get_type_union(ident).map_err(low)?;
        let mut sublist: Vec<TypeField> = Vec::new();
        for (i, decl) in decls.iter().enumerate() {
            if !decl.is_valid(self.types)? {
                let _ = self.types.destroy_type(res);
                return err("Invalid union declarator");
            }
            let ty = decl.build_type(self)?;
            sublist.push(TypeField::new(i as i32, 0, &decl.ident, ty));
        }
        if let Err(e) = self.types.assign_raw_union_fields(res, &mut sublist) {
            let _ = self.types.destroy_type(res);
            return err(e.to_string());
        }
        Ok(res)
    }

    fn enum_specifier(&mut self) -> PResult<TypeId> {
        let tag = self.tag();
        if !self.eat_punct('{') {
            let Some(name) = tag else { return self.syntax_error() };
            return match self.types.find_by_name(&name) {
                Some(t) if self.types.get(t).is_enum_type() => Ok(t),
                _ => err("Identifier does not represent an enum as required"),
            };
        }
        let mut namelist: Vec<String> = Vec::new();
        let mut vallist: Vec<u64> = Vec::new();
        let mut assignlist: Vec<bool> = Vec::new();
        loop {
            let Some(Lex::Ident(name)) = self.next() else { return self.syntax_error() };
            if self.eat_punct('=') {
                let Some(Lex::Number(v)) = self.next() else { return self.syntax_error() };
                vallist.push(v);
                assignlist.push(true);
            } else {
                vallist.push(0);
                assignlist.push(false);
            }
            namelist.push(name);
            if self.eat_punct(',') {
                if self.eat_punct('}') {
                    break; // a trailing comma
                }
                continue;
            }
            self.expect_punct('}')?;
            break;
        }
        let name = tag.unwrap_or_default();
        let res = self.types.get_type_enum(&name).map_err(low)?;
        let size = self.types.get(res).size();
        let mut namemap: BTreeMap<u64, String> = BTreeMap::new();
        let built = assign_enum_values(&mut namemap, &namelist, &vallist, &assignlist, size, &name)
            .and_then(|_| self.types.set_enum_values(res, namemap));
        if let Err(e) = built {
            let _ = self.types.destroy_type(res);
            return err(e.to_string());
        }
        Ok(res)
    }

    /// `declarator` (`allow_abstract` also accepts `abstract_declarator`: no name).
    fn declarator(&mut self, allow_abstract: bool) -> PResult<Declarator> {
        // pointer: ('*' type_qualifier_list?)*
        let mut npointers = 0usize;
        while self.eat_punct('*') {
            npointers += 1;
            while matches!(self.peek_word(), Some(Word::Qualifier(_))) {
                self.pos += 1;
            }
        }
        let mut dec = match self.peek().cloned() {
            Some(Lex::Ident(s)) if matches!(self.classify(&s), Word::Identifier(_)) => {
                let name = self.var_identifier()?;
                Declarator { ident: name, ..Default::default() }
            }
            Some(Lex::Punct('(')) if matches!(self.peek_at(1), Some(Lex::Punct('*' | '('))) => {
                self.pos += 1;
                let inner = self.declarator(allow_abstract)?;
                self.expect_punct(')')?;
                inner
            }
            _ if allow_abstract => Declarator::default(),
            _ => return self.syntax_error(),
        };
        // direct_declarator suffixes
        loop {
            if self.eat_punct('[') {
                let Some(Lex::Number(n)) = self.next() else { return self.syntax_error() };
                self.expect_punct(']')?;
                dec.mods.push(Modifier::Array(n as i32));
            } else if self.at_punct('(') {
                self.pos += 1;
                let (params, dotdotdot) = self.parameters()?;
                self.expect_punct(')')?;
                dec.mods.push(Modifier::Function { params, dotdotdot });
            } else {
                break;
            }
        }
        for _ in 0..npointers {
            dec.mods.push(Modifier::Pointer);
        }
        Ok(dec)
    }

    /// `parameter_type_list` up to the closing parenthesis: the declarators and whether `...` ended them.
    fn parameters(&mut self) -> PResult<(Vec<Declarator>, bool)> {
        let mut params = Vec::new();
        let mut dotdotdot = false;
        loop {
            if self.peek() == Some(&Lex::DotDotDot) {
                self.pos += 1;
                dotdotdot = true;
                break;
            }
            params.push(self.parameter()?);
            if !self.eat_punct(',') {
                break;
            }
        }
        Ok((params, dotdotdot))
    }

    /// `parameter_declaration`.
    fn parameter(&mut self) -> PResult<Declarator> {
        let spec = self.specifiers(false)?;
        let mut dec = if self.at_punct(',') || self.at_punct(')') || self.peek().is_none() {
            Declarator::default()
        } else {
            self.declarator(true)?
        };
        dec.merge(&spec);
        Ok(dec)
    }

    /// `declaration`: `declaration_specifiers init_declarator_list? ';'`.
    fn declaration(&mut self) -> PResult<Vec<Declarator>> {
        let spec = self.specifiers(false)?;
        let mut decls = Vec::new();
        if self.at_punct(';') {
            let mut dec = Declarator::default();
            dec.merge(&spec);
            decls.push(dec);
        } else {
            loop {
                let mut dec = self.declarator(false)?;
                dec.merge(&spec);
                decls.push(dec);
                if !self.eat_punct(',') {
                    break;
                }
            }
        }
        self.expect_punct(';')?;
        Ok(decls)
    }

    fn finish(&self) -> PResult<()> {
        if self.pos < self.toks.len() {
            return self.syntax_error();
        }
        Ok(())
    }

    /// The model a declarator names, else the architecture's default (`TypeDeclarator::getModel`).
    fn model_of(&self, dec: &Declarator) -> Option<ModelId> {
        if !dec.model.is_empty() {
            if let Some(m) = self.arch.model_by_name(&dec.model) {
                return Some(m);
            }
        }
        self.arch.default_model()
    }
}

impl Declarator {
    /// Combine with the declaration specifiers (`CParse::mergeSpecDec`).
    fn merge(&mut self, spec: &Specifiers) {
        self.basetype = spec.type_specifier;
        self.model = spec.function_specifier.clone();
        self.flags |= spec.flags;
    }

    /// Is this a lone `void`: no modifiers and a base type of `void`?
    fn is_void(&self, types: &TypeFactory) -> bool {
        self.mods.is_empty() && self.basetype.is_some_and(|t| types.get(t).metatype() == Metatype::Void)
    }

    /// The parameters of a function layer once a lone `void` is removed (`FunctionModifier::FunctionModifier`).
    fn effective_params<'d>(params: &'d [Declarator], types: &TypeFactory) -> &'d [Declarator] {
        if params.len() == 1 && params[0].is_void(types) {
            &[]
        } else {
            params
        }
    }

    /// Does the declaration satisfy the grammar's side conditions (`TypeDeclarator::isValid`)?
    ///
    /// # Errors
    /// Two storage specifiers or two type qualifiers.
    fn is_valid(&self, types: &TypeFactory) -> PResult<bool> {
        if self.basetype.is_none() {
            return Ok(false);
        }
        let storage = [flag::TYPEDEF, flag::EXTERN, flag::STATIC, flag::AUTO, flag::REGISTER];
        if storage.iter().filter(|&&f| self.flags & f != 0).count() > 1 {
            return err("Multiple storage specifiers");
        }
        let qual = [flag::CONST, flag::RESTRICT, flag::VOLATILE];
        if qual.iter().filter(|&&f| self.flags & f != 0).count() > 1 {
            return err("Multiple type qualifiers");
        }
        for m in &self.mods {
            if let Modifier::Function { params, .. } = m {
                for p in params {
                    if !p.is_valid(types)? {
                        return Ok(false);
                    }
                    if p.is_void(types) && params.len() > 1 {
                        return Ok(false); // extra void type
                    }
                }
            }
        }
        Ok(true)
    }

    /// Apply the modifiers to the base type, in reverse order of binding (`TypeDeclarator::buildType`).
    fn build_type(&self, parser: &mut CParser<'_, '_>) -> PResult<TypeId> {
        let base = self.basetype.ok_or_else(|| ParseError("No base type".into()))?;
        self.build_mods(base, &self.mods, parser)
    }

    fn build_mods(&self, base: TypeId, mods: &[Modifier], parser: &mut CParser<'_, '_>) -> PResult<TypeId> {
        let mut res = base;
        for m in mods.iter().rev() {
            res = match m {
                Modifier::Pointer => {
                    let spc = parser.arch.default_data_space();
                    let (addrsize, wordsize) = {
                        let s = parser.arch.spaces().space(spc);
                        (s.addr_size() as i32, s.word_size())
                    };
                    parser.types.get_type_pointer(addrsize, res, wordsize).map_err(low)?
                }
                Modifier::Array(n) => parser.types.get_type_array(*n, res).map_err(low)?,
                Modifier::Function { params, dotdotdot } => {
                    // `FunctionModifier::modType`: a code data-type that carries the prototype
                    let params = Declarator::effective_params(params, parser.types);
                    let mut intypes = Vec::new();
                    let mut innames = Vec::new();
                    for p in params {
                        intypes.push(p.build_type(parser)?);
                        innames.push(p.ident.clone());
                    }
                    let model = parser.model_of(self);
                    let pieces = PrototypePieces {
                        model,
                        name: String::new(),
                        outtype: res,
                        first_var_arg_slot: if *dotdotdot { intypes.len() as i32 } else { -1 },
                        intypes,
                        innames,
                    };
                    let summary = ProtoSummary {
                        model_name: model.map(|m| parser.arch.model(m).name().to_string()),
                        comparable_flags: 0,
                        params: pieces.intypes.clone(),
                        output: Some(pieces.outtype),
                    };
                    let id = ProtoId(parser.protos.len() as u32);
                    parser.protos.push(pieces);
                    parser.types.get_type_code_with_prototype(ProtoRef { id, summary }).map_err(low)?
                }
            };
        }
        Ok(res)
    }

    /// The prototype a function declarator describes (`TypeDeclarator::getPrototype`): `None` if the
    /// first modifier is not a function layer.
    fn get_prototype(&self, parser: &mut CParser<'_, '_>) -> PResult<Option<PrototypePieces>> {
        let Some(Modifier::Function { params, dotdotdot }) = self.mods.first() else { return Ok(None) };
        let params = Declarator::effective_params(params, parser.types);
        let mut intypes = Vec::new();
        let mut innames = Vec::new();
        for p in params {
            intypes.push(p.build_type(parser)?);
            innames.push(p.ident.clone());
        }
        // the return type: every modifier but the function layer
        let base = self.basetype.ok_or_else(|| ParseError("No base type".into()))?;
        let outtype = self.build_mods(base, &self.mods[1..], parser)?;
        Ok(Some(PrototypePieces {
            model: parser.model_of(self),
            name: self.ident.clone(),
            outtype,
            first_var_arg_slot: if *dotdotdot { intypes.len() as i32 } else { -1 },
            intypes,
            innames,
        }))
    }
}

/// The lone declaration of a parsed declaration list (the checks of `parse_C`, `parse_protopieces`).
fn single(mut decls: Vec<Declarator>, types: &TypeFactory) -> PResult<Declarator> {
    if decls.is_empty() {
        return err("Did not parse a datatype");
    }
    if decls.len() > 1 {
        return err("Parsed multiple declarations");
    }
    let dec = decls.remove(0);
    if !dec.is_valid(types)? {
        return err("Parsed type is invalid");
    }
    Ok(dec)
}

/// Parse a type and an optional name, as the `map addr` family of commands reads them
/// (`parse_type`): the `parameter_declaration` production. Returns the data-type and the declared name.
///
/// # Errors
/// A syntax error, or text after the declaration.
pub fn parse_type(
    arch: &Architecture<'_>,
    types: &mut TypeFactory,
    protos: &mut Vec<PrototypePieces>,
    text: &str,
) -> PResult<(TypeId, String)> {
    let mut p = CParser::new(arch, types, protos, text)?;
    let dec = p.parameter()?;
    p.finish()?;
    let dec = single(vec![dec], p.types)?;
    let ty = dec.build_type(&mut p)?;
    Ok((ty, dec.ident))
}

/// Parse a function prototype declaration (`parse_protopieces`).
///
/// # Errors
/// A syntax error, or a declaration that is not a function.
pub fn parse_protopieces(
    arch: &Architecture<'_>,
    types: &mut TypeFactory,
    protos: &mut Vec<PrototypePieces>,
    text: &str,
) -> PResult<PrototypePieces> {
    let mut p = CParser::new(arch, types, protos, text)?;
    let decls = p.declaration()?;
    p.finish()?;
    let dec = single(decls, p.types)?;
    match dec.get_prototype(&mut p)? {
        Some(pieces) => Ok(pieces),
        None => err("Did not parse a prototype"),
    }
}

/// Parse a line of C and load it straight into the data-type factory (`parse_C`): structures, unions,
/// enumerations and typedefs are defined; the prototype of an `extern` declaration is returned for the
/// caller to attach to its function.
///
/// # Errors
/// A syntax error or a declaration of a kind the command does not accept.
pub fn parse_c(
    arch: &Architecture<'_>,
    types: &mut TypeFactory,
    protos: &mut Vec<PrototypePieces>,
    text: &str,
) -> PResult<ParsedLine> {
    let mut p = CParser::new(arch, types, protos, text)?;
    let decls = p.declaration()?;
    p.finish()?;
    let dec = single(decls, p.types)?;
    if dec.flags & flag::EXTERN != 0 {
        return match dec.get_prototype(&mut p)? {
            Some(pieces) => Ok(ParsedLine::Prototype(pieces)),
            None => err("Did not parse prototype as expected"),
        };
    }
    if dec.flags & flag::TYPEDEF != 0 {
        let ct = dec.build_type(&mut p)?;
        if dec.ident.is_empty() {
            return err("Missing identifier for typedef");
        }
        if p.types.get(ct).metatype() == Metatype::Struct {
            p.types.set_name(ct, &dec.ident);
        } else {
            p.types.get_typedef(ct, &dec.ident, 0, 0).map_err(low)?;
        }
        return Ok(ParsedLine::TypeDefined);
    }
    let base = dec.basetype.expect("a valid declarator has a base type");
    let meta = p.types.get(base).metatype();
    if meta == Metatype::Struct || meta == Metatype::Union || p.types.get(base).is_enum_type() {
        // we parsed a struct, union or enum: it is already defined
        return Ok(ParsedLine::TypeDefined);
    }
    err("Not sure what to do with this type")
}
