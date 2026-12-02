//! Data-type declarations as RPN tokens: the part of a declaration before the identifier
//! (`pushTypeStart`), the array and parameter tails after it (`pushTypeEnd`), a bare type as for a
//! cast (`pushType`) and the inputs of a function prototype (`pushPrototypeInputs`).

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::FuncOpContext;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::core::typeop::TypeOpContext;

use crate::decompiler::core::print::emit::SyntaxHighlight;
use crate::decompiler::core::print::language::{modifiers, Atom, AtomType};

use super::tokens::*;
use super::PrintC;

/// What `pushPrototypeInputs` reads of a function prototype: the data-type of each parameter and
/// whether the prototype has a variable argument list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtoInputs {
    /// The data-type of each input parameter (`getParam(i)->getType()`).
    pub params: Vec<TypeId>,
    /// Does the prototype take extra arguments (`isDotdotdot`)?
    pub dotdotdot: bool,
}

impl PrintC {
    /// The parameters and output of the prototype a `TypeCode` carries, if it has one
    /// (`TypeCode::getPrototype`).
    fn code_proto(cx: &FuncOpContext<'_, '_, '_>, ct: TypeId) -> Option<(ProtoInputs, Option<TypeId>)> {
        let code = cx.types().get(ct).as_code()?;
        let pr = code.proto.as_ref()?;
        let dotdotdot = pr.summary.comparable_flags & crate::decompiler::core::fspec::proto_flags::DOTDOTDOT != 0;
        Some((ProtoInputs { params: pr.summary.params.clone(), dotdotdot }, pr.summary.output))
    }

    /// Push the nested components of a data-type declaration onto a stack, so they can be read
    /// bottom up (`buildTypeStack`).
    fn build_type_stack(&self, cx: &mut FuncOpContext<'_, '_, '_>, mut ct: TypeId) -> CoreResult<Vec<TypeId>> {
        let mut typestack = Vec::new();
        loop {
            typestack.push(ct);
            let d = cx.types().get(ct);
            if !d.name().is_empty() {
                break; // This can be a base type
            }
            match d.metatype() {
                Metatype::Ptr => match d.as_pointer() {
                    Some(p) => ct = p.ptrto,
                    None => break,
                },
                Metatype::Array => match d.as_array() {
                    Some(a) => ct = a.arrayof,
                    None => break,
                },
                Metatype::Code => {
                    ct = match Self::code_proto(cx, ct) {
                        Some((_, Some(out))) => out,
                        _ => cx.types_mut().get_type_void()?,
                    };
                }
                _ => break, // Some other anonymous type
            }
        }
        Ok(typestack)
    }

    /// Push the comma separated list of data-type declarations of a prototype's inputs
    /// (`pushPrototypeInputs`).
    pub fn push_prototype_inputs(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, proto: &ProtoInputs) -> CoreResult<()> {
        let sz = proto.params.len();
        if sz == 0 && !proto.dotdotdot {
            return self.push_atom(cx, Atom::plain(KEYWORD_VOID, AtomType::Syntax, SyntaxHighlight::Keyword));
        }
        for _ in 1..sz {
            self.push_op(cx, &COMMA, None)?; // Print a comma for each parameter (above 1)
        }
        if proto.dotdotdot && sz != 0 {
            self.push_op(cx, &COMMA, None)?; // Print comma for dotdotdot (if it is not by itself)
        }
        for &pt in &proto.params {
            self.push_type_start(cx, pt, true)?;
            self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
            self.push_type_end(cx, pt)?;
        }
        if proto.dotdotdot {
            if sz != 0 {
                self.push_atom(cx, Atom::plain(DOTDOTDOT, AtomType::Syntax, SyntaxHighlight::NoColor))?;
            } else {
                // In ANSI C, a prototype with empty parens means the parameters are unspecified
                // (not void). In C++, empty parens mean void, we use the ANSI C convention
                self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
                // An empty list of parameters
            }
        }
        Ok(())
    }

    /// Push part of a data-type declaration, up to the identifier (`pushTypeStart`):
    /// the base type name followed by the pointer, array and function adornments.
    pub fn push_type_start(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, ct: TypeId, noident: bool) -> CoreResult<()> {
        // Find the root type (the one with an identifier) and layout the stack of types, so we can
        // access in reverse order
        let typestack = self.build_type_stack(cx, ct)?;
        let base = *typestack.last().ok_or_else(|| CoreError::low("Empty type stack"))?;
        let tok = if noident && typestack.len() == 1 { &TYPE_EXPR_NOSPACE } else { &TYPE_EXPR_SPACE };
        let (anonymous, display) = {
            let d = cx.types().get(base);
            (d.name().is_empty(), d.display_name().to_string())
        };
        let nm = if anonymous { self.generic_type_name(cx, base) } else { display };
        self.push_op(cx, tok, None)?; // We could support a struct or enum declaration here
        let cref = Self::type_ref(cx, base);
        self.push_atom(cx, Atom::with_type(&nm, AtomType::TypeToken, SyntaxHighlight::Type, cref))?;
        for i in (0..typestack.len().saturating_sub(1)).rev() {
            match cx.types().get(typestack[i]).metatype() {
                Metatype::Ptr => self.push_op(cx, &PTR_EXPR, None)?,
                Metatype::Array => self.push_op(cx, &ARRAY_EXPR, None)?,
                Metatype::Code => self.push_op(cx, &FUNCTION_CALL, None)?,
                _ => {
                    self.clear();
                    return Err(CoreError::low("Bad type expression"));
                }
            }
        }
        Ok(())
    }

    /// Push the tail ends of a data-type declaration: the array sizes and function parameter lists
    /// (`pushTypeEnd`). The front ends were pushed from the base type to the final modifier, so the
    /// tail ends go from the final modifier to the base type.
    pub fn push_type_end(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, mut ct: TypeId) -> CoreResult<()> {
        self.lang.push_mod();
        self.lang.set_mod(modifiers::FORCE_DEC);
        let result = (|| -> CoreResult<()> {
            loop {
                let d = cx.types().get(ct);
                if !d.name().is_empty() {
                    break; // This is the base type
                }
                match d.metatype() {
                    Metatype::Ptr => match d.as_pointer() {
                        Some(p) => ct = p.ptrto,
                        None => break,
                    },
                    Metatype::Array => {
                        let Some(a) = d.as_array() else { break };
                        let (n, of) = (a.arraysize, a.arrayof);
                        ct = of;
                        self.push_integer(cx, n as u64, 4, false, AtomType::Syntax, None, None, 0)?;
                    }
                    Metatype::Code => match Self::code_proto(cx, ct) {
                        Some((inputs, out)) => {
                            self.push_prototype_inputs(cx, &inputs)?;
                            ct = match out {
                                Some(o) => o,
                                None => cx.types_mut().get_type_void()?,
                            };
                        }
                        None => {
                            // An empty list of parameters
                            self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
                            break;
                        }
                    },
                    _ => break, // Some other anonymous type
                }
            }
            Ok(())
        })();
        self.lang.pop_mod();
        result
    }

    /// Push a data-type as it is written in a cast (`pushType`).
    pub fn push_type(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, ct: TypeId) -> CoreResult<()> {
        self.push_type_start(cx, ct, true)?; // Print type (as if for a cast)
        self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
        self.push_type_end(cx, ct)
    }

    /// Generate a name for an unnamed data-type (`genericTypeName`).
    pub fn generic_type_name(&self, cx: &FuncOpContext<'_, '_, '_>, ct: TypeId) -> String {
        let d = cx.types().get(ct);
        let base = match d.metatype() {
            Metatype::Int => "unkint",
            Metatype::Uint => "unkuint",
            Metatype::Unknown => "unkbyte",
            Metatype::Spacebase => return "BADSPACEBASE".to_string(),
            Metatype::Float => "unkfloat",
            _ => return "BADTYPE".to_string(),
        };
        format!("{base}{}", d.size())
    }
}
