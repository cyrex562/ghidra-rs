//! Whole functions and declarations: `docFunction`, the prototype, local variable declarations,
//! type definitions and global variables.

use crate::decompiler::core::database::{category, EntryId, ScopeId, SymbolId, SymbolKind};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::FuncOpContext;
use crate::decompiler::core::print::emit::{Emit, SyntaxHighlight};
use crate::decompiler::core::print::language::{modifiers, Atom, AtomType, CLOSE_PAREN, OPEN_PAREN};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::core::types::{Metatype, TypeId};

use super::tokens::*;
use super::PrintC;

impl PrintC {
    /// Print the complete C declaration and body of a decompiled function, as the C text the
    /// C++ `docFunction` writes to the output stream (`docFunction`).
    ///
    /// # Errors
    /// The function has not been decompiled, has no block structure (and flat printing is off), or
    /// something in it cannot be printed. The printer is cleared first.
    pub fn doc_function(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<String> {
        let bytes = self.doc_function_bytes(cx)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The whole function as the markup the Java `ClangMarkup` decodes: a `<function>` element in
    /// the packed encoding, where [`doc_function`](Self::doc_function) gives its text.
    ///
    /// # Errors
    /// As [`doc_function`](Self::doc_function).
    pub fn doc_function_markup(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<Vec<u8>> {
        self.lang.emit.set_markup(true);
        let result = self.doc_function_bytes(cx);
        self.lang.emit.set_markup(false);
        result
    }

    fn doc_function_bytes(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<Vec<u8>> {
        let modsave = self.lang.mods;
        if !cx.fd.is_proc_started() {
            return Err(CoreError::low("Function not decompiled"));
        }
        if !self.is_set(modifiers::FLAT) && cx.fd.has_no_struct_blocks() {
            return Err(CoreError::low("Function not fully decompiled. No structure present."));
        }
        let _ = self.lang.emit.take_output();
        match self.doc_function_body(cx) {
            Ok(()) => {
                self.lang.mods = modsave;
                Ok(self.lang.emit.take_output())
            }
            Err(e) => {
                self.clear(); // Don't leave printer in partial state
                let _ = self.lang.emit.take_output();
                Err(e)
            }
        }
    }

    /// The declaration of the function on one line, without the body: the text Java's
    /// `DecompiledFunction.getSignature()` answers, for example `int main(int argc,char **argv)`.
    ///
    /// # Errors
    /// The prototype cannot be printed.
    pub fn function_signature(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<String> {
        let _ = self.lang.emit.take_text();
        let result = self.emit_function_declaration(cx);
        self.lang.pop_scope();
        let flushed = self.lang.emit.flush();
        let text = self.lang.emit.take_text();
        // the declaration ends in mid-line, which no document does: start the next one afresh
        self.clear();
        result?;
        flushed?;
        Ok(text.trim().to_string())
    }

    fn doc_function_body(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<()> {
        let comment_types = self.lang.instr_comment_type | self.lang.head_comment_type;
        self.commsorter.setup_function_list(comment_types, &*cx.fd, &self.commentdb, self.option_unplaced)?;
        let id1 = self.lang.emit.begin_function();
        self.emit_comment_func_header(cx)?;
        self.lang.emit.tag_line();
        self.emit_function_declaration(cx)?; // Causes us to enter function's scope
        let id = self.lang.emit.open_brace_indent(OPEN_CURLY, self.option_brace_func);
        self.emit_local_var_decls(cx)?;
        let root = if self.is_set(modifiers::FLAT) { cx.fd.basic_blocks() } else { cx.fd.structure() };
        self.emit_block_graph(cx, root)?;
        self.lang.pop_scope(); // Exit function's scope
        self.lang.emit.close_brace_indent(CLOSE_CURLY, id);
        self.lang.emit.tag_line();
        self.lang.emit.end_function(id1);
        self.lang.emit.flush()
    }

    /// Emit the elements of a symbol's namespace path that distinguish it within the current scope
    /// (`emitSymbolScope`).
    pub fn emit_symbol_scope(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, sym: SymbolId) {
        let scopedepth = self.scope_depth(cx, sym);
        if scopedepth == 0 {
            return;
        }
        let mut scope_list: Vec<ScopeId> = Vec::new();
        let mut point = Some(cx.env.db.symbol(sym).scope());
        for _ in 0..scopedepth {
            let Some(p) = point else { break };
            scope_list.push(p);
            point = cx.env.db.scope(p).parent();
        }
        for &sc in scope_list.iter().rev() {
            let name = cx.env.db.scope(sc).display_name().to_string();
            self.lang.emit.print(&name, SyntaxHighlight::Global);
            self.lang.emit.print(SCOPE.print1, SyntaxHighlight::NoColor);
        }
    }

    /// Emit the output data-type of the prototype as a declaration whose identifier is the
    /// function name (`emitPrototypeOutput`).
    pub fn emit_prototype_output(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<()> {
        let ret = cx.fd.get_first_return_op().filter(|&r| cx.op(r).num_input() >= 2);
        let outtype = match cx.fd.func_proto().output_type() {
            Some(t) => t,
            None => cx.types_mut().get_type_void()?,
        };
        let vn = if cx.types().get(outtype).metatype() != Metatype::Void {
            match ret {
                Some(r) => Some(cx.input(r, 1)?),
                None => None,
            }
        } else {
            None
        };
        let id = self.lang.emit.begin_return_type(Self::vn_ref(cx, vn));
        self.push_type(cx, outtype)?;
        self.recurse(cx)?;
        self.lang.emit.end_return_type(id);
        Ok(())
    }

    /// Emit the input parameters of the prototype as a comma separated list of declarations
    /// (`emitPrototypeInputs`).
    pub fn emit_prototype_inputs(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<()> {
        // (symbol, data-type, is the `this` pointer) of each parameter
        let (params, dotdotdot): (Vec<(Option<SymbolId>, TypeId, bool)>, bool) = {
            let env = cx.env.view();
            let proto = cx.fd.func_proto();
            let n = proto.num_params(env.db);
            let mut v = Vec::with_capacity(n);
            for i in 0..n {
                let Some(p) = proto.param(i, &env) else { continue };
                let penv = env.params();
                v.push((p.symbol().ok(), p.ty(penv), p.is_this_pointer(penv)));
            }
            (v, proto.is_dotdotdot())
        };
        let sz = params.len();
        if sz == 0 {
            self.lang.emit.print(KEYWORD_VOID, SyntaxHighlight::Keyword);
        } else {
            let mut print_comma = false;
            for (sym, ty, is_this) in params {
                if print_comma {
                    self.lang.emit.print(COMMA_STR, SyntaxHighlight::NoColor);
                }
                if self.is_set(modifiers::HIDE_THISPARAM) && is_this {
                    continue;
                }
                print_comma = true;
                match sym {
                    Some(s) => self.emit_var_decl(cx, s)?,
                    None => {
                        // Emit type without name, if there is no backing symbol
                        self.push_type_start(cx, ty, true)?;
                        self.push_atom(cx, Atom::plain(EMPTY_STRING, AtomType::BlankToken, SyntaxHighlight::NoColor))?;
                        self.push_type_end(cx, ty)?;
                        self.recurse(cx)?;
                    }
                }
            }
        }
        if dotdotdot {
            if sz != 0 {
                self.lang.emit.print(COMMA_STR, SyntaxHighlight::NoColor);
            }
            self.lang.emit.print(DOTDOTDOT, SyntaxHighlight::NoColor);
        }
        Ok(())
    }

    /// Emit the declaration of every local variable of the function: all symbols of its scope and
    /// of the scopes inside it (`emitLocalVarDecls`).
    pub fn emit_local_var_decls(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<()> {
        let scope = cx.fd.local_scope_id()?;
        let mut notempty = false;
        if self.emit_scope_var_decls(cx, scope, i32::from(category::NO_CATEGORY))? {
            notempty = true;
        }
        let children: Vec<ScopeId> = cx.env.db.scope(scope).children().collect();
        for l1 in children {
            if self.emit_scope_var_decls(cx, l1, i32::from(category::NO_CATEGORY))? {
                notempty = true;
            }
        }
        if notempty {
            self.lang.emit.tag_line();
        }
        Ok(())
    }

    /// Emit the declarations of the symbols of one scope in a category, or, for a negative
    /// category, of every mapped symbol of no category (`emitScopeVarDecls`). Returns whether any
    /// was emitted.
    pub fn emit_scope_var_decls(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, scope: ScopeId, cat: i32) -> CoreResult<bool> {
        let symbols = Self::scope_declarations(cx, scope, cat);
        let notempty = !symbols.is_empty();
        for sym in symbols {
            self.emit_var_decl_statement(cx, sym)?;
        }
        Ok(notempty)
    }

    /// The symbols `emitScopeVarDecls` declares, in order.
    fn scope_declarations(cx: &FuncOpContext<'_, '_, '_>, scope: ScopeId, cat: i32) -> Vec<SymbolId> {
        let db = &*cx.env.db;
        let sc = db.scope(scope);
        let mut found = Vec::new();
        if cat >= 0 {
            // If a category is specified
            for i in 0..sc.category_size(cat) {
                let Some(sym) = sc.category_symbol(cat, i as i32) else { continue };
                // Slightly different handling for categorized symbols (cat=1 is dynamic symbols)
                let s = db.symbol(sym);
                if s.name().is_empty() || s.is_name_undefined() {
                    continue;
                }
                found.push(sym);
            }
            return found;
        }
        let accept = |entry: EntryId| -> Option<SymbolId> {
            let e = db.entry(entry);
            if e.is_piece() {
                return None; // Don't do a partial entry
            }
            let sym = e.symbol();
            let s = db.symbol(sym);
            if i32::from(s.category()) != cat || s.name().is_empty() {
                return None;
            }
            if matches!(s.kind(), SymbolKind::Function { .. } | SymbolKind::Label) {
                return None;
            }
            if s.is_multi_entry() && db.first_whole_map(sym).ok() != Some(entry) {
                return None; // Only emit the first SymbolEntry for declaration of multi-entry Symbol
            }
            Some(sym)
        };
        for entry in sc.entries() {
            found.extend(accept(entry));
        }
        for &entry in sc.dynamic_entries() {
            found.extend(accept(entry));
        }
        found
    }

    /// Emit the declaration of a symbol as a data-type followed by the name (`emitVarDecl`).
    pub fn emit_var_decl(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, sym: SymbolId) -> CoreResult<()> {
        let (id_of_symbol, ty) = {
            let s = cx.env.db.symbol(sym);
            (s.id(), s.type_id())
        };
        let id = self.lang.emit.begin_var_decl(id_of_symbol);
        self.push_type_start(cx, ty, false)?;
        self.push_symbol(cx, sym, None, None)?;
        self.push_type_end(cx, ty)?;
        self.recurse(cx)?;
        self.lang.emit.end_var_decl(id);
        Ok(())
    }

    /// Emit a declaration on a line of its own, terminated with `;` (`emitVarDeclStatement`).
    pub fn emit_var_decl_statement(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, sym: SymbolId) -> CoreResult<()> {
        self.lang.emit.tag_line();
        self.emit_var_decl(cx, sym)?;
        self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
        Ok(())
    }

    /// Emit the function's prototype: return type, calling convention, name and the parameters
    /// (`emitFunctionDeclaration`). The function's local scope becomes the current scope; the
    /// caller pops it.
    pub fn emit_function_declaration(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<()> {
        let id = self.lang.emit.begin_func_proto();
        self.emit_prototype_output(cx)?;
        self.lang.emit.spaces(1, 0);
        if self.option_convention {
            let (print_model, unknown, name) = {
                let env = cx.env.view();
                let proto = cx.fd.func_proto();
                (
                    proto.print_model_in_decl(&env),
                    proto.is_model_unknown(&env),
                    proto.model_name(&env).map(str::to_string),
                )
            };
            if print_model {
                let highlight = if unknown { SyntaxHighlight::Error } else { SyntaxHighlight::Keyword };
                self.lang.emit.print(&name.unwrap_or_default(), highlight);
                self.lang.emit.spaces(1, 0);
            }
        }
        let id1 = self.lang.emit.open_group();
        if let Some(sym) = cx.fd.symbol() {
            self.emit_symbol_scope(cx, sym);
        }
        let display = cx.fd.display_name().to_string();
        self.lang.emit.tag_func_name(&display, SyntaxHighlight::FuncName, None);
        self.lang.emit.spaces(FUNCTION_CALL.spacing, FUNCTION_CALL.bump);
        let id2 = self.lang.emit.open_paren(OPEN_PAREN, 0);
        self.lang.emit.spaces(0, FUNCTION_CALL.bump);
        let scope = cx.fd.local_scope_id()?;
        self.lang.push_scope(scope); // Enter the function's scope for parameters
        self.emit_prototype_inputs(cx)?;
        self.lang.emit.close_paren(CLOSE_PAREN, id2);
        self.lang.emit.close_group(id1);
        self.lang.emit.end_func_proto(id);
        Ok(())
    }

    /// Emit the definition of a data-type: `typedef struct {...} name;` or `typedef enum {...}
    /// name;` (`emitTypeDefinition`).
    ///
    /// # Errors
    /// The data-type is neither a structure nor an enumeration.
    pub fn emit_type_definition(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, ct: TypeId) -> CoreResult<()> {
        let (is_struct, is_enum) = {
            let d = cx.types().get(ct);
            (d.metatype() == Metatype::Struct, d.is_enum_type())
        };
        if is_struct {
            self.emit_struct_definition(cx, ct)
        } else if is_enum {
            self.emit_enum_definition(cx, ct)
        } else {
            self.clear();
            Err(CoreError::low("Unsupported typedef"))
        }
    }

    /// Print all the components making up a structure with the `struct` keyword
    /// (`emitStructDefinition`).
    pub fn emit_struct_definition(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, ct: TypeId) -> CoreResult<()> {
        let (name_empty, display, fields) = {
            let d = cx.types().get(ct);
            let fields: Vec<(String, TypeId)> = d
                .as_struct()
                .map(|s| s.fields.iter().map(|f| (f.name.clone(), f.ty)).collect())
                .unwrap_or_default();
            (d.name().is_empty(), d.display_name().to_string(), fields)
        };
        if name_empty {
            self.clear();
            return Err(CoreError::low("Trying to save unnamed structure"));
        }
        self.lang.emit.tag_line();
        self.lang.emit.print("typedef struct", SyntaxHighlight::Keyword);
        let id = self.lang.emit.open_brace_indent(OPEN_CURLY, crate::decompiler::core::print::emit::BraceStyle::SameLine);
        self.lang.emit.tag_line();
        let count = fields.len();
        for (i, (name, ty)) in fields.into_iter().enumerate() {
            self.push_type_start(cx, ty, false)?;
            self.push_atom(cx, Atom::plain(&name, AtomType::Syntax, SyntaxHighlight::Var))?;
            self.push_type_end(cx, ty)?;
            if i + 1 != count {
                self.lang.emit.print(COMMA_STR, SyntaxHighlight::NoColor); // Print comma separator
                self.lang.emit.tag_line();
            }
        }
        self.lang.emit.close_brace_indent(CLOSE_CURLY, id);
        self.lang.emit.spaces(1, 0);
        self.lang.emit.print(&display, SyntaxHighlight::NoColor);
        self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
        Ok(())
    }

    /// Print all the named values making up an enumeration with the `enum` keyword
    /// (`emitEnumDefinition`).
    pub fn emit_enum_definition(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, ct: TypeId) -> CoreResult<()> {
        let (name_empty, display, size, sign, values) = {
            let d = cx.types().get(ct);
            let values: Vec<(u64, String)> = d
                .as_enum()
                .map(|e| e.namemap.iter().map(|(v, n)| (*v, n.clone())).collect())
                .unwrap_or_default();
            (d.name().is_empty(), d.display_name().to_string(), d.size(), d.metatype() == Metatype::Int, values)
        };
        if name_empty {
            self.clear();
            return Err(CoreError::low("Trying to save unnamed enumeration"));
        }
        self.lang.push_mod();
        self.lang.emit.tag_line();
        self.lang.emit.print("typedef enum", SyntaxHighlight::Keyword);
        let id = self.lang.emit.open_brace_indent(OPEN_CURLY, crate::decompiler::core::print::emit::BraceStyle::SameLine);
        self.lang.emit.tag_line();
        let count = values.len();
        let result = (|| -> CoreResult<()> {
            for (i, (val, name)) in values.into_iter().enumerate() {
                self.lang.emit.print(&name, SyntaxHighlight::Const);
                self.lang.emit.spaces(1, 0);
                self.lang.emit.print(EQUALSIGN, SyntaxHighlight::NoColor);
                self.lang.emit.spaces(1, 0);
                self.push_integer(cx, val, size, sign, AtomType::Syntax, None, None, 0)?;
                self.recurse(cx)?;
                self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
                if i + 1 != count {
                    self.lang.emit.tag_line();
                }
            }
            Ok(())
        })();
        self.lang.pop_mod();
        result?;
        self.lang.emit.close_brace_indent(CLOSE_CURLY, id);
        self.lang.emit.spaces(1, 0);
        self.lang.emit.print(&display, SyntaxHighlight::NoColor);
        self.lang.emit.print(SEMICOLON, SyntaxHighlight::NoColor);
        Ok(())
    }

    /// Emit the definition of every non-core data-type in the factory, each after the types it
    /// depends on, and return the text (`docTypeDefinitions`).
    ///
    /// # Errors
    /// A data-type that is not core is not a structure or an enumeration ("Unsupported typedef").
    pub fn doc_type_definitions(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<String> {
        let _ = self.lang.emit.take_text();
        let deporder = cx.types().dependent_order();
        for ct in deporder {
            if cx.types().get(ct).is_core_type() {
                continue;
            }
            if let Err(e) = self.emit_type_definition(cx, ct) {
                self.clear();
                let _ = self.lang.emit.take_text();
                return Err(e);
            }
        }
        self.lang.emit.flush()?;
        Ok(self.lang.emit.take_text())
    }

    /// For a scope and all of its descendants that are not function scopes, emit a declaration of
    /// each symbol (`emitGlobalVarDeclsRecursive`).
    fn emit_global_var_decls_recursive(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, scope: ScopeId) -> CoreResult<()> {
        if !cx.env.db.scope(scope).is_global() {
            return Ok(());
        }
        self.emit_scope_var_decls(cx, scope, i32::from(category::NO_CATEGORY))?;
        let children: Vec<ScopeId> = cx.env.db.scope(scope).children().collect();
        for child in children {
            self.emit_global_var_decls_recursive(cx, child)?;
        }
        Ok(())
    }

    /// Declare every global variable and return the text (`docAllGlobals`).
    ///
    /// # Errors
    /// There is no global scope, or a declaration cannot be printed.
    pub fn doc_all_globals(&mut self, cx: &mut FuncOpContext<'_, '_, '_>) -> CoreResult<String> {
        let global = cx.env.db.global_scope().ok_or_else(|| CoreError::low("No global scope"))?;
        let _ = self.lang.emit.take_text();
        let doc = self.lang.emit.begin_document();
        let result = self.emit_global_var_decls_recursive(cx, global);
        self.lang.emit.tag_line();
        self.lang.emit.end_document(doc);
        self.finish_document(result)
    }

    /// Declare a single global symbol and return the text (`docSingleGlobal`).
    ///
    /// # Errors
    /// The declaration cannot be printed.
    pub fn doc_single_global(&mut self, cx: &mut FuncOpContext<'_, '_, '_>, sym: SymbolId) -> CoreResult<String> {
        let _ = self.lang.emit.take_text();
        let doc = self.lang.emit.begin_document();
        let result = self.emit_var_decl_statement(cx, sym);
        self.lang.emit.tag_line(); // Extra line
        self.lang.emit.end_document(doc);
        self.finish_document(result)
    }

    /// Flush a finished document and return its text, clearing the printer on an error.
    fn finish_document(&mut self, result: CoreResult<()>) -> CoreResult<String> {
        let flushed = self.lang.emit.flush();
        let text = self.lang.emit.take_text();
        if result.is_err() || flushed.is_err() {
            self.clear();
        }
        result?;
        flushed?;
        Ok(text)
    }
}
