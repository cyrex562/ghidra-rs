//! The world one `decompile` of a data test runs in: what the harnesses of the decompiler tests build
//! for every function, with the test's setup script applied.
//!
//! The C++ test harness runs the script once over one architecture, so what an earlier command made is
//! visible to a later `decompile`. The tests here decompile each `decompile` command in a world of its
//! own, built by running the commands in front of it: the effect on the function being decompiled is the
//! same, and one function cannot leave symbols behind for the next.

use crate::decompiler::core::arch::{Architecture, XmlTestProgram};
use crate::decompiler::core::database::{Database, ScopeId};
use crate::decompiler::core::fspec::tests::factory_with_data_organization;
use crate::decompiler::core::fspec::ProtoEnvMut;
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::types::TypeFactory;

use super::script::{DecompilePoint, ScriptSetup};

/// The architecture, data-types and symbol table of one `decompile`, after the script's commands.
pub(crate) struct ScriptWorld<'a> {
    /// The architecture, with the script's options.
    pub arch: Architecture<'a>,
    /// The data-types, with those the script declared.
    pub types: TypeFactory,
    /// The symbol table.
    pub db: Database,
    /// The global scope.
    pub glb: ScopeId,
    /// What the commands left.
    pub setup: ScriptSetup,
}

impl<'a> ScriptWorld<'a> {
    /// Build the world of the `decompile` at `point` of the script `commands`.
    ///
    /// # Errors
    /// The architecture cannot be built, or a command fails.
    pub fn build(program: &'a XmlTestProgram, commands: &[String], point: &DecompilePoint) -> Result<Self, String> {
        let mut arch = Architecture::from_program(program).map_err(|e| e.to_string())?;
        let mut types = factory_with_data_organization(&arch, program);
        // namespaces ("a::b::name") make scopes named by a hash of their names, as the C++ `Database` does
        let mut db = Database::new(true);
        let glb = db
            .attach_scope(crate::decompiler::core::database::Scope::new_internal(0, ""), None)
            .map_err(|e| e.to_string())?;
        arch.fill_in_read_only_from_loader(&mut db); // the image's read-only chunks, as `Architecture::init` marks them
        // the compiler specification's `<global>` ranges belong to the global scope
        // (`Architecture::addToGlobalScope`), so a global with no symbol of its own is still
        // `persist` and `mapped` (`Scope::queryProperties`)
        for r in arch.global_ranges().iter() {
            db.add_range(glb, r.space, r.first, r.last);
        }
        let setup = ScriptSetup::run(program, &mut arch, &mut types, &mut db, glb, &commands[..point.commands_before])
            .map_err(|e| format!("script: {e}"))?;
        Ok(ScriptWorld { arch, types, db, glb, setup })
    }

    /// The function the `decompile` works on, with the script's commands replayed on it.
    ///
    /// # Errors
    /// A recorded command cannot be applied.
    pub fn create_function(&mut self) -> Result<Funcdata, String> {
        let mut env = ProtoEnvMut::new(&mut self.arch, &mut self.db, &mut self.types);
        self.setup.create_function(&mut env).map_err(|e| format!("script: {e}"))
    }
}
