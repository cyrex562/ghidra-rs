//! Test fixtures shared by the FID seeker, command and analyzer tests. Not a port of any Java
//! class.
//!
//! The program is over the toy sleigh language: function `a` is four `mov r1, imm` and a `ret`
//! (five code units) at `0x1000`, function `b` is five `mov`s and a `ret` (six code units) at
//! `0x100a`, and `a` calls `b`. The FID database starts empty, in one library.

use std::sync::Arc;

use crate::feature::fid::db::fid_db::FidDB;
use crate::feature::fid::db::fid_query_service::FidQueryService;
use crate::feature::fid::db::function_record::FunctionRecord;
use crate::feature::fid::db::library_record::LibraryRecord;
use crate::feature::fid::hash::test_support::{function_with_body, toy_address, toy_program_from};
use crate::feature::fid::hash::{FidHashQuad, FidHashQuadImpl, FidHasher, FunctionBodyFunctionExtentGenerator, MessageDigestFidHasher};
use crate::generic::hash::FNV1a64MessageDigestFactory;
use crate::program::database::function::function_store::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::lang::language_id::LanguageID;
use crate::program::model::symbol::{RefType, SourceType};

pub(crate) struct Fixture {
    pub program: Arc<ProgramDB>,
    pub db: Arc<FidDB>,
    pub query_service: FidQueryService,
    pub library: LibraryRecord,
    pub a: FunctionId,
    pub b: FunctionId,
    pub a_quad: FidHashQuadImpl,
    pub b_quad: FidHashQuadImpl,
    /// `a_quad` and `b_quad` with a specific hash that matches nothing: a library function with
    /// them scores its code units, with no specific bonus.
    pub a_plain: FidHashQuadImpl,
    pub b_plain: FidHashQuadImpl,
}

/// `mov r1, imm` `count` times, then `ret`.
fn movs(count: usize) -> Vec<u8> {
    let mut code = Vec::new();
    for i in 0..count {
        code.extend_from_slice(&[0x11, i as u8 + 1]);
    }
    code.extend_from_slice(&[0x31, 0x00]);
    code
}

pub(crate) fn hasher() -> MessageDigestFidHasher {
    MessageDigestFidHasher::new(
        Arc::new(FunctionBodyFunctionExtentGenerator),
        4,
        Arc::new(FNV1a64MessageDigestFactory),
        Vec::new(),
    )
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let mut code = movs(4);
        code.extend(movs(5));
        let program = toy_program_from(&code, &[0x1000, 0x100a]);
        let a = function_with_body(&program, 0x1000, &[(0x1000, 0x1009)]).id();
        let b = function_with_body(&program, 0x100a, &[(0x100a, 0x1015)]).id();
        program
            .get_reference_store()
            .write()
            .unwrap()
            .add_memory_reference(
                toy_address(&program, 0x1000),
                toy_address(&program, 0x100a),
                RefType::UnconditionalCall,
                SourceType::Analysis,
                0,
            )
            .unwrap();
        let quad_of = |id: FunctionId| {
            let record = program.get_function_store().read().unwrap().function(id).unwrap().clone();
            hasher().hash(&program, &record).unwrap().expect("a hash")
        };
        let (a_quad, b_quad) = (quad_of(a), quad_of(b));
        let plain = |q: &FidHashQuadImpl| FidHashQuadImpl::new(q.code_unit_size(), q.full_hash(), 0, q.specific_hash() ^ 1);
        let (a_plain, b_plain) = (plain(&a_quad), plain(&b_quad));
        let db = crate::feature::fid::db::fid_db::test_support::empty_fid_db(true);
        let library = db
            .create_new_library("lib", "1", "x", "12.2", &LanguageID::new("x86:LE:32:default").unwrap(), 1, 0, "", "")
            .expect("a library");
        let query_service = FidQueryService::with_databases(vec![Arc::clone(&db)]);
        Fixture { program, db, query_service, library, a, b, a_quad, b_quad, a_plain, b_plain }
    }

    /// A library function with the given hashes.
    pub(crate) fn add(&self, name: &str, quad: &dyn FidHashQuad) -> Arc<FunctionRecord> {
        self.add_in(&self.library, name, quad)
    }

    pub(crate) fn add_in(&self, library: &LibraryRecord, name: &str, quad: &dyn FidHashQuad) -> Arc<FunctionRecord> {
        self.db.create_new_function(library, quad, name, 0x4000, "/lib.obj", false).expect("a function")
    }

    /// Another library of the database.
    pub(crate) fn another_library(&self, family: &str) -> LibraryRecord {
        self.db
            .create_new_library(family, "1", "x", "12.2", &LanguageID::new("x86:LE:32:default").unwrap(), 1, 0, "", "")
            .expect("a library")
    }
}
