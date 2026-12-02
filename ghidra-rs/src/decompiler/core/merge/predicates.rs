//! The merge tests that have nothing to do with covers (`mergeTestRequired`, `mergeTestAdjacent`,
//! `mergeTestSpeculative`, `mergeTestMust`, `mergeTestBasic` of `merge.cc`).

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, Funcdata};
use crate::decompiler::core::ir::high_variable::HighEnv;
use crate::decompiler::core::ir::{HighId, VarnodeId};

/// The read-only environment of the high-variable bank.
pub(crate) fn high_env<'e>(env: &FuncEnv<'e, '_>) -> HighEnv<'e> {
    HighEnv { db: env.db, types: env.types, spaces: env.arch.spaces() }
}

/// Required tests to merge high-level variables that are not cover related (`mergeTestRequired`).
///
/// This is designed to short circuit merge tests, when the properties of the two variables
/// preclude merging. For example, they cannot be merged if they are
///   - locked to different data-types,
///   - both mapped to different address ranges,
///   - one is a parameter and one is a global.
///
/// # Errors
/// A variable has no member, or two members map to different symbols.
pub fn merge_test_required(fd: &mut Funcdata, env: &FuncEnv<'_, '_>, high_out: HighId, high_in: HighId) -> CoreResult<bool> {
    if high_in == high_out {
        return Ok(true); // Already merged
    }
    let henv = high_env(env);
    let highs = &mut fd.highs;
    let vbank = &fd.graph.ir.vbank;

    if highs.is_type_lock(high_in, vbank, henv)? // If types are locked
        && highs.is_type_lock(high_out, vbank, henv)? // don't merge unless
        && highs.get_type(high_in, vbank, henv)? != highs.get_type(high_out, vbank, henv)?
    {
        return Ok(false); // both types are the same
    }

    if highs.is_addr_tied(high_out, vbank) {
        // Do not merge address tied input
        if highs.is_addr_tied(high_in, vbank) {
            let a = vbank[highs.tied_varnode(high_in, vbank)?].addr();
            let b = vbank[highs.tied_varnode(high_out, vbank)?].addr();
            if a != b {
                return Ok(false); // with an address tied output of different address
            }
        }
    }

    if highs.is_input(high_in, vbank) {
        // Input and persist must be different vars as persists inherently have their own input
        if highs.is_persist(high_out, vbank) {
            return Ok(false);
        }
        // If we don't prevent inputs and addrtieds from being merged. Inputs can get merged with
        // the internal parts of structures on the stack
        if highs.is_addr_tied(high_out, vbank) && !highs.is_addr_tied(high_in, vbank) {
            return Ok(false);
        }
    } else if highs.is_extra_out(high_in, vbank) {
        return Ok(false);
    }
    if highs.is_input(high_out, vbank) {
        if highs.is_persist(high_in, vbank) {
            return Ok(false);
        }
        if highs.is_addr_tied(high_in, vbank) && !highs.is_addr_tied(high_out, vbank) {
            return Ok(false);
        }
    } else if highs.is_extra_out(high_out, vbank) {
        return Ok(false);
    }

    if highs.is_proto_partial(high_in, vbank) {
        if highs.is_proto_partial(high_out, vbank)
            || highs.is_input(high_out, vbank)
            || highs.is_addr_tied(high_out, vbank)
            || highs.is_persist(high_out, vbank)
        {
            return Ok(false);
        }
    }
    if highs.is_proto_partial(high_out, vbank) {
        if highs.is_input(high_in, vbank) || highs.is_addr_tied(high_in, vbank) || highs.is_persist(high_in, vbank) {
            return Ok(false);
        }
    }
    if let (Some(piece_in), Some(piece_out)) = (highs[high_in].piece(), highs[high_out].piece()) {
        let group_in = highs.piece(piece_in).group();
        let group_out = highs.piece(piece_out).group();
        if group_in == group_out {
            return Ok(false);
        }
        // At least one of the pieces must represent its whole group
        if highs.piece(piece_in).size() != highs.group(group_in).size()
            && highs.piece(piece_out).size() != highs.group(group_out).size()
        {
            return Ok(false);
        }
    }

    let symbol_in = highs.symbol(high_in, vbank, henv)?;
    let symbol_out = highs.symbol(high_out, vbank, henv)?;
    if symbol_in.is_some() && symbol_out.is_some() {
        if symbol_in != symbol_out {
            return Ok(false); // Map to different symbols
        }
        if highs[high_in].symbol_offset() != highs[high_out].symbol_offset() {
            return Ok(false); // Map to different parts of same symbol
        }
    }
    Ok(true)
}

/// Adjacency tests for merging varnodes that are input or output to the same p-code op
/// (`mergeTestAdjacent`): every required test, and some more. No cover is tested.
///
/// # Errors
/// As [`merge_test_required`].
pub fn merge_test_adjacent(fd: &mut Funcdata, env: &FuncEnv<'_, '_>, high_out: HighId, high_in: HighId) -> CoreResult<bool> {
    if !merge_test_required(fd, env, high_out, high_in)? {
        return Ok(false);
    }
    let henv = high_env(env);
    let highs = &mut fd.highs;
    let vbank = &fd.graph.ir.vbank;

    if highs.is_name_lock(high_in, vbank) && highs.is_name_lock(high_out, vbank) {
        return Ok(false);
    }
    // Make sure variables have the same type
    if highs.get_type(high_out, vbank, henv)? != highs.get_type(high_in, vbank, henv)? {
        return Ok(false);
    }
    // We want to isolate the use of illegal inputs as much as possible. See we don't do any
    // speculative merges with them, UNLESS the illegal input is only used indirectly
    if highs.is_input(high_out, vbank) {
        let vn = &vbank[highs.input_varnode(high_out, vbank)?];
        if vn.is_illegal_input() && !vn.is_indirect_only() {
            return Ok(false);
        }
    }
    if highs.is_input(high_in, vbank) {
        let vn = &vbank[highs.input_varnode(high_in, vbank)?];
        if vn.is_illegal_input() && !vn.is_indirect_only() {
            return Ok(false);
        }
    }
    for h in [high_in, high_out] {
        if let Some(symbol) = highs.symbol(h, vbank, henv)? {
            if env.db.symbol(symbol).is_isolated() {
                return Ok(false);
            }
        }
    }
    // Currently don't allow speculative merging of variables that are in separate overlapping collections
    if highs[high_out].piece().is_some() && highs[high_in].piece().is_some() {
        return Ok(false);
    }
    Ok(true)
}

/// Speculative tests for merging variables that are not cover related (`mergeTestSpeculative`):
/// all the required and adjacency tests, and the tests only speculative merges need.
///
/// # Errors
/// As [`merge_test_required`].
pub fn merge_test_speculative(fd: &mut Funcdata, env: &FuncEnv<'_, '_>, high_out: HighId, high_in: HighId) -> CoreResult<bool> {
    if !merge_test_adjacent(fd, env, high_out, high_in)? {
        return Ok(false);
    }
    let highs = &mut fd.highs;
    let vbank = &fd.graph.ir.vbank;
    for h in [high_out, high_in] {
        // Don't merge anything with a global speculatively, or with an input, or with an addrtied
        if highs.is_persist(h, vbank) || highs.is_input(h, vbank) || highs.is_addr_tied(h, vbank) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Test that a varnode that *must* be merged can be (`mergeTestMust`).
///
/// # Errors
/// The varnode has no cover or is implied.
pub fn merge_test_must(fd: &Funcdata, vn: VarnodeId) -> CoreResult<()> {
    let v = &fd.graph.ir.vbank[vn];
    if v.has_cover() && !v.is_implied() {
        return Ok(());
    }
    Err(CoreError::low("Cannot force merge of range"))
}

/// Can the varnode ever be merged (`mergeTestBasic`)? Constants, annotations, implied and
/// spacebase varnodes (and the pieces of a concatenation not yet grouped) never merge.
pub fn merge_test_basic(fd: &Funcdata, vn: Option<VarnodeId>) -> bool {
    let Some(vn) = vn else { return false };
    let v = &fd.graph.ir.vbank[vn];
    if !v.has_cover() {
        return false;
    }
    if v.is_implied() {
        return false;
    }
    if v.is_proto_partial() {
        return false;
    }
    if v.is_spacebase() {
        return false;
    }
    true
}
