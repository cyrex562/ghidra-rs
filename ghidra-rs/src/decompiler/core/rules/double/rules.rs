//! The four rules of `double.cc`: `RuleDoubleIn`, `RuleDoubleOut`, `RuleDoubleLoad` and
//! `RuleDoubleStore`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{op_from_iop_offset, Chain, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::subflow::split_datatype::is_arithmetic_op;
use crate::decompiler::opcodes::op_code::OpCode;

use super::split_varnode::SplitVarnode;
use super::{code, def_of, inp, is_float_op, outp, po, vn};

rule_struct!(
    /// Simplify a double precision operation, pushing down one level, starting from a marked
    /// double precision input (`RuleDoubleIn`).
    ///
    /// The rule starts by trying to find a pair of varnodes that are `SUBPIECE` from a whole, are
    /// marked as double precision, and are then used in some double precision operation. The
    /// various operation forms are overlaid on the data-flow until a matching one is found; the
    /// pieces of the operation are then transformed into a single logical operation on the whole.
    RuleDoubleIn,
    "doublein"
);

impl RuleDoubleIn {
    /// Should the given varnode of a `SUBPIECE` be marked as a double precision piece? If it
    /// looks like the most significant piece, another `SUBPIECE` looks like the least
    /// significant piece, and the whole is produced by an op that makes a logical whole, mark
    /// both and return 1 (`attemptMarking`).
    fn attempt_marking(d: &mut Funcdata, env: &FuncEnvMut<'_, '_>, v: VarnodeId, subpiece_op: OpId) -> CoreResult<i32> {
        let whole = inp(d, subpiece_op, 0)?;
        if vn(d, whole).is_type_lock() && !env.types.is_primitive_whole(vn(d, whole).ty()) {
            return Ok(0); // Don't mark for double precision if not a primitive type
        }
        let offset = vn(d, inp(d, subpiece_op, 1)?).offset() as i32;
        if offset != vn(d, v).size() {
            return Ok(0);
        }
        if offset * 2 != vn(d, whole).size() {
            return Ok(0); // Truncate exactly half
        }
        if vn(d, whole).is_input() {
            if !vn(d, whole).is_type_lock() {
                return Ok(0);
            }
        } else if let Some(wdef) = def_of(d, whole) {
            // Categorize opcodes as "producing a logical whole". It's hard to tell if a logical op
            // is really being used to act on the "logical whole"
            let opc = code(d, wdef);
            if !is_arithmetic_op(opc) && !is_float_op(opc) {
                return Ok(0);
            }
        } else {
            return Ok(0);
        }
        let mut vn_lo = None;
        for &op in vn(d, whole).descend() {
            if code(d, op) != OpCode::CpuiSubpiece {
                continue;
            }
            if vn(d, inp(d, op, 1)?).offset() != 0 {
                continue;
            }
            let o = outp(d, op)?;
            if vn(d, o).size() == vn(d, v).size() {
                vn_lo = Some(o);
                break;
            }
        }
        let Some(vn_lo) = vn_lo else { return Ok(0) };
        d.graph.ir.vbank[vn_lo].set_precis_lo();
        d.graph.ir.vbank[v].set_precis_hi();
        Ok(1)
    }
}

impl Rule for RuleDoubleIn {
    rule_base!();

    fn reset(&mut self, d: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        d.set_double_precis_recovery(true); // Mark that we are doing double precision recovery
        Ok(())
    }

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let outvn = outp(d, op)?;
        if !vn(d, outvn).is_precis_lo() {
            if vn(d, outvn).is_precis_hi() {
                return Ok(0);
            }
            return Self::attempt_marking(d, env, outvn, op);
        }
        if d.has_unreachable_blocks() {
            return Ok(0);
        }
        let splitvec = SplitVarnode::whole_list(d, &env.view(), inp(d, op, 0)?)?;
        for mut in_ in splitvec {
            let res = SplitVarnode::apply_rule_in(&mut in_, d, env)?;
            if res != 0 {
                return Ok(res);
            }
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify a double precision operation, pulling back one level, starting from the inputs
    /// to a `PIECE` operation (`RuleDoubleOut`).
    RuleDoubleOut,
    "doubleout"
);

impl RuleDoubleOut {
    /// Should the inputs to a `PIECE` be marked as double precision pieces? They are if the
    /// concatenation is used as a logical whole by other ops (`attemptMarking`).
    fn attempt_marking(d: &mut Funcdata, env: &FuncEnvMut<'_, '_>, vnhi: VarnodeId, vnlo: VarnodeId, piece_op: OpId) -> CoreResult<i32> {
        let whole = outp(d, piece_op)?;
        if vn(d, whole).is_type_lock() && !env.types.is_primitive_whole(vn(d, whole).ty()) {
            return Ok(0); // Don't mark for double precision if not a primitive type
        }
        if vn(d, vnhi).size() != vn(d, vnlo).size() {
            return Ok(0);
        }
        match (vn(d, vnhi).symbol_entry(), vn(d, vnlo).symbol_entry()) {
            (None, None) => {}
            (Some(eh), Some(el)) => {
                if env.db.entry(eh).symbol() != env.db.entry(el).symbol() {
                    return Ok(0); // Not from the same symbol
                }
            }
            _ => return Ok(0), // One has a symbol, one doesn't
        }
        // Categorize op as "reading a logical whole"
        let is_whole = vn(d, whole).descend().iter().any(|&o| {
            let opc = code(d, o);
            is_arithmetic_op(opc) || is_float_op(opc)
        });
        if !is_whole {
            return Ok(0);
        }
        d.graph.ir.vbank[vnhi].set_precis_hi();
        d.graph.ir.vbank[vnlo].set_precis_lo();
        Ok(1)
    }
}

impl Rule for RuleDoubleOut {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let vnhi = inp(d, op, 0)?;
        let vnlo = inp(d, op, 1)?;

        // Currently this only implements collapsing input varnodes read by CPUI_PIECE, so we put
        // the test for this particular case early
        if !vn(d, vnhi).is_input() || !vn(d, vnlo).is_input() {
            return Ok(0);
        }
        if !vn(d, vnhi).is_persist() || !vn(d, vnlo).is_persist() {
            return Ok(0);
        }
        if !vn(d, vnhi).is_precis_hi() || !vn(d, vnlo).is_precis_lo() {
            return Self::attempt_marking(d, env, vnhi, vnlo, op);
        }
        if d.has_unreachable_blocks() {
            return Ok(0);
        }
        if SplitVarnode::is_addr_tied_contiguous(d, &env.view(), vnlo, vnhi).is_none() {
            return Ok(0);
        }
        d.combine_input_varnodes(env, vnhi, vnlo)?;
        Ok(1)
    }
}

rule_struct!(
    /// Collapse contiguous loads: `x = CONCAT44(*(ptr+4),*ptr)  =>  x = *ptr` (`RuleDoubleLoad`).
    RuleDoubleLoad,
    "doubleload"
);

impl RuleDoubleLoad {
    /// Scan for conflicts between two `LOAD`s or `STORE`s that would prevent them from being
    /// combined (`noWriteConflict`).
    ///
    /// The ops must be in the same basic block. Each op that falls in between is examined to
    /// determine if it writes to the same address space, which indicates that combining isn't
    /// possible. If they can be combined the later of the two ops is returned. For `STORE`s,
    /// `indirects` collects the `INDIRECT`s caused by the `STORE`s themselves.
    pub fn no_write_conflict(
        d: &Funcdata,
        op1: OpId,
        op2: OpId,
        spc: SpaceId,
        mut indirects: Option<&mut Vec<OpId>>,
    ) -> CoreResult<Option<OpId>> {
        let bb = po(d, op1).parent();
        // Force the two ops to be in the same basic block
        if bb != po(d, op2).parent() {
            return Ok(None);
        }
        let (op1, op2) = if po(d, op2).order() < po(d, op1).order() { (op2, op1) } else { (op1, op2) };
        let obank = &d.graph.ir.obank;
        let mut startop = op1;
        if code(d, op1) == OpCode::CpuiStore {
            // Extend the range of ops to include any INDIRECTs associated with the initial STORE
            let mut tmp = obank.previous_op(startop);
            while let Some(t) = tmp {
                if code(d, t) != OpCode::CpuiIndirect {
                    break;
                }
                startop = t;
                tmp = obank.previous_op(t);
            }
        }
        let mut cur = Some(startop);
        while let Some(curop) = cur {
            if curop == op2 {
                break;
            }
            cur = obank.chain_next(curop, Chain::Basic);
            if curop == op1 {
                continue;
            }
            match code(d, curop) {
                OpCode::CpuiStore => {
                    if vn(d, inp(d, curop, 0)?).space_from_const() == spc {
                        return Ok(None); // Don't go any further trying to resolve alias
                    }
                }
                OpCode::CpuiIndirect => {
                    let affector = op_from_iop_offset(vn(d, inp(d, curop, 1)?).offset());
                    if affector == op1 || affector == op2 {
                        if let Some(list) = indirects.as_deref_mut() {
                            list.push(curop);
                        }
                    } else if vn(d, outp(d, curop)?).space() == spc {
                        return Ok(None);
                    }
                }
                OpCode::CpuiCall
                | OpCode::CpuiCallind
                | OpCode::CpuiCallother
                | OpCode::CpuiReturn
                | OpCode::CpuiBranch
                | OpCode::CpuiCbranch
                | OpCode::CpuiBranchind => return Ok(None),
                _ => {
                    if let Some(outvn) = po(d, curop).output() {
                        if vn(d, outvn).space() == spc {
                            return Ok(None);
                        }
                    }
                }
            }
        }
        Ok(Some(op2))
    }
}

impl Rule for RuleDoubleLoad {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let piece0 = inp(d, op, 0)?;
        let piece1 = inp(d, op, 1)?;
        let (Some(load1), Some(mut load0)) = (def_of(d, piece1), def_of(d, piece0)) else { return Ok(0) };
        if code(d, load1) != OpCode::CpuiLoad {
            return Ok(0);
        }
        let mut opc = code(d, load0);
        let mut offset = 0;
        if opc == OpCode::CpuiSubpiece {
            // Check for 2 LOADs but most significant part of most significant LOAD is discarded
            if vn(d, inp(d, load0, 1)?).offset() != 0 {
                return Ok(0);
            }
            let vn0 = inp(d, load0, 0)?;
            let Some(vn0def) = def_of(d, vn0) else { return Ok(0) };
            offset = vn(d, vn0).size() - vn(d, piece0).size();
            load0 = vn0def;
            opc = code(d, load0);
        }
        if opc != OpCode::CpuiLoad {
            return Ok(0);
        }
        let Some((loadlo, loadhi, spc)) = SplitVarnode::test_contiguous_pointers(d, env.arch.spaces(), load0, load1)? else {
            return Ok(0);
        };

        let size = vn(d, piece0).size() + vn(d, piece1).size();
        let Some(mut latest) = Self::no_write_conflict(d, loadlo, loadhi, spc, None)? else {
            return Ok(0); // There was a conflict
        };

        // Create new load op that combines the two smaller loads
        let newload = d.new_op(2, po(d, latest).addr());
        let vnout = d.new_unique_out(env, size, newload)?;
        let spcvn = d.new_varnode_space(env, spc)?;
        d.op_set_opcode(newload, OpCode::CpuiLoad);
        d.op_set_input(env, newload, spcvn, 0)?;
        let mut addrvn = inp(d, loadlo, 1)?;
        if env.arch.spaces().space(spc).is_big_endian() && offset != 0 {
            // If the most significant part of LOAD is discarded, we need to add discard amount to pointer
            let newadd = d.new_op(2, po(d, latest).addr());
            let addout = d.new_unique_out(env, vn(d, addrvn).size(), newadd)?;
            d.op_set_opcode(newadd, OpCode::CpuiIntAdd);
            d.op_set_input(env, newadd, addrvn, 0)?;
            let c = d.new_constant(env, vn(d, addrvn).size(), offset as u64)?;
            d.op_set_input(env, newadd, c, 1)?;
            d.op_insert_after(newadd, latest)?;
            addrvn = addout;
            latest = newadd;
        }
        d.op_set_input(env, newload, addrvn, 1)?;
        // We need to guarantee that -newload- reads -addrvn- after it has been defined. So insert it after the latest.
        d.op_insert_after(newload, latest)?;

        // Change the concatenation to a copy from the big load
        d.op_remove_input(&env.view(), op, 1);
        d.op_set_opcode(op, OpCode::CpuiCopy);
        d.op_set_input(env, op, vnout, 0)?;
        Ok(1)
    }
}

rule_struct!(
    /// Collapse contiguous stores: `*ptr = SUB(x,0); *(ptr + 4) = SUB(x,4)  =>  *ptr = x`
    /// (`RuleDoubleStore`).
    RuleDoubleStore,
    "doublestore"
);

impl RuleDoubleStore {
    /// Test whether the output varnodes of a list of `INDIRECT`s are used anywhere within the
    /// range of ops from `op1` to `op2`; `true` if none is (`testIndirectUse`).
    pub fn test_indirect_use(d: &Funcdata, op1: OpId, op2: OpId, indirects: &[OpId]) -> CoreResult<bool> {
        let (op1, op2) = if po(d, op2).order() < po(d, op1).order() { (op2, op1) } else { (op1, op2) };
        for &ind in indirects {
            let outvn = outp(d, ind)?;
            let mut usecount = 0;
            let mut usebyop2 = 0;
            for &op in vn(d, outvn).descend() {
                usecount += 1;
                if po(d, op).parent() != po(d, op1).parent() {
                    continue;
                }
                if po(d, op).order() < po(d, op1).order() || po(d, op).order() > po(d, op2).order() {
                    continue;
                }
                // Its likely that INDIRECTs from the first STORE feed INDIRECTs for the second STORE
                if code(d, op) == OpCode::CpuiIndirect && op2 == op_from_iop_offset(vn(d, inp(d, op, 1)?).offset()) {
                    usebyop2 += 1; // Note this pairing
                    continue;
                }
                return Ok(false);
            }
            // As an INDIRECT whose output varnode feeds into later INDIRECTs must be removed, we need the following test.
            // If some uses of the output feed into later INDIRECTs, but not ALL do, then return false
            if usebyop2 > 0 && usecount != usebyop2 {
                return Ok(false);
            }
            if usebyop2 > 1 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Reassign the `INDIRECT`s of the old `STORE`s being removed to `new_store`: each moves to
    /// sit near the new `STORE` and its affector operand points at it (`reassignIndirects`).
    pub fn reassign_indirects(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        new_store: OpId,
        indirects: &[OpId],
    ) -> CoreResult<()> {
        // Search for INDIRECT pairs. The earlier is deleted. The later gains the earlier's input.
        for &op in indirects {
            d.graph.ir.obank[op].set_mark();
            let v = inp(d, op, 0)?;
            let Some(earlyop) = def_of(d, v) else { continue };
            if po(d, earlyop).is_mark() {
                let early_in = inp(d, earlyop, 0)?;
                d.op_set_input(env, op, early_in, 0)?; // Grab the earlier op's input, replacing the use of its output
                d.op_destroy(&env.view(), earlyop)?;
            }
        }
        for &op in indirects {
            d.graph.ir.obank[op].clear_mark();
            if po(d, op).is_dead() {
                continue;
            }
            d.op_uninsert(op)?;
            d.op_insert_before(op, new_store)?; // Move the INDIRECT to the new STORE
            let iop = d.new_varnode_iop(env, new_store)?;
            d.op_set_input(env, op, iop, 1)?; // Assign the INDIRECT to the new STORE
        }
        Ok(())
    }
}

impl Rule for RuleDoubleStore {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiStore]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let vnlo = inp(d, op, 2)?;
        if !vn(d, vnlo).is_precis_lo() {
            return Ok(0);
        }
        let Some(subpiece_op_lo) = def_of(d, vnlo) else { return Ok(0) };
        if code(d, subpiece_op_lo) != OpCode::CpuiSubpiece {
            return Ok(0);
        }
        if vn(d, inp(d, subpiece_op_lo, 1)?).offset() != 0 {
            return Ok(0);
        }
        let whole = inp(d, subpiece_op_lo, 0)?;
        if vn(d, whole).is_free() {
            return Ok(0);
        }
        let hi_readers: Vec<OpId> = vn(d, whole).descend().to_vec();
        for subpiece_op_hi in hi_readers {
            if code(d, subpiece_op_hi) != OpCode::CpuiSubpiece || subpiece_op_hi == subpiece_op_lo {
                continue;
            }
            let offset = vn(d, inp(d, subpiece_op_hi, 1)?).offset() as i32;
            if offset != vn(d, vnlo).size() {
                continue;
            }
            let vnhi = outp(d, subpiece_op_hi)?;
            if !vn(d, vnhi).is_precis_hi() {
                continue;
            }
            if vn(d, vnhi).size() != vn(d, whole).size() - offset {
                continue;
            }
            let stores: Vec<OpId> = vn(d, vnhi).descend().to_vec();
            for store_op2 in stores {
                if code(d, store_op2) != OpCode::CpuiStore {
                    continue;
                }
                if inp(d, store_op2, 2)? != vnhi {
                    continue;
                }
                let Some((storelo, storehi, spc)) = SplitVarnode::test_contiguous_pointers(d, env.arch.spaces(), store_op2, op)? else {
                    continue;
                };
                let mut indirects = Vec::new();
                let Some(latest) = RuleDoubleLoad::no_write_conflict(d, storelo, storehi, spc, Some(&mut indirects))? else {
                    continue; // There was a conflict
                };
                if !Self::test_indirect_use(d, storelo, storehi, &indirects)? {
                    continue;
                }
                // Create new STORE op that combines the two smaller STOREs
                let newstore = d.new_op(3, po(d, latest).addr());
                let spcvn = d.new_varnode_space(env, spc)?;
                d.op_set_opcode(newstore, OpCode::CpuiStore);
                d.op_set_input(env, newstore, spcvn, 0)?;
                let mut addrvn = inp(d, storelo, 1)?;
                if vn(d, addrvn).is_constant() {
                    let (s, o) = (vn(d, addrvn).size(), vn(d, addrvn).offset());
                    addrvn = d.new_constant(env, s, o)?;
                }
                d.op_set_input(env, newstore, addrvn, 1)?;
                d.op_set_input(env, newstore, whole, 2)?;
                // We need to guarantee that -newstore- reads -addrvn- after it has been defined. So insert it after the latest.
                d.op_insert_after(newstore, latest)?;
                d.op_destroy(&env.view(), op)?; // Get rid of the original STOREs
                d.op_destroy(&env.view(), store_op2)?;
                Self::reassign_indirects(d, env, newstore, &indirects)?;
                return Ok(1);
            }
        }
        Ok(0)
    }
}
