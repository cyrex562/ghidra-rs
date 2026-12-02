//! Splitting varnodes of the *join* space into their real components, so that join-space
//! addresses play no role in heritage (`heritage.cc`: `processJoins` and its helpers).

use crate::decompiler::core::address::VarnodeData;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space_manager::JoinRecord;
use crate::decompiler::opcodes::op_code::OpCode;

use super::Heritage;

impl Heritage {
    /// Perform one level of varnode splitting to match a join record (`splitJoinLevel`).
    ///
    /// Every varnode of `lastcombo` is split, in order, to get closer to the representation
    /// `joinrec` describes. `nextlev` receives the two pieces of each one (most significant first);
    /// a varnode that is not split at this level gets `None` as its second piece, to keep the
    /// two-to-one mapping.
    fn split_join_level(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        lastcombo: &[VarnodeId],
        nextlev: &mut Vec<Option<VarnodeId>>,
        joinrec: &JoinRecord,
    ) -> CoreResult<()> {
        let numpieces = joinrec.num_pieces();
        let mut recnum = 0usize;
        for &curvn in lastcombo {
            if recnum >= numpieces {
                return Err(CoreError::low("Join record has too few pieces"));
            }
            let cursize = fd.graph.ir.vbank[curvn].size();
            if cursize == joinrec.piece(recnum).size as i32 {
                nextlev.push(Some(curvn));
                nextlev.push(None);
                recnum += 1;
            } else {
                let mut sizeaccum = 0i32;
                let mut j = recnum;
                while j < numpieces {
                    sizeaccum += joinrec.piece(j).size as i32;
                    if sizeaccum == cursize {
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                let numinhalf = (j - recnum) / 2; // Will be at least 1
                sizeaccum = 0;
                for k in 0..numinhalf {
                    sizeaccum += joinrec.piece(recnum + k).size as i32;
                }
                let mosthalf = if numinhalf == 1 {
                    let p = joinrec.piece(recnum);
                    fd.new_varnode_at(env, sizeaccum, p.space, p.offset)?
                } else {
                    fd.new_unique(env, sizeaccum, None)?
                };
                let leasthalf = if j - recnum == 2 {
                    let vdata = joinrec.piece(recnum + 1);
                    fd.new_varnode_at(env, vdata.size as i32, vdata.space, vdata.offset)?
                } else {
                    fd.new_unique(env, cursize - sizeaccum, None)?
                };
                nextlev.push(Some(mosthalf));
                nextlev.push(Some(leasthalf));
                recnum = j;
            }
        }
        Ok(())
    }

    /// Is the data-type of the varnode a primitive whole, so the pieces get precision flags
    /// (`isTypeLock` -> `isPrimitiveWhole`)?
    fn is_primitive(fd: &Funcdata, env: &FuncEnvMut<'_, '_>, vn: VarnodeId) -> bool {
        let v = &fd.graph.ir.vbank[vn];
        if v.is_type_lock() {
            return env.types.is_primitive_whole(v.ty());
        }
        true
    }

    /// Construct the pieces for a *join-space* varnode that an op reads (`splitJoinRead`).
    ///
    /// Given the splitting specification and the free varnode, build a concatenation expression
    /// of `PIECE` ops that constructs the varnode from the specified pieces.
    fn split_join_read(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, joinrec: &JoinRecord) -> CoreResult<()> {
        // vn isFree, so loneDescend must be non-null
        let mut op: OpId = fd.graph.ir.vbank[vn]
            .lone_descend()
            .ok_or_else(|| CoreError::low("Free join varnode does not have one read"))?;
        let is_primitive = Self::is_primitive(fd, env, vn);

        let mut lastcombo: Vec<VarnodeId> = vec![vn];
        while lastcombo.len() < joinrec.num_pieces() {
            let mut nextlev: Vec<Option<VarnodeId>> = Vec::new();
            Self::split_join_level(fd, env, &lastcombo, &mut nextlev, joinrec)?;

            for (i, &curvn) in lastcombo.iter().enumerate() {
                let mosthalf = nextlev[2 * i];
                let Some(leasthalf) = nextlev[2 * i + 1] else {
                    continue; // Varnode didn't get split this level
                };
                let mosthalf = mosthalf.ok_or_else(|| CoreError::low("Split lost a piece"))?;
                let pc = fd.graph.ir.obank[op].addr();
                let concat = fd.new_op(2, pc);
                fd.op_set_opcode(concat, OpCode::CpuiPiece);
                fd.op_set_output(env, concat, curvn)?;
                fd.op_set_input(env, concat, mosthalf, 0)?;
                fd.op_set_input(env, concat, leasthalf, 1)?;
                fd.op_insert_before(concat, op)?;
                if is_primitive {
                    fd.graph.ir.vbank[mosthalf].set_precis_hi(); // Set precision flags to trigger "double precision" rules
                    fd.graph.ir.vbank[leasthalf].set_precis_lo();
                } else {
                    fd.op_mark_no_collapse(concat);
                }
                op = concat; // Keep -op- as the earliest op in the concatenation construction
            }

            lastcombo = nextlev.into_iter().flatten().collect();
        }
        Ok(())
    }

    /// Split a written *join-space* varnode into the specified pieces (`splitJoinWrite`): a series
    /// of expressions made of `SUBPIECE` ops constructs the pieces.
    fn split_join_write(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, joinrec: &JoinRecord) -> CoreResult<()> {
        let mut op = fd.graph.ir.vbank[vn].def(); // vn cannot be free, either it has def, or it is input
        let bb = fd.graph.blocks.components(fd.graph.bblocks())[0];
        let is_primitive = Self::is_primitive(fd, env, vn);
        let is_input = fd.graph.ir.vbank[vn].is_input();

        let mut lastcombo: Vec<VarnodeId> = vec![vn];
        while lastcombo.len() < joinrec.num_pieces() {
            let mut nextlev: Vec<Option<VarnodeId>> = Vec::new();
            Self::split_join_level(fd, env, &lastcombo, &mut nextlev, joinrec)?;
            for (i, &curvn) in lastcombo.iter().enumerate() {
                let mosthalf = nextlev[2 * i];
                let Some(leasthalf) = nextlev[2 * i + 1] else {
                    continue; // Varnode didn't get split this level
                };
                let mosthalf = mosthalf.ok_or_else(|| CoreError::low("Split lost a piece"))?;
                let pc = if is_input {
                    fd.graph.blocks.get_start(bb)
                } else {
                    fd.graph.ir.obank[op.ok_or_else(|| CoreError::low("Written varnode has no op"))?].addr()
                };
                let split = fd.new_op(2, pc);
                fd.op_set_opcode(split, OpCode::CpuiSubpiece);
                fd.op_set_output(env, split, mosthalf)?;
                fd.op_set_input(env, split, curvn, 0)?;
                let lsize = fd.graph.ir.vbank[leasthalf].size();
                let c = fd.new_constant(env, 4, lsize as u64)?;
                fd.op_set_input(env, split, c, 1)?;
                match op {
                    None => fd.op_insert_begin(split, bb)?,
                    Some(o) => fd.op_insert_after(split, o)?,
                }
                let last = split; // Keep -op- as the latest op in the split construction

                let pc = fd.graph.ir.obank[last].addr();
                let split = fd.new_op(2, pc);
                fd.op_set_opcode(split, OpCode::CpuiSubpiece);
                fd.op_set_output(env, split, leasthalf)?;
                fd.op_set_input(env, split, curvn, 0)?;
                let c = fd.new_constant(env, 4, 0)?;
                fd.op_set_input(env, split, c, 1)?;
                fd.op_insert_after(split, last)?;
                if is_primitive {
                    fd.graph.ir.vbank[mosthalf].set_precis_hi(); // Make sure we set the precision flags to trigger "double precision" rules
                    fd.graph.ir.vbank[leasthalf].set_precis_lo();
                }
                op = Some(split); // Keep -op- as the latest op in the split construction
            }

            lastcombo = nextlev.into_iter().flatten().collect();
        }
        Ok(())
    }

    /// Create the float truncation into a free lower precision *join-space* varnode
    /// (`floatExtensionRead`): the real full-precision varnode is created and the lower precision
    /// varnode is defined as a truncation (`FLOAT_FLOAT2FLOAT`) of it.
    fn float_extension_read(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, joinrec: &JoinRecord) -> CoreResult<()> {
        let op = fd.graph.ir.vbank[vn]
            .lone_descend()
            .ok_or_else(|| CoreError::low("Free join varnode does not have one read"))?;
        let pc = fd.graph.ir.obank[op].addr();
        let trunc = fd.new_op(1, pc);
        let vdata: &VarnodeData = joinrec.piece(0); // Float extensions have exactly 1 piece
        let bigvn = fd.new_varnode_at(env, vdata.size as i32, vdata.space, vdata.offset)?;
        fd.op_set_opcode(trunc, OpCode::CpuiFloatFloat2float);
        fd.op_set_output(env, trunc, vn)?;
        fd.op_set_input(env, trunc, bigvn, 0)?;
        fd.op_insert_before(trunc, op)
    }

    /// Create the float extension from a lower precision *join-space* varnode
    /// (`floatExtensionWrite`): the full precision varnode the record specifies is defined by an
    /// extension (`FLOAT_FLOAT2FLOAT`) of `vn`.
    fn float_extension_write(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, joinrec: &JoinRecord) -> CoreResult<()> {
        let op = fd.graph.ir.vbank[vn].def();
        let bb = fd.graph.blocks.components(fd.graph.bblocks())[0];
        let pc = if fd.graph.ir.vbank[vn].is_input() {
            fd.graph.blocks.get_start(bb)
        } else {
            fd.graph.ir.obank[op.ok_or_else(|| CoreError::low("Written varnode has no op"))?].addr()
        };
        let ext = fd.new_op(1, pc);
        let vdata = joinrec.piece(0); // Float extensions have exactly 1 piece
        fd.op_set_opcode(ext, OpCode::CpuiFloatFloat2float);
        fd.new_varnode_out(env, vdata.size as i32, &vdata.addr(), ext)?;
        fd.op_set_input(env, ext, vn, 0)?;
        match op {
            None => fd.op_insert_begin(ext, bb),
            Some(o) => fd.op_insert_after(ext, o),
        }
    }

    /// Split *join-space* varnodes up into their real components (`processJoins`): for any
    /// varnode in the join space the `JoinRecord` is looked up and the varnode split into the
    /// specified real components, so there are no free varnodes in the join space.
    pub(super) fn process_joins(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let Some(joinspace) = env.arch.spaces().join_space() else {
            return Ok(());
        };
        let ids: Vec<VarnodeId> = {
            let vb = &fd.graph.ir.vbank;
            vb.loc_iter(vb.begin_loc_space(joinspace), vb.end_loc_space(joinspace, env.arch.spaces())).collect()
        };
        for vn in ids {
            let Some(v) = fd.graph.ir.vbank.get(vn) else { continue };
            if v.space() != joinspace {
                break; // New varnodes may get inserted before enditer
            }
            let (offset, size, free) = (v.offset(), v.size(), v.is_free());
            let joinrec = env.arch.spaces().find_join(offset)?.clone();
            let piecespace = joinrec.piece(0).space;

            if joinrec.unified().size as i32 != size {
                return Err(CoreError::low("Joined varnode does not match size of record"));
            }
            if free {
                if joinrec.is_float_extension() {
                    Self::float_extension_read(fd, env, vn, &joinrec)?;
                } else {
                    Self::split_join_read(fd, env, vn, &joinrec)?;
                }
            }

            let delay = self.info(piecespace).map_or(0, |info| info.delay);
            if self.pass != delay {
                continue; // It is too soon to heritage this space
            }

            if joinrec.is_float_extension() {
                Self::float_extension_write(fd, env, vn, &joinrec)?;
            } else {
                Self::split_join_write(fd, env, vn, &joinrec)?; // Only do this once for a particular varnode
            }
        }
        Ok(())
    }
}
