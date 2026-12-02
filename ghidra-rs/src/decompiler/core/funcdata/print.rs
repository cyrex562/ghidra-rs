//! Debug printing of a function (`printRaw`, `printVarnodeTree`, `printLocalRange`).

use std::fmt::Write;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{BlockId, VarnodeId};
use crate::decompiler::core::typeop::TypeOpTable;

use super::{FuncEnv, FuncEnvMut, Funcdata};

fn werr(_: std::fmt::Error) -> CoreError {
    CoreError::low("Failed to write function description")
}

impl Funcdata {
    /// The short header of a block, `Block_<index>:<start>` (`FlowBlock::printShortHeader`).
    pub fn block_short_header(&self, env: &FuncEnv<'_, '_>, bl: BlockId) -> String {
        let mut s = format!("Block_{}", self.graph.blocks[bl].index());
        let start = self.graph.blocks.get_start(bl);
        if !start.is_invalid() {
            s.push(':');
            let _ = start.print_raw(env.arch.spaces(), &mut s);
        }
        s
    }

    /// Print the raw p-code op descriptions (`printRaw`): the basic blocks and their ops, or, if
    /// the blocks are not built yet, every op in address order.
    ///
    /// The ops are printed through their `TypeOp`, which needs the function and the architecture
    /// together, so this takes the mutable environment like the other `TypeOpContext` users.
    ///
    /// # Errors
    /// There are no operations, or an op cannot be printed.
    pub fn print_raw(&mut self, env: &mut FuncEnvMut<'_, '_>, ops: &TypeOpTable, w: &mut dyn Write) -> CoreResult<()> {
        let bblocks = self.graph.bblocks();
        let blocks: Vec<BlockId> = self.graph.blocks.components(bblocks).to_vec();
        if blocks.is_empty() {
            if self.graph.ir.obank.is_empty() {
                return Err(CoreError::low("No operations to print"));
            }
            w.write_str("Raw operations: \n").map_err(werr)?;
            let all: Vec<_> = self.graph.ir.obank.iter_all().collect();
            for op in all {
                let seq = self.graph.ir.obank[op].seq_num();
                seq.print(env.arch.spaces(), w).map_err(werr)?;
                w.write_str(":\t").map_err(werr)?;
                let cx = self.op_context(env);
                ops.of(&cx, op)?.print_raw(&cx, op, w)?;
                w.write_char('\n').map_err(werr)?;
            }
            return Ok(());
        }
        // BlockGraph::printRaw: the graph's own header (its index), then each block
        writeln!(w, "{}", self.graph.blocks[bblocks].index()).map_err(werr)?;
        let mut last: Option<BlockId> = None;
        for &bl in &blocks {
            if let Some(prev) = last {
                self.print_raw_implied_goto(&env.view(), prev, bl, w)?;
            }
            self.print_basic_block_raw(env, ops, bl, w)?;
            last = Some(bl);
        }
        Ok(())
    }

    fn print_basic_block_raw(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        ops: &TypeOpTable,
        bl: BlockId,
        w: &mut dyn Write,
    ) -> CoreResult<()> {
        let spaces = env.arch.spaces();
        let start = self.graph.blocks.get_start(bl);
        let stop = self.graph.blocks.get_stop(bl);
        write!(w, "Basic Block {}", self.graph.blocks[bl].index()).map_err(werr)?;
        if !start.is_invalid() && !stop.is_invalid() {
            w.write_char(' ').map_err(werr)?;
            start.print_raw(spaces, w).map_err(werr)?;
            w.write_char('-').map_err(werr)?;
            stop.print_raw(spaces, w).map_err(werr)?;
        }
        w.write_char('\n').map_err(werr)?;
        let list: Vec<_> = self.graph.blocks.iter_ops(bl, &self.graph.ir.obank).collect();
        for op in list {
            let seq = self.graph.ir.obank[op].seq_num();
            seq.print(env.arch.spaces(), w).map_err(werr)?;
            w.write_str(":\t").map_err(werr)?;
            let cx = self.op_context(env);
            ops.of(&cx, op)?.print_raw(&cx, op, w)?;
            w.write_char('\n').map_err(werr)?;
        }
        Ok(())
    }

    /// Print an implied `goto` after `bl` when it flows to a block other than the next
    /// (`BlockBasic::printRawImpliedGoto`).
    fn print_raw_implied_goto(
        &self,
        env: &FuncEnv<'_, '_>,
        bl: BlockId,
        next: BlockId,
        w: &mut dyn Write,
    ) -> CoreResult<()> {
        let b = &self.graph.blocks[bl];
        if b.size_out() != 1 {
            return Ok(());
        }
        let out = b.out_block(0);
        if out == next {
            return Ok(());
        }
        if let Some(last) = self.graph.blocks.op_list(bl).last() {
            if self.graph.ir.obank[last].is_branch() {
                return Ok(());
            }
        }
        let spaces = env.arch.spaces();
        self.graph.blocks.get_stop(bl).print_raw(spaces, w).map_err(werr)?;
        w.write_str(":   \t[ goto ").map_err(werr)?;
        w.write_str(&self.block_short_header(env, out)).map_err(werr)?;
        w.write_str(" ]\n").map_err(werr)?;
        Ok(())
    }

    /// Print a description of one varnode with its type and attributes (`Varnode::printInfo`).
    ///
    /// # Errors
    /// Writing fails.
    pub fn print_varnode_info(&self, env: &FuncEnv<'_, '_>, vn: VarnodeId, w: &mut dyn Write) -> CoreResult<()> {
        let v = &self.graph.ir.vbank[vn];
        let spaces = env.arch.spaces();
        w.write_str(&env.types.raw_string(v.ty(), spaces)).map_err(werr)?;
        w.write_str(" = ").map_err(werr)?;
        v.print_raw(spaces, env.arch.program(), w)?;
        for (set, label) in [
            (v.is_addr_tied(), " tied"),
            (v.is_mapped(), " mapped"),
            (v.is_persist(), " persistent"),
            (v.is_type_lock(), " tlock"),
            (v.is_name_lock(), " nlock"),
            (v.is_spacebase(), " base"),
            (v.is_unaffected(), " unaff"),
            (v.is_implied(), " implied"),
            (v.is_addr_force(), " addrforce"),
            (v.is_read_only(), " readonly"),
        ] {
            if set {
                w.write_str(label).map_err(werr)?;
            }
        }
        write!(w, " (consumed=0x{:x})", v.consume()).map_err(werr)?;
        write!(w, " (internal={vn:?})").map_err(werr)?;
        writeln!(w, " (create=0x{:x})", v.create_index()).map_err(werr)?;
        Ok(())
    }

    /// Print a description of every varnode, in definition order (`printVarnodeTree`).
    ///
    /// # Errors
    /// Writing fails.
    pub fn print_varnode_tree(&self, env: &FuncEnv<'_, '_>, w: &mut dyn Write) -> CoreResult<()> {
        for vn in self.graph.ir.vbank.iter_def() {
            self.print_varnode_info(env, vn, w)?;
        }
        Ok(())
    }

    /// Print the memory ranges of the local scope and its sub-scopes (`printLocalRange`).
    ///
    /// # Errors
    /// Writing fails.
    pub fn print_local_range(&self, env: &FuncEnv<'_, '_>, w: &mut dyn Write) -> CoreResult<()> {
        let Some(scope) = self.localmap else { return Ok(()) };
        let spaces = env.arch.spaces();
        env.db.scope(scope).range_tree().print_bounds(spaces, w).map_err(werr)?;
        for c in env.db.scope(scope).children() {
            env.db.scope(c).range_tree().print_bounds(spaces, w).map_err(werr)?;
        }
        Ok(())
    }
}
