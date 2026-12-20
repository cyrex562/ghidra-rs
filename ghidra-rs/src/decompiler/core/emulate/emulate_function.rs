//! `EmulateFunction` and `LoadTable` (`jumptable.hh` / `jumptable.cc`).
//!
//! `EmulateFunction` is the light-weight emulator the jump-table recovery uses to turn a switch
//! value into a target address. It sits here, with the emulators it derives from, rather than in
//! D24's `jumptable` module, so D24 only has to use it.
//!
//! # Shape
//!
//! * `EmulateFunction : EmulatePcodeOp` becomes a struct holding a [`PcodeOpCore`] that
//!   implements [`EmulatePcodeOp`] and [`Emulate`]; where C++ does not override a hook, the
//!   `Emulate` impl calls the provided `emulate_*` method (`EmulatePcodeOp::executeX()`).
//! * `Funcdata *fd` is the `graph` of the [`PcodeOpEnv`] (the emulator only reads the ops).
//! * `map<Varnode *,uintb> varnodeMap` is a `HashMap<VarnodeId, u64>`.
//! * `vector<LoadTable> *loadpoints` (a caller-owned vector, null to disable) is an owned
//!   `Option<Vec<LoadTable>>`: [`set_load_collect`](EmulateFunction::set_load_collect) turns
//!   collection on or off, [`load_points`](EmulateFunction::load_points) reads the records and
//!   [`num_load_points`](EmulateFunction::num_load_points) is the `loadpoints->size()` that
//!   `JumpBasic::buildAddresses` samples after each emulated value.
//! * `PathMeld` belongs to D24. [`EmulateFunction::emulate_path`] takes the melded op list as a
//!   slice of [`OpId`] in `PathMeld::getOp` order (`path[0]` is the final `BRANCHIND`, later
//!   entries come earlier in execution): `pathMeld.getOp(i)` is `path[i]`, `numOps()` is
//!   `path.len()`.
//! * `LoadTable`'s `encode`/`decode` (the `<loadtable>` element) are D24's.

use std::collections::HashMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::emulate::{Emulate, EmulateError, EmulateResult};
use super::emulate_util::{EmulatePcodeOp, PcodeOpCore, PcodeOpEnv};
use crate::decompiler::core::op_behavior::OpBehavior;

/// A description of where and how data was loaded from memory (`LoadTable`): the start of the
/// table, the size of an entry and the number of entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadTable {
    /// Starting address of the table.
    pub addr: Address,
    /// Size of a table entry.
    pub size: i32,
    /// Number of entries in the table.
    pub num: i32,
}

impl LoadTable {
    /// A single-entry table (`LoadTable(ad, sz)`).
    pub fn new(addr: Address, size: i32) -> LoadTable {
        LoadTable { addr, size, num: 1 }
    }

    /// A full table (`LoadTable(ad, sz, nm)`).
    pub fn with_num(addr: Address, size: i32, num: i32) -> LoadTable {
        LoadTable { addr, size, num }
    }

    /// Collapse a sequence of table descriptions into as few contiguous tables as possible
    /// (`collapseTable`). Entries need not be sorted; overlapping entries are absorbed.
    pub fn collapse_table(table: &mut Vec<LoadTable>, mgr: &AddrSpaceManager) {
        if table.is_empty() {
            return;
        }
        // Test if the table is already sorted and contiguous entries
        let mut issorted = true;
        let mut num = table[0].num;
        let size = table[0].size;
        let mut nextaddr = table[0].addr.add(mgr, size as i64);
        for t in &table[1..] {
            if t.addr == nextaddr && t.size == size {
                num += t.num;
                nextaddr = t.addr.add(mgr, t.size as i64);
            } else {
                issorted = false;
                break;
            }
        }
        if issorted {
            // Table is sorted and contiguous.
            table.truncate(1); // Truncate everything but the first entry
            table[0].num = num;
            return;
        }

        // `std::sort` by address: tables at one address tie (see `stl_sort`)
        crate::decompiler::core::stl_sort::stl_sort_vec_by(table, |a, b| a.addr < b.addr);

        let mut count = 1usize;
        let mut last = 0usize;
        nextaddr = table[0].addr.add(mgr, table[0].size as i64 * table[0].num as i64);
        for i in 1..table.len() {
            let cur = table[i];
            if cur.addr == nextaddr && cur.size == table[last].size {
                table[last].num += cur.num;
                nextaddr = cur.addr.add(mgr, cur.size as i64 * cur.num as i64);
            } else if nextaddr < cur.addr || cur.size != table[last].size {
                // Starting a new table
                last += 1;
                table[last] = cur;
                nextaddr = cur.addr.add(mgr, cur.size as i64 * cur.num as i64);
                count += 1;
            }
        }
        table.truncate(count);
    }
}

/// A light-weight emulator to calculate switch targets from switch variables
/// (`EmulateFunction`).
///
/// Memory state is kept per varnode, and dynamic `LOAD`s are resolved from the load image.
/// `BRANCH` and `CBRANCH` emulation fails: there can only be one execution path, although there
/// can be multiple data-flow paths.
pub struct EmulateFunction<'a> {
    core: PcodeOpCore<'a>,
    varnode_map: HashMap<VarnodeId, u64>,
    loadpoints: Option<Vec<LoadTable>>,
}

impl<'a> EmulateFunction<'a> {
    /// An emulator within a function (`EmulateFunction(f)`); `env.graph` is the function.
    pub fn new(env: PcodeOpEnv<'a>) -> EmulateFunction<'a> {
        EmulateFunction { core: PcodeOpCore::new(env), varnode_map: HashMap::new(), loadpoints: None }
    }

    /// Start (`true`, with an empty record list) or stop (`false`, discarding the list)
    /// collecting a [`LoadTable`] for every emulated `LOAD` (`setLoadCollect`).
    pub fn set_load_collect(&mut self, collect: bool) {
        self.loadpoints = collect.then(Vec::new);
    }

    /// The collected `LOAD` records so far (empty if not collecting).
    pub fn load_points(&self) -> &[LoadTable] {
        self.loadpoints.as_deref().unwrap_or(&[])
    }

    /// How many `LOAD` records have been collected (`loadpoints->size()`).
    pub fn num_load_points(&self) -> usize {
        self.loadpoints.as_ref().map_or(0, Vec::len)
    }

    /// Take the collected records, leaving collection on with an empty list.
    pub fn take_load_points(&mut self) -> Vec<LoadTable> {
        self.loadpoints.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// Execute from a given starting point and value to the common end-point of the path set
    /// (`emulatePath`): flow `val` through every op of `path` to produce the single output value.
    ///
    /// `path` is the op list of the `PathMeld` in `getOp` order (see the module docs); `startop`
    /// is the starting op within it and `startvn` the varnode holding `val`.
    ///
    /// # Errors
    /// The start is an unresolvable `MULTIEQUAL` or is not in `path`; an op cannot be emulated;
    /// or the load image lacks bytes an op needs ("Could not emulate address calculation at
    /// ...").
    pub fn emulate_path(
        &mut self,
        val: u64,
        path: &[OpId],
        startop: OpId,
        startvn: VarnodeId,
    ) -> EmulateResult<u64> {
        let graph = self.core.env().graph;
        let mut startvn = startvn;
        let mut i = path.iter().position(|&o| o == startop).unwrap_or(path.len());
        if graph.ir.obank[startop].code() == OpCode::CpuiMultiequal {
            // If we start on a MULTIEQUAL, is our startvn one of the branches?
            let n = graph.ir.obank[startop].num_input();
            let is_branch = (0..n).any(|j| graph.ir.obank[startop].input(j) == Some(startvn));
            if !is_branch || i == 0 {
                // If not, we can't continue
                return Err(EmulateError::low(
                    "Cannot start jumptable emulation with unresolved MULTIEQUAL",
                ));
            }
            // If the startvn was a branch of the MULTIEQUAL, emulate as if we just came from that
            // branch: the output of the MULTIEQUAL is the new startvn (as if a COPY from old
            // startvn), and the next instruction to execute is the one before it in the path.
            startvn = graph.ir.obank[startop]
                .output()
                .ok_or_else(|| EmulateError::low("MULTIEQUAL has no output"))?;
            i -= 1;
        }
        if i == path.len() {
            return Err(EmulateError::low("Bad jumptable emulation"));
        }
        if !graph.ir.vbank[startvn].is_constant() {
            self.set_varnode_value(startvn, val);
        }
        while i > 0 {
            let curop = path[i];
            i -= 1;
            self.set_current_op(curop);
            match self.execute_current_op() {
                Ok(()) => {}
                Err(EmulateError::DataUnavail(_)) => {
                    let addr = graph.ir.obank[curop].addr();
                    return Err(EmulateError::low(format!(
                        "Could not emulate address calculation at {}",
                        addr.display(self.core.env().mgr)
                    )));
                }
                Err(e) => return Err(e),
            }
        }
        let invn = graph.ir.obank[path[0]]
            .input(0)
            .ok_or_else(|| EmulateError::low("Path end has no input"))?;
        self.get_varnode_value(invn)
    }
}

impl<'a> EmulatePcodeOp<'a> for EmulateFunction<'a> {
    fn core(&self) -> &PcodeOpCore<'a> {
        &self.core
    }

    fn core_mut(&mut self) -> &mut PcodeOpCore<'a> {
        &mut self.core
    }

    fn set_varnode_value(&mut self, vn: VarnodeId, val: u64) {
        self.varnode_map.insert(vn, val);
    }

    fn get_varnode_value(&self, vn: VarnodeId) -> EmulateResult<u64> {
        // The value of a varnode in a syntax tree: we can't just use the memory location as,
        // within the tree, this is just part of the label
        let v = &self.core.env().graph.ir.vbank[vn];
        if v.is_constant() {
            return Ok(v.offset());
        }
        if let Some(&val) = self.varnode_map.get(&vn) {
            return Ok(val); // We have seen this varnode before
        }
        self.get_load_image_value(v.space(), v.offset(), v.size())
    }
}

impl Emulate for EmulateFunction<'_> {
    fn execute_unary(&mut self) -> EmulateResult<()> {
        self.emulate_unary()
    }

    fn execute_binary(&mut self) -> EmulateResult<()> {
        self.emulate_binary()
    }

    fn execute_load(&mut self) -> EmulateResult<()> {
        if self.loadpoints.is_some() {
            let (spc, off, sz) = self.load_target()?;
            if let Some(points) = self.loadpoints.as_mut() {
                points.push(LoadTable::new(Address::new(spc, off), sz));
            }
        }
        self.emulate_load()
    }

    fn execute_store(&mut self) -> EmulateResult<()> {
        self.emulate_store()
    }

    fn execute_branch(&mut self) -> EmulateResult<()> {
        Err(EmulateError::low("Branch encountered emulating jumptable calculation"))
    }

    fn execute_cbranch(&mut self) -> EmulateResult<bool> {
        self.emulate_cbranch()
    }

    fn execute_branchind(&mut self) -> EmulateResult<()> {
        Err(EmulateError::low("Indirect branch encountered emulating jumptable calculation"))
    }

    fn execute_call(&mut self) -> EmulateResult<()> {
        // Ignore calls, as presumably they have nothing to do with final address
        self.fallthru_op()
    }

    fn execute_callind(&mut self) -> EmulateResult<()> {
        // Ignore calls, as presumably they have nothing to do with final address
        self.fallthru_op()
    }

    fn execute_callother(&mut self) -> EmulateResult<()> {
        // Ignore callothers
        self.fallthru_op()
    }

    fn execute_multiequal(&mut self) -> EmulateResult<()> {
        self.emulate_multiequal()
    }

    fn execute_indirect(&mut self) -> EmulateResult<()> {
        self.emulate_indirect()
    }

    fn execute_segment_op(&mut self) -> EmulateResult<()> {
        self.emulate_segment_op()
    }

    fn execute_cpool_ref(&mut self) -> EmulateResult<()> {
        self.emulate_cpool_ref()
    }

    fn execute_new(&mut self) -> EmulateResult<()> {
        self.emulate_new()
    }

    fn fallthru_op(&mut self) -> EmulateResult<()> {
        // Keep track of lastOp for MULTIEQUAL; otherwise do nothing: the outer loop is
        // controlling execution flow
        let cur = self.core.current_op();
        self.core.set_last_op(cur);
        Ok(())
    }

    fn current_behavior(&self) -> Option<OpBehavior> {
        self.core.behavior().cloned()
    }

    fn halted(&self) -> bool {
        self.core.halted()
    }

    fn set_halt(&mut self, val: bool) {
        self.core.set_halted(val);
    }

    fn set_execute_address(&mut self, addr: &Address) -> EmulateResult<()> {
        let env = self.core.env();
        if !env.mgr.get_space(addr.space).is_some_and(AddrSpace::has_physical) {
            return Err(EmulateError::low("Bad execute address"));
        }
        let op = env
            .graph
            .ir
            .obank
            .target_at(*addr)
            .ok_or_else(|| EmulateError::low("Could not set execute address"))?;
        self.core.set_current_op(op);
        Ok(())
    }

    fn execute_address(&self) -> Address {
        self.core
            .current_op()
            .map_or_else(Address::default, |op| self.core.env().graph.ir.obank[op].addr())
    }
}
