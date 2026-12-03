//! Printing and marshalling of block trees (`block.cc`: `printHeader`, `printTree`,
//! `printShortHeader`, `encode`/`decode` of `FlowBlock` and its kinds, `BlockMap`).
//!
//! A block is written as a `<block index=...>` element holding the kind-specific body (for a
//! graph: one `<bhead index= type=>` per component, then each component as a `<block>`; for a
//! basic block: its address ranges), then one `<edge end= rev=>` per *incoming* edge. The edge
//! labels are not saved. Reading a tree needs the [`BlockMap`] of the level (the components sorted
//! by index) to turn the `end` indexes back into blocks.
//!
//! # Decoding is as narrow as in C++
//!
//! `BlockMap::resolveBlock` builds only plain, copy and graph blocks and `nameToType` knows only
//! `"graph"` and `"copy"`, so every other name (including every structured kind and `"basic"`)
//! decodes to a plain block, and any body such a block was written with is skipped. A decoded copy
//! block refers to itself where C++ has a null `copy`.

use std::fmt::Write;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_ALTINDEX, ATTRIB_DEPTH, ATTRIB_END, ATTRIB_INDEX, ATTRIB_OPCODE, ATTRIB_REV,
    ATTRIB_TYPE, ELEM_BHEAD, ELEM_BLOCK, ELEM_EDGE, ELEM_TARGET,
};

use super::block_arena::BlockArena;
use super::flow_block::{BlockEdge, BlockKind, BlockType};
use super::ids::BlockId;

fn werr(_: std::fmt::Error) -> CoreError {
    CoreError::low("Failed to write block description")
}

fn show(spaces: &AddrSpaceManager, a: &Address) -> String {
    let mut s = String::new();
    let _ = a.print_raw(spaces, &mut s);
    s
}

impl BlockArena {
    /// A short unique identifier for the block, `Block_<index>[:<start>]`
    /// (`FlowBlock::printShortHeader`).
    pub fn short_header(&self, this: BlockId, spaces: &AddrSpaceManager) -> String {
        let mut s = format!("Block_{}", self[this].index());
        let start = self.get_start(this);
        if !start.is_invalid() {
            s.push(':');
            s.push_str(&show(spaces, &start));
        }
        s
    }

    /// Print a simple description of the block (`printHeader`): the kind, then the index and, if
    /// there is one, the address range.
    ///
    /// # Errors
    /// The writer fails.
    pub fn print_header(&self, this: BlockId, spaces: &AddrSpaceManager, out: &mut dyn Write) -> CoreResult<()> {
        let b = &self[this];
        let prefix = match &b.kind {
            BlockKind::Plain | BlockKind::Graph(_) => "".to_string(),
            BlockKind::Basic(_) => "Basic Block ".to_string(),
            BlockKind::Copy(_) => "Basic(copy) block ".to_string(),
            BlockKind::Goto { .. } => "Plain goto block ".to_string(),
            BlockKind::MultiGoto { .. } => "Multi goto block ".to_string(),
            BlockKind::List(_) => "List block ".to_string(),
            BlockKind::Condition { data, .. } => {
                let sym = if data.opc == OpCode::CpuiBoolAnd { "&&" } else { "||" };
                format!("Condition block({sym}) ")
            }
            BlockKind::If { list, .. } => match list.len() {
                1 => "If goto block ".to_string(),
                3 => "If/else block ".to_string(),
                _ => "If block ".to_string(),
            },
            BlockKind::IfNoExit(_) => "If (no exit) block ".to_string(),
            BlockKind::WhileDo { .. } => {
                if self.has_overflow_syntax(this) {
                    "Whiledo block (overflow) ".to_string()
                } else {
                    "Whiledo block ".to_string()
                }
            }
            BlockKind::DoWhile(_) => "Dowhile block ".to_string(),
            BlockKind::InfLoop(_) => "Infinite loop block ".to_string(),
            BlockKind::Switch { .. } => "Switch block ".to_string(),
        };
        out.write_str(&prefix).map_err(werr)?;
        write!(out, "{}", b.index()).map_err(werr)?;
        let (start, stop) = (self.get_start(this), self.get_stop(this));
        if !start.is_invalid() && !stop.is_invalid() {
            write!(out, " {}-{}", show(spaces, &start), show(spaces, &stop)).map_err(werr)?;
        }
        Ok(())
    }

    /// Print the hierarchical structure of the block, one block per line, indented by `level`
    /// (`printTree`). A copy block prints as the block it mirrors.
    ///
    /// # Errors
    /// The writer fails.
    pub fn print_tree(&self, this: BlockId, level: usize, spaces: &AddrSpaceManager, out: &mut dyn Write) -> CoreResult<()> {
        if let BlockKind::Copy(c) = &self[this].kind {
            return self.print_tree(*c, level, spaces, out);
        }
        for _ in 0..level {
            out.write_str("  ").map_err(werr)?;
        }
        self.print_header(this, spaces, out)?;
        out.write_char('\n').map_err(werr)?;
        for &c in self.components(this) {
            self.print_tree(c, level + 1, spaces, out)?;
        }
        Ok(())
    }

    // =========================================================================================
    // Encoding
    // =========================================================================================

    /// Encode the block and everything below it as a `<block>` element (`FlowBlock::encode`).
    ///
    /// # Errors
    /// The encoder fails.
    pub fn encode(&self, this: BlockId, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> CoreResult<()> {
        encoder.open_element(ELEM_BLOCK)?;
        // header
        encoder.write_signed_integer(ATTRIB_INDEX, i64::from(self[this].index()))?;
        match &self[this].kind {
            BlockKind::Copy(c) => {
                // BlockCopy::encodeHeader
                encoder.write_signed_integer(ATTRIB_ALTINDEX, i64::from(self[*c].index()))?;
            }
            BlockKind::Condition { data, .. } => {
                // BlockCondition::encodeHeader
                encoder.write_string(ATTRIB_OPCODE, data.opc.name().unwrap_or(""))?;
            }
            _ => {}
        }
        self.encode_body(this, encoder, spaces)?;
        // edges
        for e in self[this].in_edges() {
            // We are not saving label currently
            encoder.open_element(ELEM_EDGE)?;
            encoder.write_signed_integer(ATTRIB_END, i64::from(self[e.point].index()))?; // Other end of edge
            encoder.write_signed_integer(ATTRIB_REV, e.reverse_index as i64)?; // Position within other block's list
            encoder.close_element(ELEM_EDGE)?;
        }
        encoder.close_element(ELEM_BLOCK)?;
        Ok(())
    }

    fn encode_body(&self, this: BlockId, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> CoreResult<()> {
        if let BlockKind::Basic(b) = &self[this].kind {
            return b.cover().encode(encoder, spaces);
        }
        let Some(list) = self[this].components() else {
            return Ok(()); // plain and copy blocks have no body
        };
        // BlockGraph::encodeBody
        for &bl in list {
            encoder.open_element(ELEM_BHEAD)?;
            encoder.write_signed_integer(ATTRIB_INDEX, i64::from(self[bl].index()))?;
            let bt = self[bl].block_type();
            let nm = if bt == BlockType::If {
                match self.components(bl).len() {
                    1 => "ifgoto",
                    2 => "properif",
                    _ => "ifelse",
                }
            } else {
                bt.name()
            };
            encoder.write_string(ATTRIB_TYPE, nm)?;
            encoder.close_element(ELEM_BHEAD)?;
        }
        for &bl in list {
            self.encode(bl, encoder, spaces)?;
        }
        // The extra elements of the kinds with unstructured edges
        match &self[this].kind {
            BlockKind::Goto { data, .. } => {
                self.encode_target(data.target, Some(data.gototype), encoder)?;
            }
            BlockKind::MultiGoto { data, .. } => {
                for &t in &data.gotoedges {
                    self.encode_target(t, None, encoder)?;
                }
            }
            BlockKind::If { list, data } if list.len() == 1 => {
                // If this is an if GOTO block
                if let Some(t) = data.gototarget {
                    self.encode_target(t, Some(data.gototype), encoder)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Write a `<target>` element naming the front leaf of `target`, its depth below `target`,
    /// and (for a goto) the branch type.
    fn encode_target(&self, target: BlockId, gototype: Option<u32>, encoder: &mut dyn Encoder) -> CoreResult<()> {
        let leaf = self.get_front_leaf(target).ok_or_else(|| CoreError::low("Goto target has no leaf block"))?;
        let depth = self.calc_depth(target, leaf);
        encoder.open_element(ELEM_TARGET)?;
        encoder.write_signed_integer(ATTRIB_INDEX, i64::from(self[leaf].index()))?;
        encoder.write_signed_integer(ATTRIB_DEPTH, i64::from(depth))?;
        if let Some(t) = gototype {
            encoder.write_unsigned_integer(ATTRIB_TYPE, u64::from(t))?;
        }
        encoder.close_element(ELEM_TARGET)?;
        Ok(())
    }

    // =========================================================================================
    // Decoding
    // =========================================================================================

    /// Restore the block graph `g` from a `<block>` element, building its components
    /// (`BlockGraph::decode`). The edges of `g` itself cannot be restored (there is no sibling
    /// level to resolve them against), so the element should carry none.
    ///
    /// # Errors
    /// The stream is malformed, or an edge names a block that is not there.
    pub fn decode<D: Decoder + ?Sized>(&mut self, g: BlockId, decoder: &D) -> CoreResult<()> {
        self.decode_block(g, decoder, &[])
    }

    fn decode_block<D: Decoder + ?Sized>(&mut self, this: BlockId, decoder: &D, resolver: &[BlockId]) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_BLOCK)?;
        self[this].index = decoder.read_signed_integer_with_id(ATTRIB_INDEX)? as i32; // decodeHeader
        if self[this].components().is_some() {
            self.decode_graph_body(this, decoder)?;
        }
        loop {
            // decodeEdges
            if decoder.peek_element()? != ELEM_EDGE.id {
                break;
            }
            self.decode_next_in_edge(this, decoder, resolver)?;
        }
        if matches!(self[this].kind, BlockKind::Plain | BlockKind::Copy(_)) {
            decoder.close_element_skipping(elem)?; // A body we do not understand is skipped
        } else {
            decoder.close_element(elem)?;
        }
        Ok(())
    }

    /// `BlockGraph::decodeBody`: the `<bhead>` list, then the components in that order.
    fn decode_graph_body<D: Decoder + ?Sized>(&mut self, this: BlockId, decoder: &D) -> CoreResult<()> {
        let mut tmplist: Vec<BlockId> = Vec::new();
        loop {
            if decoder.peek_element()? != ELEM_BHEAD.id {
                break;
            }
            let sub = decoder.open_element()?;
            let newindex = decoder.read_signed_integer_with_id(ATTRIB_INDEX)? as i32;
            let name = decoder.read_string_with_id(ATTRIB_TYPE)?;
            let kind = match BlockType::from_name(&name) {
                BlockType::Graph => BlockKind::Graph(Vec::new()),
                BlockType::Copy => BlockKind::Copy(BlockId::default()),
                _ => BlockKind::Plain,
            };
            let bl = self.alloc(kind);
            if matches!(self[bl].kind, BlockKind::Copy(_)) {
                self[bl].kind = BlockKind::Copy(bl); // C++ has a null copy here
            }
            self[bl].index = newindex; // Need to set index here for sort
            tmplist.push(bl);
            decoder.close_element(sub)?;
        }
        let mut sortlist = tmplist.clone();
        sortlist.sort_by_key(|&b| self[b].index);
        for bl in tmplist {
            self.decode_block(bl, decoder, &sortlist)?;
            self.add_block(this, bl)?;
        }
        Ok(())
    }

    /// `FlowBlock::decodeNextInEdge`: read one `<edge>` as an incoming edge of `this`, and fill in
    /// the matching outgoing edge of the block at its other end.
    fn decode_next_in_edge<D: Decoder + ?Sized>(&mut self, this: BlockId, decoder: &D, resolver: &[BlockId]) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_EDGE)?;
        let end_index = decoder.read_signed_integer_with_id(ATTRIB_END)? as i32;
        let point = resolver
            .binary_search_by_key(&end_index, |&b| self[b].index)
            .map(|i| resolver[i])
            .map_err(|_| CoreError::low("Bad serialized edge in block graph"))?;
        let rev = decoder.read_signed_integer_with_id(ATTRIB_REV)? as usize;
        decoder.close_element(elem)?;
        self[this].intothis.push(BlockEdge { label: 0, point, reverse_index: rev });
        let slot = self[this].intothis.len() - 1;
        let placeholder = BlockEdge { label: 0, point: this, reverse_index: 0 };
        while self[point].outofthis.len() <= rev {
            self[point].outofthis.push(placeholder);
        }
        self[point].outofthis[rev] = BlockEdge { label: 0, point: this, reverse_index: slot };
        Ok(())
    }
}
