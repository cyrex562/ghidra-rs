//! Raw p-code operations (`pcoderaw.hh` / `pcoderaw.cc`).
//!
//! [`VarnodeData`] itself lives in [`super::address`] (the join records need it); its whole C++
//! behaviour (`getAddr`, `getSpaceFromConst`, `decode`, `decodeFromAttributes`, `contains`,
//! `isContiguous`, ordering) is ported there. This module holds the other half of
//! `pcoderaw.hh`: [`PcodeOpRaw`], the minimal description of one p-code operation.
//!
//! # Ownership
//!
//! The C++ class stores `VarnodeData *` pointers owned by the translation that produced them.
//! Here the op owns its varnodes by value ([`VarnodeData`] is `Copy`), so there are no
//! lifetimes to manage and `getOutput`/`getInput` return `Option<&VarnodeData>`/`&VarnodeData`.

use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::{Decoder, DecoderError};
use crate::program::model::pcode::ids::{ATTRIB_CODE, ATTRIB_NAME, ELEM_SPACEID, ELEM_VOID};

use super::address::{Address, SeqNum, VarnodeData};
use super::error::{CoreError, CoreResult};
use super::op_behavior::OpBehavior;
use super::space::SpaceId;
use super::space_manager::{AddrSpaceManager, RegisterLookup};

/// A low-level representation of a single p-code operation (`PcodeOpRaw`): a behavior (and so
/// an opcode), a sequence number, an optional output varnode and the input varnodes.
#[derive(Clone, Debug)]
pub struct PcodeOpRaw {
    behave: OpBehavior,
    seq: SeqNum,
    out: Option<VarnodeData>,
    inputs: Vec<VarnodeData>,
}

impl PcodeOpRaw {
    /// A new op with the given behavior, an invalid sequence number, no output and no inputs.
    pub fn new(behave: OpBehavior) -> PcodeOpRaw {
        PcodeOpRaw { behave, seq: SeqNum::invalid(), out: None, inputs: Vec::new() }
    }

    /// Set the behavior object that evaluates this op (`setBehavior`).
    pub fn set_behavior(&mut self, behave: OpBehavior) {
        self.behave = behave;
    }

    /// The behavior object, from which the op's evaluation can be determined
    /// (`getBehavior`).
    pub fn behavior(&self) -> &OpBehavior {
        &self.behave
    }

    /// The opcode of this op (`getOpcode`).
    pub fn opcode(&self) -> OpCode {
        self.behave.opcode()
    }

    /// Set the sequence number: the address of the machine instruction being translated and an
    /// order number within its translation (`setSeqNum`).
    pub fn set_seq_num(&mut self, a: Address, b: u32) {
        self.seq = SeqNum::new(a, b);
    }

    /// The sequence number (`getSeqNum`).
    pub fn seq_num(&self) -> &SeqNum {
        &self.seq
    }

    /// The address of the machine instruction this op is a translation of (`getAddr`).
    pub fn addr(&self) -> Address {
        self.seq.addr()
    }

    /// Set the output varnode, or `None` for an op without output (`setOutput`).
    pub fn set_output(&mut self, o: Option<VarnodeData>) {
        self.out = o;
    }

    /// The output varnode, or `None` if there is no output (`getOutput`).
    pub fn output(&self) -> Option<&VarnodeData> {
        self.out.as_ref()
    }

    /// Append an input varnode; the first call creates input 0 (`addInput`).
    pub fn add_input(&mut self, i: VarnodeData) {
        self.inputs.push(i);
    }

    /// Remove all input varnodes (`clearInputs`).
    pub fn clear_inputs(&mut self) {
        self.inputs.clear();
    }

    /// The number of input varnodes (`numInput`).
    pub fn num_input(&self) -> usize {
        self.inputs.len()
    }

    /// The `i`-th input varnode (`getInput`).
    ///
    /// # Panics
    /// If `i` is out of range, as the C++ index is unchecked.
    pub fn input(&self, i: usize) -> &VarnodeData {
        &self.inputs[i]
    }

    /// All input varnodes in order.
    pub fn inputs(&self) -> &[VarnodeData] {
        &self.inputs
    }

    /// Decode the raw opcode and input/output varnode data of a p-code op from an already open
    /// `<op>` element (`PcodeOpRaw::decode`), for a caller that knows the number of inputs.
    ///
    /// Returns the opcode, the output varnode (`None` for a `<void/>` output) and `isize`
    /// inputs. An input given as `<spaceid>` becomes a constant-space varnode whose offset is
    /// the index of the named space (see [`VarnodeData::space_from_const`]) and whose size is
    /// the size of a pointer, 8.
    ///
    /// The `code` attribute is read as an integer and validated as an opcode, which is what
    /// `Decoder::readOpcode` does.
    pub fn decode_raw(
        decoder: &dyn Decoder,
        isize: usize,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<(OpCode, Option<VarnodeData>, Vec<VarnodeData>)> {
        let code = decoder.read_signed_integer_with_id(ATTRIB_CODE)?;
        let opcode = usize::try_from(code)
            .ok()
            .and_then(OpCode::from_ordinal)
            .ok_or_else(|| CoreError::Decoder(DecoderError::Generic("Bad OpCode".to_string())))?;
        let sub_id = decoder.peek_element()?;
        let out = if sub_id == ELEM_VOID.id {
            let id = decoder.open_element()?;
            decoder.close_element(id)?;
            None
        } else {
            Some(VarnodeData::decode(decoder, mgr, regs)?)
        };
        let mut inputs = Vec::with_capacity(isize);
        for _ in 0..isize {
            let sub_id = decoder.peek_element()?;
            if sub_id == ELEM_SPACEID.id {
                let id = decoder.open_element()?;
                let spc = mgr.decode_space_ref_with_id(decoder, ATTRIB_NAME)?;
                inputs.push(VarnodeData::new(SpaceId::CONSTANT, spc.0 as u64, 8));
                decoder.close_element(id)?;
            } else {
                inputs.push(VarnodeData::decode(decoder, mgr, regs)?);
            }
        }
        Ok((opcode, out, inputs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::core::space::{space_flags, AddrSpace};
    use crate::program::model::pcode::ids::{ELEM_OP, ELEM_VARNODE};
    use crate::program::model::pcode::encoder::Encoder;
    use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};
    use crate::decompiler::core::space_manager::NoRegisters;

    const RAM: SpaceId = SpaceId(2);
    const REG: SpaceId = SpaceId(3);

    fn manager() -> AddrSpaceManager {
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::other()).unwrap();
        m.insert_space(AddrSpace::processor("ram", false, 4, 1, RAM, space_flags::HAS_PHYSICAL, 1, 1))
            .unwrap();
        m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, space_flags::HAS_PHYSICAL, 0, 0))
            .unwrap();
        m.set_default_code_space(RAM).unwrap();
        m
    }

    fn copy_behavior() -> OpBehavior {
        OpBehavior::for_opcode(OpCode::CpuiCopy, None).unwrap()
    }

    #[test]
    fn construction_and_accessors() {
        let mut op = PcodeOpRaw::new(copy_behavior());
        assert_eq!(op.opcode(), OpCode::CpuiCopy);
        assert!(op.behavior().is_unary());
        assert!(op.output().is_none());
        assert_eq!(op.num_input(), 0);
        assert!(op.seq_num().addr().is_invalid());

        op.set_seq_num(Address::new(RAM, 0x1000), 3);
        assert_eq!(op.addr(), Address::new(RAM, 0x1000));
        assert_eq!(op.seq_num().time(), 3);

        let out = VarnodeData::new(REG, 0, 4);
        let in0 = VarnodeData::new(RAM, 0x20, 4);
        let in1 = VarnodeData::new(SpaceId::CONSTANT, 5, 4);
        op.set_output(Some(out));
        op.add_input(in0);
        op.add_input(in1);
        assert_eq!(op.output(), Some(&out));
        assert_eq!(op.num_input(), 2);
        assert_eq!(*op.input(0), in0);
        assert_eq!(*op.input(1), in1);
        assert_eq!(op.inputs(), &[in0, in1]);

        op.clear_inputs();
        assert_eq!(op.num_input(), 0);
        op.set_output(None);
        assert!(op.output().is_none());

        op.set_behavior(OpBehavior::for_opcode(OpCode::CpuiIntAdd, None).unwrap());
        assert_eq!(op.opcode(), OpCode::CpuiIntAdd);
    }

    #[test]
    #[should_panic]
    fn input_out_of_range_panics() {
        let op = PcodeOpRaw::new(copy_behavior());
        let _ = op.input(0);
    }

    fn put_varnode(e: &mut PackedEncode<Vec<u8>>, m: &AddrSpaceManager, v: &VarnodeData) {
        e.open_element(ELEM_VARNODE).unwrap();
        m.encode_attributes(e, v.space, v.offset, Some(v.size as i32)).unwrap();
        e.close_element(ELEM_VARNODE).unwrap();
    }

    #[test]
    fn decode_raw_with_output_and_space_input() {
        let mut m = manager();
        let out = VarnodeData::new(REG, 8, 4);
        let in0 = VarnodeData::new(RAM, 0x40, 4);
        let mut enc = PackedEncode::new(Vec::<u8>::new());
        enc.open_element(ELEM_OP).unwrap();
        enc.write_opcode(ATTRIB_CODE, OpCode::CpuiLoad).unwrap();
        put_varnode(&mut enc, &m, &out);
        enc.open_element(ELEM_SPACEID).unwrap();
        enc.write_space_indexed(ATTRIB_NAME, RAM.0 as i32, "ram").unwrap();
        enc.close_element(ELEM_SPACEID).unwrap();
        put_varnode(&mut enc, &m, &in0);
        enc.close_element(ELEM_OP).unwrap();
        let dec = PackedDecode::new(m.marshal_factory(), enc.into_inner());
        let id = dec.open_element().unwrap();
        let (opc, o, ins) = PcodeOpRaw::decode_raw(&dec, 2, &mut m, &NoRegisters).unwrap();
        dec.close_element(id).unwrap();
        assert_eq!(opc, OpCode::CpuiLoad);
        assert_eq!(o, Some(out));
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0], VarnodeData::new(SpaceId::CONSTANT, RAM.0 as u64, 8));
        assert_eq!(ins[0].space_from_const(), RAM);
        assert_eq!(ins[1], in0);
    }

    #[test]
    fn decode_raw_void_output() {
        let mut m = manager();
        let target = VarnodeData::new(RAM, 0x1234, 1);
        let mut enc = PackedEncode::new(Vec::<u8>::new());
        enc.open_element(ELEM_OP).unwrap();
        enc.write_opcode(ATTRIB_CODE, OpCode::CpuiBranch).unwrap();
        enc.open_element(ELEM_VOID).unwrap();
        enc.close_element(ELEM_VOID).unwrap();
        put_varnode(&mut enc, &m, &target);
        enc.close_element(ELEM_OP).unwrap();
        let dec = PackedDecode::new(m.marshal_factory(), enc.into_inner());
        let id = dec.open_element().unwrap();
        let (opc, o, ins) = PcodeOpRaw::decode_raw(&dec, 1, &mut m, &NoRegisters).unwrap();
        dec.close_element(id).unwrap();
        assert_eq!(opc, OpCode::CpuiBranch);
        assert!(o.is_none());
        assert_eq!(ins, vec![target]);
    }

    #[test]
    fn decode_raw_rejects_bad_opcode() {
        let mut m = manager();
        let mut enc = PackedEncode::new(Vec::<u8>::new());
        enc.open_element(ELEM_OP).unwrap();
        enc.write_opcode_ordinal(ATTRIB_CODE, 9999).unwrap();
        enc.open_element(ELEM_VOID).unwrap();
        enc.close_element(ELEM_VOID).unwrap();
        enc.close_element(ELEM_OP).unwrap();
        let dec = PackedDecode::new(m.marshal_factory(), enc.into_inner());
        dec.open_element().unwrap();
        assert!(PcodeOpRaw::decode_raw(&dec, 0, &mut m, &NoRegisters).is_err());
    }
}
