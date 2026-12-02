//! Commands that override the decompiler's default behaviour for one function (`override.hh` /
//! `override.cc`).
//!
//! An [`Override`] collects commands about a single function: sub-functions (how they are called
//! and where they call to), jump-tables, dead-code elimination and the interpretation of branch
//! instructions. The commands live apart from the data-flow, control-flow and symbols, so they
//! survive a decompilation restart; an analysis that finds a problem too late adds one and
//! requests the restart. The `insert_*` methods take new commands, the queries and iterators give
//! them back for the function to apply.
//!
//! The prototype overrides (`protoover`) hold a [`FuncProto`] per call point; the `apply*`
//! methods that call into `Funcdata` are `Funcdata` methods (task D13) that read the queries here.
//! The module is `overrides` because `override` is a Rust keyword.

use std::collections::BTreeMap;
use std::fmt;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::FuncProto;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_DELAY, ATTRIB_SPACE, ATTRIB_TYPE, ELEM_DEADCODEDELAY, ELEM_FLOW, ELEM_FORCEGOTO,
    ELEM_INDIRECTOVERRIDE, ELEM_MULTISTAGEJUMP, ELEM_OVERRIDE, ELEM_PROTOOVERRIDE,
};

/// How a branch instruction is reinterpreted (`Override::NONE`..`RETURN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum FlowOverride {
    /// No override.
    None = 0,
    /// Replace the primary `CALL` or `RETURN` with a suitable `BRANCH`.
    Branch = 1,
    /// Replace the primary `BRANCH` or `RETURN` with a suitable `CALL`.
    Call = 2,
    /// Replace the primary `BRANCH` or `RETURN` with a suitable `CALL`/`RETURN`.
    CallReturn = 3,
    /// Replace the primary `BRANCH` or `CALL` with a suitable `RETURN`.
    Return = 4,
}

impl FlowOverride {
    /// The name of an override type (`typeToString`): `branch`, `call`, `callreturn`, `return`, or
    /// `none`.
    pub fn to_str(self) -> &'static str {
        match self {
            FlowOverride::Branch => "branch",
            FlowOverride::Call => "call",
            FlowOverride::CallReturn => "callreturn",
            FlowOverride::Return => "return",
            FlowOverride::None => "none",
        }
    }

    /// The override type named by a string (`stringToType`); an unknown name is `None`.
    pub fn from_name(nm: &str) -> FlowOverride {
        match nm {
            "branch" => FlowOverride::Branch,
            "call" => FlowOverride::Call,
            "callreturn" => FlowOverride::CallReturn,
            "return" => FlowOverride::Return,
            _ => FlowOverride::None,
        }
    }
}

/// A container of commands that override the decompiler's default behaviour for a function
/// (`Override`).
#[derive(Clone, Debug, Default)]
pub struct Override {
    /// Replacement prototypes of the calls at an address.
    protoover: BTreeMap<Address, FuncProto>,
    /// Force goto on the jump at `targetpc` to `destpc`.
    forcegoto: BTreeMap<Address, Address>,
    /// Delay count indexed by address space, -1 for no override.
    deadcodedelay: Vec<i32>,
    /// Override the indirect call at a call point into a direct call to an address.
    indirectover: BTreeMap<Address, Address>,
    /// Addresses of indirect jumps that need multistage recovery.
    multistagejump: Vec<Address>,
    /// Override the `CALL` <-> `BRANCH` interpretation.
    flowoverride: BTreeMap<Address, FlowOverride>,
}

impl Override {
    /// An empty set of overrides.
    pub fn new() -> Self {
        Override::default()
    }

    /// Remove every command (`clear`).
    pub fn clear(&mut self) {
        *self = Override::default();
    }

    /// Does the container hold any command (the test `encode` makes to emit nothing)?
    pub fn is_empty(&self) -> bool {
        self.protoover.is_empty()
            && self.forcegoto.is_empty()
            && self.deadcodedelay.is_empty()
            && self.indirectover.is_empty()
            && self.multistagejump.is_empty()
            && self.flowoverride.is_empty()
    }

    /// Force the branch at `targetpc` to be an unstructured `goto` to `destpc`
    /// (`insertForceGoto`); the decompiler marks it unstructured when structuring the control-flow.
    pub fn insert_force_goto(&mut self, targetpc: Address, destpc: Address) {
        self.forcegoto.insert(targetpc, destpc);
    }

    /// Replace the prototype of the call at `callpoint` with `p` (`insertProtoOverride`), marking
    /// it as an override. An existing override at the point is dropped.
    pub fn insert_proto_override(&mut self, callpoint: Address, mut p: FuncProto) {
        p.set_override(true); // Mark this as an override
        self.protoover.insert(callpoint, p);
    }

    /// The prototype overriding the call at `callpoint`, if any (the lookup of `applyPrototype`).
    pub fn proto_override(&self, callpoint: &Address) -> Option<&FuncProto> {
        self.protoover.get(callpoint)
    }

    /// Set the number of passes before dead-code elimination starts for an address space
    /// (`insertDeadcodeDelay`). Every space has a delay, possibly zero, before an op involving a
    /// varnode in it can be eliminated; this raises it so that new varnode accesses can be found.
    pub fn insert_deadcode_delay(&mut self, spc: SpaceId, delay: i32) {
        while self.deadcodedelay.len() <= spc.index() {
            self.deadcodedelay.push(-1);
        }
        self.deadcodedelay[spc.index()] = delay;
    }

    /// Is a delay override installed for the space that differs from the space's own delay
    /// (`hasDeadcodeDelay`)?
    pub fn has_deadcode_delay(&self, spc: SpaceId, spaces: &AddrSpaceManager) -> bool {
        let Some(&val) = self.deadcodedelay.get(spc.index()) else { return false };
        if val == -1 {
            return false;
        }
        val != spaces.space(spc).deadcode_delay()
    }

    /// Make the indirect call at `callpoint` a direct call to `directcall`
    /// (`insertIndirectOverride`).
    pub fn insert_indirect_override(&mut self, callpoint: Address, directcall: Address) {
        self.indirectover.insert(callpoint, directcall);
    }

    /// Flag an indirect jump for multistage analysis (`insertMultistageJump`).
    pub fn insert_multistage_jump(&mut self, addr: Address) {
        self.multistagejump.push(addr);
    }

    /// Give a `BRANCH`, `CALL` or `RETURN` a different flow type (`insertFlowOverride`).
    pub fn insert_flow_override(&mut self, addr: Address, tp: FlowOverride) {
        self.flowoverride.insert(addr, tp);
    }

    /// The direct call target overriding the indirect call at a call point
    /// (the lookup of `applyIndirect`; the caller sets the target in its call specification).
    pub fn indirect_override(&self, callpoint: &Address) -> Option<Address> {
        self.indirectover.get(callpoint).copied()
    }

    /// Is the indirect jump at `addr` marked for multistage recovery (`queryMultistageJumptable`)?
    pub fn query_multistage_jumptable(&self, addr: &Address) -> bool {
        self.multistagejump.contains(addr)
    }

    /// The forced gotos as (branch address, destination), in address order (what `applyForceGoto`
    /// pushes into the function).
    pub fn force_gotos(&self) -> impl Iterator<Item = (Address, Address)> + '_ {
        self.forcegoto.iter().map(|(a, b)| (*a, *b))
    }

    /// The dead-code delays as (address space, delay), for each space with an override
    /// (what `applyDeadCodeDelay` pushes into the function).
    pub fn dead_code_delays(&self) -> impl Iterator<Item = (SpaceId, i32)> + '_ {
        self.deadcodedelay
            .iter()
            .enumerate()
            .filter(|(_, &d)| d >= 0)
            .map(|(i, &d)| (SpaceId(i as _), d))
    }

    /// Are there any flow overrides (`hasFlowOverride`)?
    pub fn has_flow_override(&self) -> bool {
        !self.flowoverride.is_empty()
    }

    /// The flow override at a branch instruction (`getFlowOverride`); `None` if there is no command.
    pub fn flow_override(&self, addr: &Address) -> FlowOverride {
        self.flowoverride.get(addr).copied().unwrap_or(FlowOverride::None)
    }

    /// Describe each override, one per line, for debugging (`printRaw`, without prototype overrides).
    pub fn print_raw(&self, s: &mut dyn fmt::Write, spaces: &AddrSpaceManager) -> fmt::Result {
        for (a, b) in &self.forcegoto {
            s.write_str("force goto at ")?;
            a.print_raw(spaces, s)?;
            s.write_str(" jumping to ")?;
            b.print_raw(spaces, s)?;
            s.write_char('\n')?;
        }
        for (i, &d) in self.deadcodedelay.iter().enumerate() {
            if d < 0 {
                continue;
            }
            writeln!(s, "dead code delay on {} set to {}", spaces.space(SpaceId(i as _)).name(), d)?;
        }
        for (a, b) in &self.indirectover {
            s.write_str("override indirect at ")?;
            a.print_raw(spaces, s)?;
            s.write_str(" to call directly to ")?;
            b.print_raw(spaces, s)?;
            s.write_char('\n')?;
        }
        Ok(())
    }

    /// Warning messages describing the overrides, for the function header comment
    /// (`generateOverrideMessages`): one per dead-code delay.
    pub fn generate_override_messages(&self, spaces: &AddrSpaceManager) -> Vec<String> {
        self.deadcodedelay
            .iter()
            .enumerate()
            .filter(|(_, &d)| d >= 0)
            .map(|(i, _)| {
                format!(
                    "Restarted to delay deadcode elimination for space: {}",
                    spaces.space(SpaceId(i as _)).name()
                )
            })
            .collect()
    }

    /// Encode the commands as the children of one `<override>` element, or nothing if there are
    /// none (`encode`).
    ///
    /// # Errors
    /// Encoding fails.
    pub fn encode(&self, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> CoreResult<()> {
        self.encode_with_protos(encoder, spaces, None)
    }

    /// As [`encode`](Self::encode), writing each prototype override through `proto_encoder`, which
    /// encodes one `<prototype>` element. Without it, an override that holds prototypes cannot be
    /// encoded.
    ///
    /// # Errors
    /// Encoding fails, or there are prototype overrides and no `proto_encoder`.
    pub fn encode_with_protos(
        &self,
        encoder: &mut dyn Encoder,
        spaces: &AddrSpaceManager,
        proto_encoder: Option<&dyn Fn(&FuncProto, &mut dyn Encoder) -> CoreResult<()>>,
    ) -> CoreResult<()> {
        if self.is_empty() {
            return Ok(());
        }
        if !self.protoover.is_empty() && proto_encoder.is_none() {
            return Err(CoreError::low("Encoding prototype overrides needs the prototype environment"));
        }
        encoder.open_element(ELEM_OVERRIDE)?;

        for (a, b) in &self.forcegoto {
            encoder.open_element(ELEM_FORCEGOTO)?;
            a.encode(encoder, spaces)?;
            b.encode(encoder, spaces)?;
            encoder.close_element(ELEM_FORCEGOTO)?;
        }

        for (i, &d) in self.deadcodedelay.iter().enumerate() {
            if d < 0 {
                continue;
            }
            let spc = spaces.space(SpaceId(i as _));
            encoder.open_element(ELEM_DEADCODEDELAY)?;
            encoder.write_space_indexed(ATTRIB_SPACE, i as i32, spc.name())?;
            encoder.write_signed_integer(ATTRIB_DELAY, d as i64)?;
            encoder.close_element(ELEM_DEADCODEDELAY)?;
        }

        for (a, b) in &self.indirectover {
            encoder.open_element(ELEM_INDIRECTOVERRIDE)?;
            a.encode(encoder, spaces)?;
            b.encode(encoder, spaces)?;
            encoder.close_element(ELEM_INDIRECTOVERRIDE)?;
        }

        if let Some(pe) = proto_encoder {
            for (a, p) in &self.protoover {
                encoder.open_element(ELEM_PROTOOVERRIDE)?;
                a.encode(encoder, spaces)?;
                pe(p, encoder)?;
                encoder.close_element(ELEM_PROTOOVERRIDE)?;
            }
        }

        for a in &self.multistagejump {
            encoder.open_element(ELEM_MULTISTAGEJUMP)?;
            a.encode(encoder, spaces)?;
            encoder.close_element(ELEM_MULTISTAGEJUMP)?;
        }

        for (a, t) in &self.flowoverride {
            encoder.open_element(ELEM_FLOW)?;
            encoder.write_string(ATTRIB_TYPE, t.to_str())?;
            a.encode(encoder, spaces)?;
            encoder.close_element(ELEM_FLOW)?;
        }
        encoder.close_element(ELEM_OVERRIDE)?;
        Ok(())
    }

    /// Decode an `<override>` element of commands (`decode`).
    ///
    /// # Errors
    /// A malformed element, a bad `deadcodedelay` or `flow` tag, or a `<protooverride>` (use
    /// [`decode_with_protos`](Self::decode_with_protos) for those).
    pub fn decode(
        &mut self,
        decoder: &dyn Decoder,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        struct NoProtos<'a> {
            spaces: &'a mut AddrSpaceManager,
            regs: &'a dyn RegisterLookup,
        }
        impl OverrideDecodeEnv for NoProtos<'_> {
            fn spaces_and_regs(&mut self) -> (&mut AddrSpaceManager, &dyn RegisterLookup) {
                (&mut *self.spaces, self.regs)
            }
            fn decode_proto(&mut self, _decoder: &dyn Decoder) -> CoreResult<FuncProto> {
                Err(CoreError::low("Decoding prototype overrides needs the prototype environment"))
            }
        }
        self.decode_with_protos(decoder, &mut NoProtos { spaces, regs })
    }

    /// As [`decode`](Self::decode), reading each `<protooverride>` prototype through
    /// `env.decode_proto`, which decodes one `<prototype>` element into a fresh prototype (C++: an
    /// internal `FuncProto` with the default model and a `void` return, then `FuncProto::decode`).
    ///
    /// # Errors
    /// As [`decode`](Self::decode).
    pub fn decode_with_protos(&mut self, decoder: &dyn Decoder, env: &mut dyn OverrideDecodeEnv) -> CoreResult<()> {
        let elem_id = decoder.open_element_with_id(ELEM_OVERRIDE)?;
        loop {
            let sub_id = decoder.open_element()?;
            if sub_id == 0 {
                break;
            }
            if sub_id == ELEM_INDIRECTOVERRIDE.id {
                let (spaces, regs) = env.spaces_and_regs();
                let callpoint = Address::decode(decoder, spaces, regs)?;
                let directcall = Address::decode(decoder, spaces, regs)?;
                self.insert_indirect_override(callpoint, directcall);
            } else if sub_id == ELEM_PROTOOVERRIDE.id {
                let (spaces, regs) = env.spaces_and_regs();
                let callpoint = Address::decode(decoder, spaces, regs)?;
                let fp = env.decode_proto(decoder)?;
                self.insert_proto_override(callpoint, fp);
            } else if sub_id == ELEM_FORCEGOTO.id {
                let (spaces, regs) = env.spaces_and_regs();
                let targetpc = Address::decode(decoder, spaces, regs)?;
                let destpc = Address::decode(decoder, spaces, regs)?;
                self.insert_force_goto(targetpc, destpc);
            } else if sub_id == ELEM_DEADCODEDELAY.id {
                let (spaces, _) = env.spaces_and_regs();
                let delay = decoder.read_signed_integer_with_id(ATTRIB_DELAY)? as i32;
                let spc = spaces.decode_space_ref_with_id(decoder, ATTRIB_SPACE)?;
                if delay < 0 {
                    return Err(CoreError::low("Bad deadcodedelay tag"));
                }
                self.insert_deadcode_delay(spc, delay);
            } else if sub_id == ELEM_MULTISTAGEJUMP.id {
                let (spaces, regs) = env.spaces_and_regs();
                let callpoint = Address::decode(decoder, spaces, regs)?;
                self.insert_multistage_jump(callpoint);
            } else if sub_id == ELEM_FLOW.id {
                let (spaces, regs) = env.spaces_and_regs();
                let tp = FlowOverride::from_name(&decoder.read_string_with_id(ATTRIB_TYPE)?);
                let addr = Address::decode(decoder, spaces, regs)?;
                if tp == FlowOverride::None || addr.is_invalid() {
                    return Err(CoreError::low("Bad flowoverride tag"));
                }
                self.insert_flow_override(addr, tp);
            }
            decoder.close_element(sub_id)?;
        }
        decoder.close_element(elem_id)?;
        Ok(())
    }
}

/// What decoding an `<override>` reads from its surroundings: the address spaces (mutable, a join
/// address may create a record), the register names, and a decoder for the prototype of a
/// `<protooverride>`.
pub trait OverrideDecodeEnv {
    /// The address spaces and the register lookup, together.
    fn spaces_and_regs(&mut self) -> (&mut AddrSpaceManager, &dyn RegisterLookup);

    /// Decode the `<prototype>` element that is next in the stream into a new prototype.
    ///
    /// # Errors
    /// A decoder failure or a malformed prototype.
    fn decode_proto(&mut self, decoder: &dyn Decoder) -> CoreResult<FuncProto>;
}
