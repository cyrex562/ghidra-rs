//! Injection payloads (`InjectPayload`, `InjectParameter` of `pcodeinject.hh`, and the
//! `*Ghidra` payload classes of `inject_ghidra.hh`).
//!
//! In the Ghidra build the decompiler never holds a payload's p-code. A payload is its name, its
//! type, its flags and its parameter list, read from the `<callfixup>`, `<callotherfixup>` or
//! `<pcode>`-family element; the p-code itself comes from the program through
//! [`DecompilerProgram::inject_pcode`](crate::decompiler::core::arch::DecompilerProgram::inject_pcode).
//! See `docs/decompiler-shapes.md`, D15a.

use std::sync::OnceLock;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::program::model::pcode::decoder::{Decoder, DecoderError};
use crate::program::model::pcode::ids::{
    ATTRIB_DYNAMIC, ATTRIB_INCIDENTALCOPY, ATTRIB_INJECT, ATTRIB_NAME,
    ATTRIB_PARAMSHIFT, ATTRIB_SIZE, ATTRIB_TARGETOP, ELEM_ADDR_PCODE, ELEM_CALLFIXUP, ELEM_CALLOTHERFIXUP,
    ELEM_CASE_PCODE, ELEM_DEFAULT_PCODE, ELEM_INPUT, ELEM_OUTPUT, ELEM_PCODE, ELEM_SIZE_PCODE,
};

/// The type of an injection (`InjectPayload::CALLFIXUP_TYPE` and friends). The discriminants are
/// the C++ values, which are also what crosses the program seam.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InjectKind {
    /// Injection that replaces a `CALL` (`CALLFIXUP_TYPE`).
    CallFixup = 1,
    /// Injection that replaces a user-defined p-code op, `CALLOTHER` (`CALLOTHERFIXUP_TYPE`).
    CallOtherFixup = 2,
    /// Injection to patch up data-flow around the caller/callee boundary (`CALLMECHANISM_TYPE`).
    CallMechanism = 3,
    /// Injection running as a stand-alone p-code script (`EXECUTABLEPCODE_TYPE`).
    ExecutablePcode = 4,
}

impl InjectKind {
    /// The C++ integer type code.
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// The kind with the given C++ type code (the `default` of `allocateInject` is a
    /// `LowlevelError`: "Bad injection type").
    pub fn from_code(code: i32) -> Option<InjectKind> {
        match code {
            1 => Some(InjectKind::CallFixup),
            2 => Some(InjectKind::CallOtherFixup),
            3 => Some(InjectKind::CallMechanism),
            4 => Some(InjectKind::ExecutablePcode),
            _ => None,
        }
    }
}

/// An input or output parameter of a payload (`InjectParameter`): a named placeholder, of a
/// given size, for a varnode of the context the payload is injected into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectParameter {
    name: String,
    index: i32,
    size: u32,
}

impl InjectParameter {
    /// A parameter with index 0; [`InjectPayload`] assigns the real index when it orders its
    /// parameters.
    pub fn new(name: impl Into<String>, size: u32) -> InjectParameter {
        InjectParameter { name: name.into(), index: 0, size }
    }

    /// The name of the parameter, as it is used in the p-code source (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The unique index, inputs first and then outputs, that cross-references the parameter's
    /// varnode in the [`InjectContext`](super::InjectContext) (`getIndex`).
    pub fn index(&self) -> i32 {
        self.index
    }

    /// The size of the parameter in bytes (`getSize`); 0 matches any size.
    pub fn size(&self) -> u32 {
        self.size
    }
}

/// The p-code of an executable snippet, built once: the raw ops and where its inputs and outputs
/// live in the unique space (the private state of `ExecutablePcode`).
#[derive(Debug)]
pub(crate) struct ExecutableBuild {
    pub(crate) ops: Vec<PcodeOpRaw>,
    pub(crate) input_offsets: Vec<u64>,
    pub(crate) output_offsets: Vec<u64>,
}

/// One injection (`InjectPayload`): a fixup for a call or a user-defined op, a call-mechanism
/// hook, or an executable p-code snippet.
#[derive(Debug)]
pub struct InjectPayload {
    name: String,
    kind: InjectKind,
    dynamic: bool,
    incidental_copy: bool,
    paramshift: i32,
    inputlist: Vec<InjectParameter>,
    output: Vec<InjectParameter>,
    source: String,
    /// Only for [`InjectKind::ExecutablePcode`]: the built snippet (`built` and the emulator).
    pub(crate) built: OnceLock<ExecutableBuild>,
}

impl InjectPayload {
    /// An empty payload awaiting [`decode`](Self::decode) (`InjectPayloadGhidra(src, nm, tp)`).
    ///
    /// `source` describes where the payload comes from (a specification file, a prototype
    /// model); it only appears in error messages.
    pub fn new(source: impl Into<String>, name: impl Into<String>, kind: InjectKind) -> InjectPayload {
        InjectPayload {
            name: name.into(),
            kind,
            dynamic: false,
            incidental_copy: false,
            paramshift: 0,
            inputlist: Vec::new(),
            output: Vec::new(),
            source: source.into(),
            built: OnceLock::new(),
        }
    }

    /// The formal name of the payload (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The type of injection (`getType`).
    pub fn kind(&self) -> InjectKind {
        self.kind
    }

    /// A description of where the payload was defined (`getSource`).
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The number of parameters shifted in the original call (`getParamShift`).
    pub fn param_shift(&self) -> i32 {
        self.paramshift
    }

    /// Is the p-code of the injection generated dynamically (`isDynamic`)?
    pub fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    /// Is any injected `COPY` considered incidental (`isIncidentalCopy`)?
    pub fn is_incidental_copy(&self) -> bool {
        self.incidental_copy
    }

    /// The number of input parameters (`sizeInput`).
    pub fn size_input(&self) -> usize {
        self.inputlist.len()
    }

    /// The number of output parameters (`sizeOutput`).
    pub fn size_output(&self) -> usize {
        self.output.len()
    }

    /// The `i`-th input parameter (`getInput`).
    pub fn input(&self, i: usize) -> &InjectParameter {
        &self.inputlist[i]
    }

    /// The `i`-th output parameter (`getOutput`).
    pub fn output(&self, i: usize) -> &InjectParameter {
        &self.output[i]
    }

    /// The input parameters, in order.
    pub fn inputs(&self) -> &[InjectParameter] {
        &self.inputlist
    }

    /// The output parameters, in order.
    pub fn outputs(&self) -> &[InjectParameter] {
        &self.output
    }

    /// Parse an `<input>` or `<output>` element describing a parameter (`decodeParameter`).
    fn decode_parameter(decoder: &dyn Decoder) -> CoreResult<InjectParameter> {
        let mut name = String::new();
        let mut size = 0u32;
        let elem = decoder.open_element()?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_NAME.id {
                name = decoder.read_string()?;
            } else if attrib == ATTRIB_SIZE.id {
                size = decoder.read_signed_integer()?.max(0) as u32;
            }
        }
        decoder.close_element(elem)?;
        if name.is_empty() {
            return Err(CoreError::low("Missing inject parameter name"));
        }
        Ok(InjectParameter::new(name, size))
    }

    /// Assign every parameter a unique index, inputs first (`orderParameters`).
    fn order_parameters(&mut self) {
        let mut id = 0;
        for p in self.inputlist.iter_mut().chain(self.output.iter_mut()) {
            p.index = id;
            id += 1;
        }
    }

    /// Parse the attributes of the current, already opened `<pcode>` element
    /// (`decodePayloadAttributes`).
    fn decode_payload_attributes(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        self.paramshift = 0;
        self.dynamic = false;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_PARAMSHIFT.id {
                self.paramshift = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_DYNAMIC.id {
                self.dynamic = decoder.read_bool()?;
            } else if attrib == ATTRIB_INCIDENTALCOPY.id {
                self.incidental_copy = decoder.read_bool()?;
            } else if attrib == ATTRIB_INJECT.id {
                let upon = decoder.read_string()?;
                if upon == "uponentry" {
                    self.name.push_str("@@inject_uponentry");
                } else {
                    self.name.push_str("@@inject_uponreturn");
                }
            }
        }
        Ok(())
    }

    /// Parse the `<input>` and `<output>` children of the current, already opened `<pcode>`
    /// element, up to the first child that is neither (`decodePayloadParams`).
    fn decode_payload_params(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        loop {
            let sub = decoder.peek_element()?;
            if sub == ELEM_INPUT.id {
                let p = Self::decode_parameter(decoder)?;
                self.inputlist.push(p);
            } else if sub == ELEM_OUTPUT.id {
                let p = Self::decode_parameter(decoder)?;
                self.output.push(p);
            } else {
                break;
            }
        }
        self.order_parameters();
        Ok(())
    }

    /// Restore the payload from a stream element, by kind (`InjectPayloadGhidra::decode`,
    /// `InjectCallfixupGhidra::decode`, `InjectCallotherGhidra::decode`,
    /// `ExecutablePcodeGhidra::decode`). The body of the p-code is skipped: the program keeps it.
    ///
    /// # Errors
    /// The element is not the one the kind expects, or a callother fixup has no `<pcode>` child.
    pub fn decode(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        match self.kind {
            InjectKind::CallFixup => {
                let elem = decoder.open_element_with_id(ELEM_CALLFIXUP)?;
                self.name = decoder.read_string_with_id(ATTRIB_NAME)?;
                decoder.close_element_skipping(elem)?;
            }
            InjectKind::CallOtherFixup => {
                let elem = decoder.open_element_with_id(ELEM_CALLOTHERFIXUP)?;
                self.name = decoder.read_string_with_id(ATTRIB_TARGETOP)?;
                let sub = decoder.open_element()?;
                if sub != ELEM_PCODE.id {
                    return Err(CoreError::low("<callotherfixup> does not contain a <pcode> tag"));
                }
                self.decode_payload_attributes(decoder)?;
                self.decode_payload_params(decoder)?;
                decoder.close_element_skipping(sub)?;
                decoder.close_element(elem)?;
            }
            InjectKind::CallMechanism => {
                // A raw <pcode> tag, used for uponentry and uponreturn.
                let elem = decoder.open_element_with_id(ELEM_PCODE)?;
                self.decode_payload_attributes(decoder)?;
                decoder.close_element_skipping(elem)?;
            }
            InjectKind::ExecutablePcode => {
                let elem = decoder.open_element()?;
                let known = [ELEM_PCODE.id, ELEM_CASE_PCODE.id, ELEM_ADDR_PCODE.id, ELEM_DEFAULT_PCODE.id, ELEM_SIZE_PCODE.id];
                if !known.contains(&elem) {
                    return Err(CoreError::Decoder(DecoderError::Generic(
                        "Expecting <pcode>, <case_pcode>, <addr_pcode>, <default_pcode>, or <size_pcode>".to_string(),
                    )));
                }
                self.decode_payload_attributes(decoder)?;
                self.decode_payload_params(decoder)?;
                decoder.close_element_skipping(elem)?;
            }
        }
        Ok(())
    }
}
