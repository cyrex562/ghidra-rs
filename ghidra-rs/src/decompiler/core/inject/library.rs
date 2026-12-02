//! The collection of injection payloads of an architecture (`PcodeInjectLibrary` of
//! `pcodeinject.hh`, with the storage scheme of `PcodeInjectLibraryGhidra`) and the executable
//! p-code scripts it holds (`ExecutablePcode`).

use std::collections::BTreeMap;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::arch::DecompilerProgram;
use crate::decompiler::core::emulate::{Emulate, EmulateSnippet};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::CallFixupLibrary;
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::program::model::pcode::decoder::Decoder;

use super::context::InjectContext;
use super::payload::{ExecutableBuild, InjectKind, InjectPayload};

/// What an executable script needs to run: the program that produces its p-code, the spaces and
/// the load image the snippet's emulator reads (`ExecutablePcode::glb`).
#[derive(Clone, Copy)]
pub struct ExecutableEnv<'a> {
    /// The program the p-code of the script comes from.
    pub program: &'a dyn DecompilerProgram,
    /// The address spaces of the architecture.
    pub spaces: &'a AddrSpaceManager,
    /// The image the snippet may read bytes from.
    pub loader: &'a dyn LoadImage,
}

/// A collection of injection payloads for one architecture.
///
/// Each payload gets an integer id, in the order it is read in, and [`payload`](Self::payload)
/// fetches it during analysis. The library also associates the formal names of payloads with the
/// id. Payloads of the four [`InjectKind`]s have separate name spaces.
#[derive(Debug)]
pub struct PcodeInjectLibrary {
    tempbase: u64,
    injection: Vec<InjectPayload>,
    call_fixup_map: BTreeMap<String, i32>,
    call_other_fixup_map: BTreeMap<String, i32>,
    call_mech_fixup_map: BTreeMap<String, i32>,
    script_map: BTreeMap<String, i32>,
    call_fixup_names: Vec<String>,
    call_other_target: Vec<String>,
    call_mech_target: Vec<String>,
    script_names: Vec<String>,
}

/// Insert `name -> id` into `map` and `name` at position `id` of `names` (`registerCallFixup`
/// and its three siblings).
fn register(
    map: &mut BTreeMap<String, i32>,
    names: &mut Vec<String>,
    what: &str,
    name: &str,
    id: i32,
) -> CoreResult<()> {
    if map.contains_key(name) {
        // This symbol is already mapped
        return Err(CoreError::low(format!("Duplicate <{what}>: {name}")));
    }
    map.insert(name.to_string(), id);
    let slot = id as usize;
    while names.len() <= slot {
        names.push(String::new());
    }
    names[slot] = name.to_string();
    Ok(())
}

/// The name registered under an id, or the empty string.
fn name_of(names: &[String], id: i32) -> &str {
    usize::try_from(id).ok().and_then(|i| names.get(i)).map_or("", String::as_str)
}

impl PcodeInjectLibrary {
    /// An empty library. `tempbase` is the offset within the unique space for allocating the
    /// temporaries of a payload (0 in the Ghidra build).
    pub fn new(tempbase: u64) -> PcodeInjectLibrary {
        PcodeInjectLibrary {
            tempbase,
            injection: Vec::new(),
            call_fixup_map: BTreeMap::new(),
            call_other_fixup_map: BTreeMap::new(),
            call_mech_fixup_map: BTreeMap::new(),
            script_map: BTreeMap::new(),
            call_fixup_names: Vec::new(),
            call_other_target: Vec::new(),
            call_mech_target: Vec::new(),
            script_names: Vec::new(),
        }
    }

    /// The (current) offset for building temporary registers (`getUniqueBase`).
    pub fn unique_base(&self) -> u64 {
        self.tempbase
    }

    /// The number of registered payloads.
    pub fn len(&self) -> usize {
        self.injection.len()
    }

    /// Is the library empty?
    pub fn is_empty(&self) -> bool {
        self.injection.is_empty()
    }

    /// The id of the payload of the given kind and name, if there is one (`getPayloadId`).
    pub fn payload_id(&self, kind: InjectKind, name: &str) -> Option<i32> {
        let map = match kind {
            InjectKind::CallFixup => &self.call_fixup_map,
            InjectKind::CallOtherFixup => &self.call_other_fixup_map,
            InjectKind::CallMechanism => &self.call_mech_fixup_map,
            InjectKind::ExecutablePcode => &self.script_map,
        };
        map.get(name).copied()
    }

    /// The payload with the given id (`getPayload`).
    pub fn payload(&self, id: i32) -> Option<&InjectPayload> {
        usize::try_from(id).ok().and_then(|i| self.injection.get(i))
    }

    /// The call-fixup name associated with an id, or the empty string (`getCallFixupName`).
    pub fn call_fixup_name(&self, id: i32) -> &str {
        name_of(&self.call_fixup_names, id)
    }

    /// The callother-fixup target-op name associated with an id, or the empty string
    /// (`getCallOtherTarget`).
    pub fn call_other_target(&self, id: i32) -> &str {
        name_of(&self.call_other_target, id)
    }

    /// The call-mechanism name associated with an id, or the empty string
    /// (`getCallMechanismName`).
    pub fn call_mechanism_name(&self, id: i32) -> &str {
        name_of(&self.call_mech_target, id)
    }

    /// Add a decoded payload and register its name, returning its id (`allocateInject` and
    /// `registerInject`, after the payload is initialized).
    ///
    /// # Errors
    /// A payload of the same kind and name is already registered.
    fn add(&mut self, payload: InjectPayload) -> CoreResult<i32> {
        let id = self.injection.len() as i32;
        let name = payload.name().to_string();
        match payload.kind() {
            InjectKind::CallFixup => register(&mut self.call_fixup_map, &mut self.call_fixup_names, "callfixup", &name, id)?,
            InjectKind::CallOtherFixup => {
                register(&mut self.call_other_fixup_map, &mut self.call_other_target, "callotherfixup", &name, id)?
            }
            InjectKind::CallMechanism => {
                register(&mut self.call_mech_fixup_map, &mut self.call_mech_target, "callmechanism", &name, id)?
            }
            InjectKind::ExecutablePcode => register(&mut self.script_map, &mut self.script_names, "script", &name, id)?,
        }
        self.injection.push(payload);
        Ok(id)
    }

    /// Parse and register an injection payload from a stream element: one of `<pcode>`,
    /// `<callfixup>`, `<callotherfixup>`, ... (`decodeInject`).
    ///
    /// `src` describes the source of the payload, `name` is the name it starts with (a call-fixup
    /// or callother-fixup takes its name from the element), `kind` is the type. Returns the id of
    /// the new payload.
    ///
    /// # Errors
    /// The element is malformed for the kind, or a payload of the same kind and name exists.
    pub fn decode_inject(&mut self, src: &str, name: &str, kind: InjectKind, decoder: &dyn Decoder) -> CoreResult<i32> {
        let mut payload = InjectPayload::new(src, name, kind);
        payload.decode(decoder)?;
        self.add(payload)
    }

    /// Get the p-code of the payload with the given id, resolved in `context`
    /// (`InjectPayloadGhidra::inject`, which asks the program for the ops).
    ///
    /// The ops carry the sequence numbers `(context.base_addr, i)`.
    ///
    /// # Errors
    /// There is no such payload, or the program cannot produce its p-code ("Could not retrieve
    /// injection").
    pub fn inject(&self, id: i32, context: &InjectContext, program: &dyn DecompilerProgram) -> CoreResult<Vec<PcodeOpRaw>> {
        let payload = self.payload(id).ok_or_else(|| CoreError::low(format!("Bad injection id: {id}")))?;
        program.inject_pcode(payload.name(), payload.kind(), context).map_err(|e| {
            let what = if payload.kind() == InjectKind::ExecutablePcode {
                "Error getting pcode snippet"
            } else {
                "Injection error"
            };
            CoreError::low(format!("{what} ({}): {e}", payload.name()))
        })
    }

    /// Build the snippet of an executable payload the first time it is needed
    /// (`ExecutablePcode::build`): fake base and next addresses, the inputs and outputs in
    /// consecutive temporaries, the p-code from the program, and the check for legal snippet
    /// code.
    fn build<'p>(&self, id: i32, payload: &'p InjectPayload, env: &ExecutableEnv<'_>) -> CoreResult<&'p ExecutableBuild> {
        if let Some(built) = payload.built.get() {
            return Ok(built);
        }
        let mut context = InjectContext::new();
        let mut uniq_reserve = 0x10u64; // Temporary register space reserved for inputs and output
        let code_space = env
            .spaces
            .default_code_space()
            .ok_or_else(|| CoreError::low("No default code space"))?;
        let uniq_space = env.spaces.unique_space().ok_or_else(|| CoreError::low("No unique space"))?;
        context.base_addr = Address::new(code_space, 0x1000); // Fake address
        context.next_addr = context.base_addr;
        let mut input_offsets = Vec::new();
        let mut output_offsets = Vec::new();
        for param in payload.inputs() {
            context.input_list.push(VarnodeData::new(uniq_space, uniq_reserve, param.size()));
            input_offsets.push(uniq_reserve);
            uniq_reserve += 0x20;
        }
        for param in payload.outputs() {
            context.output.push(VarnodeData::new(uniq_space, uniq_reserve, param.size()));
            output_offsets.push(uniq_reserve);
            uniq_reserve += 0x20;
        }
        let ops = self.inject(id, &context, env.program)?;
        let mut check = EmulateSnippet::new(env.spaces, env.loader);
        for op in &ops {
            check.push_op(op.clone());
        }
        if !check.check_for_legal_code() {
            return Err(CoreError::low("Illegal p-code in executable snippet"));
        }
        let _ = payload.built.set(ExecutableBuild { ops, input_offsets, output_offsets });
        payload.built.get().ok_or_else(|| CoreError::low("executable snippet vanished"))
    }

    /// Evaluate the executable script with the given id on concrete inputs
    /// (`ExecutablePcode::evaluate`): the values are assigned to the input parameters in order,
    /// the snippet runs to completion, and the value of its first output is returned. The
    /// snippet is built from the program's p-code the first time.
    ///
    /// # Errors
    /// The payload is not an executable script, the number of inputs is wrong, the script has no
    /// output, its code is illegal for a snippet, or it fails while running.
    pub fn evaluate(&self, id: i32, input: &[u64], env: &ExecutableEnv<'_>) -> CoreResult<u64> {
        let payload = self.payload(id).ok_or_else(|| CoreError::low(format!("Bad injection id: {id}")))?;
        if payload.kind() != InjectKind::ExecutablePcode {
            return Err(CoreError::low(format!("Injection is not an executable script: {}", payload.name())));
        }
        let built = self.build(id, payload, env)?;
        let mut emulator = EmulateSnippet::new(env.spaces, env.loader);
        for op in &built.ops {
            emulator.push_op(op.clone());
        }
        emulator.reset_memory().map_err(|e| CoreError::low(e.to_string()))?;
        if input.len() != built.input_offsets.len() {
            return Err(CoreError::low("Wrong number of input parameters to executable snippet"));
        }
        let Some(&first_output) = built.output_offsets.first() else {
            return Err(CoreError::low("No registered outputs to executable snippet"));
        };
        for (offset, value) in built.input_offsets.iter().zip(input) {
            emulator.set_temp_value(*offset, *value);
        }
        while !emulator.halted() {
            emulator.execute_current_op().map_err(|e| CoreError::low(e.to_string()))?;
        }
        Ok(emulator.get_temp_value(first_output))
    }
}

impl CallFixupLibrary for PcodeInjectLibrary {
    fn call_fixup_name(&self, id: i32) -> CoreResult<String> {
        match PcodeInjectLibrary::call_fixup_name(self, id) {
            "" => Err(CoreError::low(format!("Bad call-fixup id: {id}"))),
            name => Ok(name.to_string()),
        }
    }

    fn call_fixup_id(&self, name: &str) -> CoreResult<i32> {
        self.payload_id(InjectKind::CallFixup, name)
            .ok_or_else(|| CoreError::low(format!("Unknown injection: {name}")))
    }
}
