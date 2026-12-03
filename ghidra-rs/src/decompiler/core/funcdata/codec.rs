//! Encoding and decoding of a function as a `<function>` element (`Funcdata::encode`/`decode`).
//!
//! `encode` is the `savetree == false` form that the symbol-table encoding uses: the name, size and
//! entry address, the local scope, the jump tables, the prototype and the overrides. Encoding the
//! p-code tree and the high-level variables is not ported (see `docs/decompiler-shapes.md`, D13).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{
    DbDecodeContext, DbEncodeContext, NoFunctions, OverrideDecodeEnv, Scope,
};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{CallFixupLibrary, FuncProto, ProtoEnvMut};
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::PrototypeCodec;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    AttributeId, ATTRIB_ID, ATTRIB_LABEL, ATTRIB_NAME, ATTRIB_SIZE, ELEM_FUNCTION, ELEM_JUMPTABLELIST, ELEM_LOCALDB,
    ELEM_OVERRIDE, ELEM_PROTOTYPE,
};

use super::{func_flags as ff, FuncEnv, FuncEnvMut, Funcdata};

/// `ATTRIB_NOCODE` (`nocode`): the function has no code. Not in the shared id table; numbered
/// locally like the other ids this layer adds.
pub const ATTRIB_NOCODE: AttributeId = AttributeId::new("nocode", 1300);

impl Funcdata {
    /// Encode a description of this function as a `<function>` element (`encode` without the tree):
    /// `id` is the symbol id to record (0 for none), and `save_overrides` says whether the
    /// overrides are written (`saveOverrides`).
    ///
    /// # Errors
    /// The prototype names an injection unknown to `fixups`, or an encoder fails.
    pub fn encode<P: PrototypeCodec + ?Sized>(
        &self,
        encoder: &mut dyn Encoder,
        id: u64,
        save_overrides: bool,
        env: &FuncEnv<'_, '_>,
        protos: &P,
        fixups: &dyn CallFixupLibrary,
    ) -> CoreResult<()> {
        let spaces = env.arch.spaces();
        encoder.open_element(ELEM_FUNCTION)?;
        if id != 0 {
            encoder.write_unsigned_integer(ATTRIB_ID, id)?;
        }
        encoder.write_string(ATTRIB_NAME, &self.name)?;
        encoder.write_signed_integer(ATTRIB_SIZE, i64::from(self.size))?;
        if self.has_no_code() {
            encoder.write_bool(ATTRIB_NOCODE, true)?;
        }
        self.baseaddr.encode(encoder, spaces)?;
        if !self.has_no_code() {
            if let Some(scope) = self.localmap {
                // Save scope and all subscopes
                let ctx = DbEncodeContext { spaces, types: env.types, protos, functions: &NoFunctions };
                env.db.encode_local_scope(scope, encoder, &ctx)?;
                let children: Vec<_> = env.db.scope(scope).children().collect();
                for c in children {
                    env.db.encode_recursive(c, false, encoder, &ctx)?;
                }
            }
        }
        self.encode_jump_table(encoder, spaces)?;
        self.funcp.encode(encoder, env, protos, fixups)?; // Must be saved after database
        if save_overrides {
            let pe = |p: &FuncProto, enc: &mut dyn Encoder| p.encode(enc, env, protos, fixups);
            self.localoverride.encode_with_protos(encoder, spaces, Some(&pe))?;
        }
        encoder.close_element(ELEM_FUNCTION)?;
        Ok(())
    }

    /// Restore the state of this function from a `<function>` element (`decode`). Returns the
    /// symbol id recorded in the element. This function must have been made with an empty name, so
    /// that no local scope exists yet.
    ///
    /// # Errors
    /// A malformed element, a missing name or size, a pre-existing local scope, or a malformed
    /// `<jumptablelist>`.
    pub fn decode<P: PrototypeCodec>(
        &mut self,
        decoder: &dyn Decoder,
        env: &mut FuncEnvMut<'_, '_>,
        protos: &mut P,
        fixups: &dyn CallFixupLibrary,
    ) -> CoreResult<u64> {
        self.name.clear();
        self.size = -1;
        let mut id = 0u64;
        let stackid = env.arch.stack_space().ok_or_else(|| CoreError::low("Architecture has no stack space"))?;
        let elem = decoder.open_element_with_id(ELEM_FUNCTION)?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_NAME.id {
                self.name = decoder.read_string()?;
            } else if attrib == ATTRIB_SIZE.id {
                self.size = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_ID.id {
                id = decoder.read_unsigned_integer()?;
            } else if attrib == ATTRIB_NOCODE.id {
                if decoder.read_bool()? {
                    self.flags |= ff::NO_CODE;
                }
            } else if attrib == ATTRIB_LABEL.id {
                self.display_name = decoder.read_string()?;
            }
        }
        if self.name.is_empty() {
            return Err(CoreError::low("Missing function name"));
        }
        if self.display_name.is_empty() {
            self.display_name = self.name.clone();
        }
        if self.size == -1 {
            return Err(CoreError::low("Missing function size"));
        }
        let regs: &dyn RegisterLookup = env.arch.program();
        self.baseaddr = Address::decode(decoder, env.arch.spaces_mut(), regs)?;
        loop {
            let sub_id = decoder.peek_element()?;
            if sub_id == 0 {
                break;
            }
            if sub_id == ELEM_LOCALDB.id {
                if self.localmap.is_some() {
                    return Err(CoreError::low(format!("Pre-existing local scope when restoring: {}", self.name)));
                }
                let new_map = Scope::new_local(id, &self.name, stackid, self.id);
                let regs: &dyn RegisterLookup = env.arch.program();
                let mut ctx = DbDecodeContext {
                    spaces: env.arch.spaces_mut(),
                    regs,
                    types: &mut *env.types,
                    protos: &mut *protos,
                };
                let sid = env.db.decode_scope(decoder, new_map, &mut ctx)?;
                self.localmap = Some(sid);
            } else if sub_id == ELEM_OVERRIDE.id {
                let mut denv = FuncOverrideDecode { env: &mut *env, protos: &mut *protos, fixups };
                self.localoverride.decode_with_protos(decoder, &mut denv)?;
            } else if sub_id == ELEM_PROTOTYPE.id {
                if self.localmap.is_none() {
                    self.attach_global_local_scope(env, id, stackid)?;
                }
                let scope = self.localmap.ok_or_else(|| CoreError::low("Function has no local scope"))?; // localmap built earlier
                let start = self.baseaddr.sub(env.arch.spaces(), 1);
                self.funcp.set_scope(scope, start, env)?;
                self.funcp.decode(decoder, env, protos, fixups)?;
            } else if sub_id == ELEM_JUMPTABLELIST.id {
                let regs: &dyn RegisterLookup = env.arch.program();
                self.decode_jump_table(decoder, env.arch.spaces_mut(), regs)?;
            } else {
                // C++ ignores an element it does not know by never consuming it and looping
                return Err(CoreError::low("Unknown element in <function>"));
            }
        }
        decoder.close_element(elem)?;
        if self.localmap.is_none() {
            // Seen neither <localdb> or <prototype>
            self.attach_global_local_scope(env, id, stackid)?;
            let scope = self.localmap.ok_or_else(|| CoreError::low("Function has no local scope"))?;
            let start = self.baseaddr.sub(env.arch.spaces(), 1);
            self.funcp.set_scope(scope, start, env)?;
        }
        self.reset_local_window(env)?;
        Ok(id)
    }

    /// Make an empty local scope below the global scope (the fall-backs of `decode`).
    fn attach_global_local_scope(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        id: u64,
        stackid: crate::decompiler::core::space::SpaceId,
    ) -> CoreResult<()> {
        let new_map = Scope::new_local(id, &self.name, stackid, self.id);
        let global = env.db.global_scope().ok_or_else(|| CoreError::low("There is no global scope"))?;
        let sid = env.db.attach_scope(new_map, Some(global))?; // May throw
        self.localmap = Some(sid);
        Ok(())
    }
}

/// The environment `<protooverride>` decoding runs in: the whole function environment plus the
/// prototype codec.
struct FuncOverrideDecode<'x, 'e, 'a, P: PrototypeCodec> {
    env: &'x mut ProtoEnvMut<'e, 'a>,
    protos: &'x mut P,
    fixups: &'x dyn CallFixupLibrary,
}

impl<P: PrototypeCodec> OverrideDecodeEnv for FuncOverrideDecode<'_, '_, '_, P> {
    fn spaces_and_regs(&mut self) -> (&mut AddrSpaceManager, &dyn RegisterLookup) {
        let regs: &dyn RegisterLookup = self.env.arch.program();
        (self.env.arch.spaces_mut(), regs)
    }

    fn decode_proto(&mut self, decoder: &dyn Decoder) -> CoreResult<FuncProto> {
        let model = self
            .env
            .arch
            .default_model()
            .ok_or_else(|| CoreError::low("No default prototype model"))?;
        let void_type = self.env.types.get_type_void()?;
        let mut fp = FuncProto::new();
        fp.set_internal(model, void_type, self.env.arch);
        fp.decode(decoder, self.env, self.protos, self.fixups)?;
        Ok(fp)
    }
}
