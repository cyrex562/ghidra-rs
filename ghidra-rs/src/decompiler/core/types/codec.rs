//! Marshalling of data-types: the `encode`/`decode` halves of `type.cc`.
//!
//! Prototypes (`FuncProto`) belong to the later fspec port, so a `TypeCode`'s prototype is
//! marshalled through the [`PrototypeCodec`] supplied by the caller. [`NoPrototypes`] is the
//! codec for streams that contain none.
//!
//! The partial data-types (`partstruct`, `partunion`) are encoded but, as in C++, never decoded
//! back into their own kind: `decodeTypeNoRef` reads them as atomic data-types.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_ARRAYSIZE, ATTRIB_CHAR, ATTRIB_CONTENT, ATTRIB_FIRST, ATTRIB_FORMAT, ATTRIB_ID,
    ATTRIB_METATYPE, ATTRIB_NAME, ATTRIB_OFFSET, ATTRIB_SIGNED, ATTRIB_SIZE, ATTRIB_SPACE,
    ATTRIB_UTF, ATTRIB_VALUE, ATTRIB_WORDSIZE, ATTRIB_ALIGNMENT, ATTRIB_OPAQUESTRING,
    ATTRIB_VARLENGTH, ELEM_BITFIELD, ELEM_CHAR_SIZE, ELEM_CORETYPES, ELEM_DATA_ORGANIZATION,
    ELEM_DEF, ELEM_ENTRY, ELEM_ENUM, ELEM_FIELD, ELEM_INTEGER_SIZE, ELEM_LONG_SIZE, ELEM_OFF,
    ELEM_POINTER_SIZE, ELEM_SIZE_ALIGNMENT_MAP, ELEM_TYPE, ELEM_TYPEGRP, ELEM_TYPEREF, ELEM_VAL,
    ELEM_VOID, ELEM_WCHAR_SIZE,
};

use super::datatype::{
    calc_align_size, compare_dependency, decode_integer_format, encode_integer_format, hash_name,
    hash_size, type_flags as fl, Datatype, DatatypeKind, PointerData, PointerRelData, ProtoId,
    ProtoRef, SpacebaseData, TypeBitField, TypeField, TypeId,
};
use super::factory::TypeFactory;
use super::ids::ATTRIB_CORE;
use super::metatype::Metatype;

/// Marshals the prototype of a code data-type (`FuncProto::encode` / `decode`).
///
/// The function prototype lives outside the data-type layer; whoever owns it implements this so
/// that a `<type metatype="code">` element can carry its `<prototype>` child.
pub trait PrototypeCodec {
    /// Encode the prototype `proto` as a child element.
    ///
    /// # Errors
    /// An encoder failure, or an unknown prototype.
    fn encode_prototype(
        &self,
        proto: ProtoId,
        encoder: &mut dyn Encoder,
        spaces: &AddrSpaceManager,
    ) -> CoreResult<()>;

    /// Decode the prototype element that is the next child of the open `<type>` element.
    ///
    /// `void_type` is the factory's `void`, the default output type of a prototype
    /// (`FuncProto::setInternal(glb->defaultfp, typegrp.getTypeVoid())`). The new prototype
    /// is registered with the codec's owner and described to the type layer by the returned
    /// [`ProtoRef`].
    ///
    /// # Errors
    /// A decoder failure or a malformed prototype.
    #[allow(clippy::too_many_arguments)]
    fn decode_prototype(
        &mut self,
        decoder: &dyn Decoder,
        spaces: &mut AddrSpaceManager,
        types: &mut TypeFactory,
        is_constructor: bool,
        is_destructor: bool,
        void_type: TypeId,
    ) -> CoreResult<ProtoRef>;
}

/// The [`PrototypeCodec`] of streams without prototypes: encoding a prototype or finding one
/// to decode is an error.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPrototypes;

impl PrototypeCodec for NoPrototypes {
    fn encode_prototype(
        &self,
        _proto: ProtoId,
        _encoder: &mut dyn Encoder,
        _spaces: &AddrSpaceManager,
    ) -> CoreResult<()> {
        Err(CoreError::low("No prototype codec available to encode a function prototype"))
    }

    fn decode_prototype(
        &mut self,
        _decoder: &dyn Decoder,
        _spaces: &mut AddrSpaceManager,
        _types: &mut TypeFactory,
        _is_constructor: bool,
        _is_destructor: bool,
        _void_type: TypeId,
    ) -> CoreResult<ProtoRef> {
        Err(CoreError::low("No prototype codec available to decode a function prototype"))
    }
}

/// What encoding a data-type needs from its surroundings.
pub struct EncodeContext<'a, P: PrototypeCodec + ?Sized> {
    /// Address spaces that pointer and spacebase types refer to.
    pub spaces: &'a AddrSpaceManager,
    /// Marshals code-type prototypes.
    pub protos: &'a P,
}

/// What decoding a data-type needs from its surroundings.
pub struct DecodeContext<'a, P: PrototypeCodec + ?Sized> {
    /// Address spaces that pointer and spacebase types refer to. Mutable because decoding the
    /// frame address of a spacebase may create join records.
    pub spaces: &'a mut AddrSpaceManager,
    /// Resolves register names in marshalled addresses.
    pub regs: &'a dyn RegisterLookup,
    /// Unmarshals code-type prototypes.
    pub protos: &'a mut P,
}

/// Accumulates the size and alignment seen over the fields of a structure being decoded
/// (`TypeStruct::FieldAccum`).
struct FieldAccum {
    /// Offset of the last field.
    last_off: i32,
    /// Current accumulated size of the structure.
    calc_size: i32,
    /// Maximum alignment seen so far.
    calc_align: i32,
    /// Warning(s) produced during decode.
    warning: String,
}

impl TypeFactory {
    // ---- encode -------------------------------------------------------------------------

    /// Encode the basic properties (name, size, id, ...) of a data-type as attributes of the open
    /// element (`encodeBasic`). `meta` is the metatype attribute to write and `align` the byte
    /// alignment (-1 to omit it).
    fn encode_basic(
        &self,
        dt: &Datatype,
        meta: Metatype,
        align: i32,
        encoder: &mut dyn Encoder,
    ) -> CoreResult<()> {
        encoder.write_string(ATTRIB_NAME, &dt.name)?;
        let save_id = dt.unsized_id();
        if save_id != 0 {
            encoder.write_unsigned_integer(ATTRIB_ID, save_id)?;
        }
        encoder.write_signed_integer(ATTRIB_SIZE, dt.size as i64)?;
        encoder.write_string(ATTRIB_METATYPE, meta.name())?;
        if align > 0 {
            encoder.write_signed_integer(ATTRIB_ALIGNMENT, align as i64)?;
        }
        if dt.flags & fl::CORETYPE != 0 {
            encoder.write_bool(ATTRIB_CORE, true)?;
        }
        if dt.is_variable_length() {
            encoder.write_bool(ATTRIB_VARLENGTH, true)?;
        }
        if dt.flags & fl::OPAQUE_STRING != 0 {
            encoder.write_bool(ATTRIB_OPAQUESTRING, true)?;
        }
        let format = dt.display_format();
        if format != 0 {
            encoder.write_string(ATTRIB_FORMAT, decode_integer_format(format)?)?;
        }
        Ok(())
    }

    /// Encode a data-type that is a typedef as a simple `<def>` element with only the names and
    /// ids of itself and the type it typedefs (`encodeTypedef`).
    fn encode_typedef<P: PrototypeCodec + ?Sized>(
        &self,
        dt: &Datatype,
        target: TypeId,
        encoder: &mut dyn Encoder,
        ctx: &EncodeContext<'_, P>,
    ) -> CoreResult<()> {
        encoder.open_element(ELEM_DEF)?;
        encoder.write_string(ATTRIB_NAME, &dt.name)?;
        encoder.write_unsigned_integer(ATTRIB_ID, dt.id)?;
        let format = dt.display_format();
        if format != 0 {
            encoder.write_string(ATTRIB_FORMAT, decode_integer_format(format)?)?;
        }
        self.encode_ref(target, encoder, ctx)?;
        encoder.close_element(ELEM_DEF)?;
        Ok(())
    }

    /// Encode a simple reference to a data-type as a `<typeref>` element with only the name and
    /// id (`encodeRef`); an anonymous data-type (and `void`) is encoded in full.
    pub fn encode_ref<P: PrototypeCodec + ?Sized>(
        &self,
        id: TypeId,
        encoder: &mut dyn Encoder,
        ctx: &EncodeContext<'_, P>,
    ) -> CoreResult<()> {
        let dt = self.get(id);
        if dt.id != 0 && dt.metatype != Metatype::Void {
            // Save just a name reference if possible
            encoder.open_element(ELEM_TYPEREF)?;
            encoder.write_string(ATTRIB_NAME, &dt.name)?;
            if dt.is_variable_length() {
                // For a type with a "variable length" base, emit the size independent version
                // of the id but also the size of this instance
                encoder.write_unsigned_integer(ATTRIB_ID, hash_size(dt.id, dt.size))?;
                encoder.write_signed_integer(ATTRIB_SIZE, dt.size as i64)?;
            } else {
                encoder.write_unsigned_integer(ATTRIB_ID, dt.id)?;
            }
            encoder.close_element(ELEM_TYPEREF)?;
            Ok(())
        } else {
            self.encode_type(id, encoder, ctx)
        }
    }

    /// Encode a formal description of a data-type as a `<type>` element (`Datatype::encode`).
    /// Components are described only by reference.
    pub fn encode_type<P: PrototypeCodec + ?Sized>(
        &self,
        id: TypeId,
        encoder: &mut dyn Encoder,
        ctx: &EncodeContext<'_, P>,
    ) -> CoreResult<()> {
        let dt = self.get(id);
        // `TypeBase`, the partial data-types and `TypePointerRel` do not override the typedef
        // check of the other encoders
        let encodes_typedef = !matches!(
            dt.kind,
            DatatypeKind::Base
                | DatatypeKind::PointerRel(_)
                | DatatypeKind::PartialStruct(_)
                | DatatypeKind::PartialUnion(_)
                | DatatypeKind::PartialEnum(_)
        );
        if let (Some(target), true) = (dt.typedef_imm, encodes_typedef) {
            return self.encode_typedef(dt, target, encoder, ctx);
        }
        match &dt.kind {
            DatatypeKind::Base => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Char => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                encoder.write_bool(ATTRIB_CHAR, true)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Unicode => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                encoder.write_bool(ATTRIB_UTF, true)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Void => {
                encoder.open_element(ELEM_VOID)?;
                encoder.close_element(ELEM_VOID)?;
            }
            DatatypeKind::Pointer(p) => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                if p.wordsize != 1 {
                    encoder.write_unsigned_integer(ATTRIB_WORDSIZE, p.wordsize as u64)?;
                }
                if let Some(spc) = p.space {
                    let s = ctx.spaces.space(spc);
                    encoder.write_space_indexed(ATTRIB_SPACE, s.index().0 as i32, s.name())?;
                }
                self.encode_ref(p.ptrto, encoder, ctx)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Array(a) => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                encoder.write_signed_integer(ATTRIB_ARRAYSIZE, a.arraysize as i64)?;
                self.encode_ref(a.arrayof, encoder, ctx)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Enum(e) => {
                encoder.open_element(ELEM_TYPE)?;
                let meta = if dt.metatype == Metatype::Int {
                    Metatype::EnumInt
                } else {
                    Metatype::EnumUint
                };
                self.encode_basic(dt, meta, -1, encoder)?;
                for (val, name) in &e.namemap {
                    encoder.open_element(ELEM_VAL)?;
                    encoder.write_string(ATTRIB_NAME, name)?;
                    // Written signed (not unsigned as in C++) so that the signed read of
                    // `decodeEnum` accepts it in the packed format.
                    encoder.write_signed_integer(ATTRIB_VALUE, *val as i64)?;
                    encoder.close_element(ELEM_VAL)?;
                }
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Code(c) => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                if let Some(proto) = &c.proto {
                    ctx.protos.encode_prototype(proto.id, encoder, ctx.spaces)?;
                }
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Spacebase(s) => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                let spc = ctx.spaces.space(s.space);
                encoder.write_space_indexed(ATTRIB_SPACE, spc.index().0 as i32, spc.name())?;
                s.localframe.encode(encoder, ctx.spaces)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Struct(s) => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, dt.alignment, encoder)?;
                let (mut i1, mut i2) = (0, 0);
                while i1 < s.fields.len() && i2 < s.bitfields.len() {
                    if s.fields[i1].offset < s.bitfields[i2].bits.byte_offset {
                        self.encode_field(&s.fields[i1], encoder, ctx)?;
                        i1 += 1;
                    } else {
                        self.encode_bitfield(&s.bitfields[i2], encoder, ctx)?;
                        i2 += 1;
                    }
                }
                for f in &s.fields[i1..] {
                    self.encode_field(f, encoder, ctx)?;
                }
                for b in &s.bitfields[i2..] {
                    self.encode_bitfield(b, encoder, ctx)?;
                }
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::Union(u) => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, dt.alignment, encoder)?;
                for f in &u.fields {
                    self.encode_field(f, encoder, ctx)?;
                }
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::PartialStruct(_) => {
                // No override in C++: the generic description with just the basic properties
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::PartialUnion(p) => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, dt.metatype, -1, encoder)?;
                encoder.write_signed_integer(ATTRIB_OFFSET, p.offset as i64)?;
                self.encode_ref(p.container, encoder, ctx)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::PartialEnum(p) => {
                encoder.open_element(ELEM_TYPE)?;
                self.encode_basic(dt, Metatype::PartialEnum, -1, encoder)?;
                encoder.write_signed_integer(ATTRIB_OFFSET, p.offset as i64)?;
                self.encode_ref(p.parent, encoder, ctx)?;
                encoder.close_element(ELEM_TYPE)?;
            }
            DatatypeKind::PointerRel(r) => {
                encoder.open_element(ELEM_TYPE)?;
                // Override the metatype for the marshalled form
                self.encode_basic(dt, Metatype::PtrRel, -1, encoder)?;
                if r.ptr.wordsize != 1 {
                    encoder.write_unsigned_integer(ATTRIB_WORDSIZE, r.ptr.wordsize as u64)?;
                }
                self.encode_type(r.ptr.ptrto, encoder, ctx)?;
                self.encode_ref(r.parent, encoder, ctx)?;
                encoder.open_element(ELEM_OFF)?;
                encoder.write_signed_integer(ATTRIB_CONTENT, r.offset as i64)?;
                encoder.close_element(ELEM_OFF)?;
                encoder.close_element(ELEM_TYPE)?;
            }
        }
        Ok(())
    }

    /// Encode a structure or union field as a `<field>` element (`TypeField::encode`).
    fn encode_field<P: PrototypeCodec + ?Sized>(
        &self,
        field: &TypeField,
        encoder: &mut dyn Encoder,
        ctx: &EncodeContext<'_, P>,
    ) -> CoreResult<()> {
        encoder.open_element(ELEM_FIELD)?;
        encoder.write_string(ATTRIB_NAME, &field.name)?;
        encoder.write_signed_integer(ATTRIB_OFFSET, field.offset as i64)?;
        if field.ident != field.offset {
            encoder.write_signed_integer(ATTRIB_ID, field.ident as i64)?;
        }
        self.encode_ref(field.ty, encoder, ctx)?;
        encoder.close_element(ELEM_FIELD)?;
        Ok(())
    }

    /// Encode a structure bitfield as a `<bitfield>` element (`TypeBitField::encode`).
    fn encode_bitfield<P: PrototypeCodec + ?Sized>(
        &self,
        bitfield: &TypeBitField,
        encoder: &mut dyn Encoder,
        ctx: &EncodeContext<'_, P>,
    ) -> CoreResult<()> {
        encoder.open_element(ELEM_BITFIELD)?;
        encoder.write_string(ATTRIB_NAME, &bitfield.name)?;
        encoder.write_signed_integer(ATTRIB_OFFSET, bitfield.bits.byte_offset as i64)?;
        encoder.write_signed_integer(ATTRIB_SIZE, bitfield.bits.num_bits as i64)?;
        encoder.write_signed_integer(ATTRIB_FIRST, bitfield.bits.least_sig_bit as i64)?;
        // Not written by C++ `TypeBitField::encode`, whose `decode` then rejects the element
        // ("<bitfield> id attribute must not be empty"): written here so the pair round trips.
        encoder.write_signed_integer(ATTRIB_ID, bitfield.ident as i64)?;
        self.encode_ref(bitfield.ty, encoder, ctx)?;
        encoder.close_element(ELEM_BITFIELD)?;
        Ok(())
    }

    /// Encode all named data-types, in dependency order, as a `<typegrp>` element (`encode`).
    /// Anonymous data-types, and core types that would be saved by
    /// [`TypeFactory::encode_core_types`], are skipped.
    pub fn encode<P: PrototypeCodec + ?Sized>(
        &self,
        encoder: &mut dyn Encoder,
        ctx: &EncodeContext<'_, P>,
    ) -> CoreResult<()> {
        let deporder = self.dependent_order(); // Put types in correct order
        encoder.open_element(ELEM_TYPEGRP)?;
        for id in deporder {
            let dt = self.get(id);
            if dt.name.is_empty() {
                continue; // Don't save anonymous types
            }
            if dt.is_core_type() {
                // If this would be saved as a coretype
                let meta = dt.metatype;
                if meta != Metatype::Ptr
                    && meta != Metatype::Array
                    && meta != Metatype::Struct
                    && meta != Metatype::Union
                {
                    continue; // Don't save it here
                }
            }
            self.encode_type(id, encoder, ctx)?;
        }
        encoder.close_element(ELEM_TYPEGRP)?;
        Ok(())
    }

    /// Encode every core data-type (other than the derived pointer/array/struct/union ones) as a
    /// `<coretypes>` element (`encodeCoreTypes`).
    pub fn encode_core_types<P: PrototypeCodec + ?Sized>(
        &self,
        encoder: &mut dyn Encoder,
        ctx: &EncodeContext<'_, P>,
    ) -> CoreResult<()> {
        encoder.open_element(ELEM_CORETYPES)?;
        for id in self.iter() {
            let dt = self.get(id);
            if !dt.is_core_type() {
                continue;
            }
            let meta = dt.metatype;
            if meta == Metatype::Ptr
                || meta == Metatype::Array
                || meta == Metatype::Struct
                || meta == Metatype::Union
            {
                continue;
            }
            self.encode_type(id, encoder, ctx)?;
        }
        encoder.close_element(ELEM_CORETYPES)?;
        Ok(())
    }

    // ---- decode -------------------------------------------------------------------------

    /// Restore a data-type from an element: either `<type>`, `<typeref>`, `<void>` or `<def>`
    /// (`decodeType`).
    ///
    /// # Errors
    /// A decoder failure or an unresolvable `<typeref>`.
    pub fn decode_type<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<TypeId> {
        if decoder.peek_element()? == ELEM_TYPEREF.id {
            let elem = decoder.open_element()?;
            let mut newid: u64 = 0;
            let mut size: i32 = -1;
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_ID.id {
                    newid = decoder.read_unsigned_integer()?;
                } else if attrib == ATTRIB_SIZE.id {
                    // A "size" attribute indicates a "variable length" base
                    size = decoder.read_signed_integer()? as i32;
                }
            }
            let newname = decoder.read_string_with_id(ATTRIB_NAME)?;
            if newid == 0 {
                // If there was no id, use the name hash
                newid = hash_name(&newname);
            }
            let ct = self
                .find_by_id(&newname, newid, size)
                .ok_or_else(|| CoreError::low(format!("Unable to resolve type: {newname}")))?;
            decoder.close_element(elem)?;
            return Ok(ct);
        }
        self.decode_type_no_ref(decoder, false, ctx)
    }

    /// Restore a data-type from a `<def>` element describing a typedef (`decodeTypedef`).
    fn decode_typedef<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<TypeId> {
        let mut id: u64 = 0;
        let mut nm = String::new();
        let mut format = 0u32; // No forced display format by default
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_ID.id {
                id = decoder.read_unsigned_integer()?;
            } else if attrib == ATTRIB_NAME.id {
                nm = decoder.read_string()?;
            } else if attrib == ATTRIB_FORMAT.id {
                format = encode_integer_format(&decoder.read_string()?)?;
            }
        }
        if id == 0 {
            // Its possible the typedef is a builtin
            id = hash_name(&nm); // There must be some kind of id
        }
        let defed = self.decode_type(decoder, ctx)?;
        if self.get(defed).is_variable_length() {
            id = hash_size(id, self.get(defed).size);
        }
        let meta = self.get(defed).metatype;
        if meta == Metatype::Struct || meta == Metatype::Union {
            // Its possible that a typedef of a struct/union is recursively defined, in which
            // case an incomplete version may already be in the container
            if let Some(prev) = self.find_by_id_local(&nm, id) {
                if Some(defed) != self.get(prev).typedef_imm {
                    return Err(CoreError::low(format!(
                        "Trying to create typedef of existing type: {}",
                        self.get(prev).name
                    )));
                }
                let (size, alignment, flags) = {
                    let d = self.get(defed);
                    (d.size, d.alignment, d.flags)
                };
                match (self.get(prev).as_struct(), self.get(defed).as_struct()) {
                    (Some(ps), Some(ds)) => {
                        if ps.fields.len() != ds.fields.len() {
                            let (f, b) = (ds.fields.clone(), ds.bitfields.clone());
                            self.set_fields_struct(f, b, prev, size, alignment, flags)?;
                        }
                    }
                    _ => {
                        if let (Some(pu), Some(du)) =
                            (self.get(prev).as_union(), self.get(defed).as_union())
                        {
                            if pu.fields.len() != du.fields.len() {
                                let f = du.fields.clone();
                                self.set_fields_union(f, prev, size, alignment, flags)?;
                            }
                        }
                    }
                }
                return Ok(prev);
            }
        }
        self.get_typedef(defed, &nm, id, format)
    }

    /// Restore a structure or union field from a `<field>` element (`TypeField(decoder,typegrp)`).
    fn decode_field<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<TypeField> {
        let elem = decoder.open_element_with_id(ELEM_FIELD)?;
        let mut ident: i32 = -1;
        let mut offset: i32 = -1;
        let mut name = String::new();
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_NAME.id {
                name = decoder.read_string()?;
            } else if attrib == ATTRIB_OFFSET.id {
                offset = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_ID.id {
                ident = decoder.read_signed_integer()? as i32;
            }
        }
        let ty = self.decode_type(decoder, ctx)?;
        if name.is_empty() {
            return Err(CoreError::low("name attribute must not be empty in <field> tag"));
        }
        if offset < 0 {
            return Err(CoreError::low("offset attribute invalid for <field> tag"));
        }
        if ident < 0 {
            ident = offset; // By default the id is the offset
        }
        decoder.close_element(elem)?;
        Ok(TypeField { ident, offset, name, ty })
    }

    /// Restore a structure bitfield from a `<bitfield>` element (`TypeBitField(decoder,
    /// typegrp)`).
    fn decode_bitfield_element<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<TypeBitField> {
        let mut ident: i32 = -1;
        let mut name = String::new();
        let mut bits = crate::decompiler::core::address::BitRange::default();
        let elem = decoder.open_element_with_id(ELEM_BITFIELD)?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_NAME.id {
                name = decoder.read_string()?;
            } else if attrib == ATTRIB_ID.id {
                ident = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_OFFSET.id {
                bits.byte_offset = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_SIZE.id {
                bits.num_bits = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_FIRST.id {
                bits.least_sig_bit = decoder.read_signed_integer()? as i32;
            }
        }
        let ty = self.decode_type(decoder, ctx)?;
        if name.is_empty() {
            return Err(CoreError::low("<bitfield> name attribute must not be empty"));
        }
        if ident < 0 {
            return Err(CoreError::low("<bitfield> id attribute must not be empty"));
        }
        if bits.byte_offset < 0 || bits.least_sig_bit < 0 || bits.num_bits < 0 {
            return Err(CoreError::low("<bitfield> missing offset/size/first attributes"));
        }
        bits.byte_size = (bits.least_sig_bit + bits.num_bits + 7) / 8;
        decoder.close_element(elem)?;
        bits.is_big_endian = self.environment().big_endian;
        Ok(TypeBitField { name, ty, bits, ident })
    }

    /// Decode a single field of the structure `ts` being built, check for errors, and accumulate
    /// size and alignment (`TypeStruct::decodeField`). An overlapping field is thrown out with a
    /// warning.
    fn decode_struct_field<P: PrototypeCodec + ?Sized>(
        &mut self,
        ts: &mut Datatype,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
        accum: &mut FieldAccum,
    ) -> CoreResult<()> {
        let cur = self.decode_field(decoder, ctx)?;
        let fty = self.get(cur.ty);
        if fty.metatype() == Metatype::Void {
            return Err(CoreError::low(format!("Bad field data-type for structure: {}", ts.name)));
        }
        if cur.offset < accum.last_off {
            return Err(CoreError::low("Fields are out of order"));
        }
        if cur.offset < accum.calc_size {
            accum.warning = if accum.warning.is_empty() {
                format!("Struct \"{}\": ignoring overlapping field \"{}\"", ts.name, cur.name)
            } else {
                format!("Struct \"{}\": ignoring multiple overlapping fields", ts.name)
            };
            return Ok(()); // Throw out the overlapping field
        }
        if fty.has_bitfields() {
            ts.flags |= fl::HAS_BITFIELDS;
        }
        accum.last_off = cur.offset;
        accum.calc_size = cur.offset.wrapping_add(fty.size());
        if accum.calc_size > ts.size {
            return Err(CoreError::low(format!(
                "Field {} does not fit in structure {}",
                cur.name, ts.name
            )));
        }
        let cur_align = fty.alignment();
        if cur_align > accum.calc_align {
            accum.calc_align = cur_align;
        }
        if let DatatypeKind::Struct(s) = &mut ts.kind {
            s.fields.push(cur);
        }
        Ok(())
    }

    /// Decode a single bit-field of the structure `ts` being built, check for errors, and
    /// accumulate size and alignment (`TypeStruct::decodeBitField`). A bit-field that is a whole
    /// number of bytes becomes an ordinary field.
    fn decode_struct_bitfield<P: PrototypeCodec + ?Sized>(
        &mut self,
        ts: &mut Datatype,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
        accum: &mut FieldAccum,
    ) -> CoreResult<()> {
        let mut cur = self.decode_bitfield_element(decoder, ctx)?;
        if cur.name.is_empty() {
            return Err(CoreError::low(format!("Bad bitfield name for structure: {}", ts.name)));
        }
        let meta = self.get(cur.ty).metatype();
        if meta != Metatype::Int
            && meta != Metatype::Uint
            && meta != Metatype::Bool
            && meta != Metatype::EnumInt
            && meta != Metatype::EnumUint
        {
            return Err(CoreError::low(format!(
                "Non integer data-type for bitfield \"{}\" in structure: {}",
                cur.name, ts.name
            )));
        }
        if cur.bits.byte_offset < accum.last_off {
            return Err(CoreError::low(format!(
                "Bitfields are out of order in structure: {}",
                ts.name
            )));
        }
        let DatatypeKind::Struct(sdata) = &mut ts.kind else {
            return Err(CoreError::low("Decoding bitfields of a non-structure"));
        };
        if cur.bits.byte_offset < accum.calc_size {
            let overlaps = match sdata.bitfields.last() {
                None => true,
                Some(prev) => prev.bits.overlap_test(&cur.bits) != -1,
            };
            if overlaps {
                accum.warning = if accum.warning.is_empty() {
                    format!(
                        "Struct \"{}\": ignoring overlapping bit field \"{}\"",
                        ts.name, cur.name
                    )
                } else {
                    format!("Struct \"{}\": ignoring multiple overlapping fields", ts.name)
                };
                return Ok(()); // Throw out the overlapping field
            }
        }
        accum.last_off = cur.bits.byte_offset;
        accum.calc_size = cur.bits.byte_offset + cur.bits.byte_size;
        if accum.calc_size > ts.size {
            return Err(CoreError::low(format!(
                "Bitfield {} does not fit in structure {}",
                cur.name, ts.name
            )));
        }
        if cur.bits.is_byte_range() {
            cur.bits.minimize_container();
            let mut dt = cur.ty;
            if self.get(dt).size() != cur.bits.byte_size {
                let mut meta = self.get(dt).metatype();
                if meta != Metatype::Int && meta != Metatype::Uint {
                    meta = Metatype::Unknown;
                }
                dt = self.get_base(cur.bits.byte_size, meta)?;
            }
            let DatatypeKind::Struct(sdata) = &mut ts.kind else { unreachable!() };
            sdata.fields.push(TypeField {
                ident: cur.bits.byte_offset,
                offset: cur.bits.byte_offset,
                name: cur.name,
                ty: dt,
            });
        } else {
            sdata.bitfields.push(cur);
        }
        Ok(())
    }

    /// Read the children of the structure element describing each field (`TypeStruct::
    /// decodeFields`). Alignment is calculated from the fields unless already positive. The
    /// fields must be in order, fit within the size, have a valid name, and have a valid
    /// data-type, or an error is returned. Any fields that overlap their previous field are
    /// thrown out and a warning message is returned.
    fn decode_struct_fields<P: PrototypeCodec + ?Sized>(
        &mut self,
        ts: &mut Datatype,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<String> {
        let mut accum =
            FieldAccum { last_off: -1, calc_size: 0, calc_align: 1, warning: String::new() };
        loop {
            let el = decoder.peek_element()?;
            if el == 0 {
                break;
            }
            if el == ELEM_FIELD.id {
                self.decode_struct_field(ts, decoder, ctx, &mut accum)?;
            } else if el == ELEM_BITFIELD.id {
                self.decode_struct_bitfield(ts, decoder, ctx, &mut accum)?;
            } else {
                return Err(CoreError::low("Expecting <field> or <bitfield>"));
            }
        }
        if ts.size == 0 {
            // Old way to indicate an incomplete structure
            ts.flags |= fl::TYPE_INCOMPLETE;
        }
        let (nfields, nbits, single) = {
            let s = ts.as_struct().expect("a structure being decoded");
            (s.fields.len(), s.bitfields.len(), s.fields.first().map(|f| f.ty))
        };
        if nfields > 0 || nbits > 0 {
            ts.mark_complete(); // If we have fields, mark as complete
        }
        if nbits > 0 {
            ts.flags |= fl::HAS_BITFIELDS;
        }
        if nfields == 1 {
            // A single field that fills the whole structure needs special resolution
            if single.is_some_and(|t| self.get(t).size() == ts.size) {
                ts.flags |= fl::NEEDS_RESOLUTION;
            }
        }
        if ts.alignment < 1 {
            ts.alignment = accum.calc_align;
        }
        ts.align_size = calc_align_size(ts.size, ts.alignment);
        Ok(accum.warning)
    }

    /// Read the children of a union element describing each field (`TypeUnion::decodeFields`).
    fn decode_union_fields<P: PrototypeCodec + ?Sized>(
        &mut self,
        tu: &mut Datatype,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<()> {
        let mut calc_align = 1;
        while decoder.peek_element()? != 0 {
            let field = self.decode_field(decoder, ctx)?;
            let fty = self.get(field.ty);
            if field.offset.wrapping_add(fty.size()) > tu.size {
                return Err(CoreError::low(format!(
                    "Field {} does not fit in union {}",
                    field.name, tu.name
                )));
            }
            let cur_align = fty.alignment();
            if cur_align > calc_align {
                calc_align = cur_align;
            }
            if let DatatypeKind::Union(u) = &mut tu.kind {
                u.fields.push(field);
            }
        }
        if tu.size == 0 {
            // Old way to indicate union is incomplete
            tu.flags |= fl::TYPE_INCOMPLETE;
        }
        if tu.as_union().is_some_and(|u| !u.fields.is_empty()) {
            tu.mark_complete(); // If we have fields, the union is complete
        }
        if tu.alignment < 1 {
            tu.alignment = calc_align;
        }
        tu.align_size = calc_align_size(tu.size, tu.alignment);
        Ok(())
    }

    /// Restore a structure from a `<type>` element, creating a stub first if necessary to deal
    /// with recursive definitions (`decodeStruct`).
    fn decode_struct<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        forcecore: bool,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<TypeId> {
        let mut ts = Datatype::new_struct();
        ts.decode_basic(decoder)?;
        if forcecore {
            ts.flags |= fl::CORETYPE;
        }
        let ct = match self.find_by_id_local(&ts.name, ts.id) {
            None => self.find_add(ts.clone())?, // Create stub to allow recursive definitions
            Some(ct) => {
                if self.get(ct).metatype != Metatype::Struct {
                    return Err(CoreError::low(format!("Trying to redefine type: {}", ts.name)));
                }
                ct
            }
        };
        let warning = self.decode_struct_fields(&mut ts, decoder, ctx)?;
        if !self.get(ct).is_incomplete() {
            // Structure of this name was already present
            if compare_dependency(self.get(ct), &ts) != 0 {
                return Err(CoreError::low(format!("Redefinition of structure: {}", ts.name)));
            }
        } else {
            // If structure is a placeholder stub, define it now by copying fields
            let (fields, bitfields) = match ts.as_struct() {
                Some(s) => (s.fields.clone(), s.bitfields.clone()),
                None => (Vec::new(), Vec::new()),
            };
            self.set_fields_struct(fields, bitfields, ct, ts.size, ts.alignment, ts.flags)?;
        }
        if !warning.is_empty() {
            self.insert_warning(ct, warning)?;
        }
        self.resolve_incomplete_typedefs()?;
        Ok(ct)
    }

    /// Restore a union from a `<type>` element, creating a stub first if necessary to deal with
    /// recursive definitions (`decodeUnion`).
    fn decode_union<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        forcecore: bool,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<TypeId> {
        let mut tu = Datatype::new_union();
        tu.decode_basic(decoder)?;
        if forcecore {
            tu.flags |= fl::CORETYPE;
        }
        let ct = match self.find_by_id_local(&tu.name, tu.id) {
            None => self.find_add(tu.clone())?, // Create stub to allow recursive definitions
            Some(ct) => {
                if self.get(ct).metatype != Metatype::Union {
                    return Err(CoreError::low(format!("Trying to redefine type: {}", tu.name)));
                }
                ct
            }
        };
        self.decode_union_fields(&mut tu, decoder, ctx)?;
        if !self.get(ct).is_incomplete() {
            // Union of this name was already present
            if compare_dependency(self.get(ct), &tu) != 0 {
                return Err(CoreError::low(format!("Redefinition of union: {}", tu.name)));
            }
        } else {
            let fields = tu.as_union().map(|u| u.fields.clone()).unwrap_or_default();
            self.set_fields_union(fields, ct, tu.size, tu.alignment, tu.flags)?;
        }
        self.resolve_incomplete_typedefs()?;
        Ok(ct)
    }

    /// Restore an enumeration from a `<type>` element (`decodeEnum`).
    fn decode_enum(&mut self, decoder: &dyn Decoder, forcecore: bool) -> CoreResult<TypeId> {
        let mut te = Datatype::new_enum(1, Metatype::EnumInt, "")?; // metatype and size are replaced
        te.decode_basic(decoder)?;
        te.metatype = if te.metatype == Metatype::EnumInt { Metatype::Int } else { Metatype::Uint };
        let mut nmap = std::collections::BTreeMap::new();
        let mut warning = String::new();
        loop {
            let child = decoder.open_element()?;
            if child == 0 {
                break;
            }
            let mut val: u64 = 0;
            let mut nm = String::new();
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_VALUE.id {
                    let valsign = decoder.read_signed_integer()?; // Value might be negative
                    val = (valsign as u64) & crate::decompiler::core::address::calc_mask(te.size);
                } else if attrib == ATTRIB_NAME.id {
                    nm = decoder.read_string()?;
                }
            }
            if nm.is_empty() {
                return Err(CoreError::low(format!(
                    "{}: TypeEnum field missing name attribute",
                    te.name
                )));
            }
            if nmap.contains_key(&val) {
                if warning.is_empty() {
                    warning = format!("Enum \"{}\": Some values do not have unique names", te.name);
                }
            } else {
                nmap.insert(val, nm);
            }
            decoder.close_element(child)?;
        }
        if let DatatypeKind::Enum(e) = &mut te.kind {
            e.namemap = nmap;
        }
        if forcecore {
            te.flags |= fl::CORETYPE;
        }
        let res = self.find_add(te)?;
        if !warning.is_empty() {
            self.insert_warning(res, warning)?;
        }
        Ok(res)
    }

    /// Restore a code data-type, creating a stub first so that recursive definitions work
    /// (`decodeCode`).
    fn decode_code<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        is_constructor: bool,
        is_destructor: bool,
        forcecore: bool,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<TypeId> {
        let mut tc = Datatype::new_code();
        // decodeStub
        if decoder.peek_element()? != 0 {
            // Traditionally a <prototype> tag implies variable length, without a "varlength"
            // attribute
            tc.flags |= fl::VARIABLE_LENGTH;
        }
        tc.decode_basic(decoder)?;
        if tc.metatype != Metatype::Code {
            return Err(CoreError::low("Expecting metatype=\"code\""));
        }
        if forcecore {
            tc.flags |= fl::CORETYPE;
        }
        let ct = match self.find_by_id_local(&tc.name, tc.id) {
            None => self.find_add(tc.clone())?, // Create stub to allow recursive definitions
            Some(ct) => {
                if self.get(ct).metatype != Metatype::Code {
                    return Err(CoreError::low(format!("Trying to redefine type: {}", tc.name)));
                }
                ct
            }
        };
        // decodePrototype
        if decoder.peek_element()? != 0 {
            let void_type = self.get_type_void()?;
            let proto = ctx.protos.decode_prototype(
                decoder,
                ctx.spaces,
                self,
                is_constructor,
                is_destructor,
                void_type,
            )?;
            if let DatatypeKind::Code(c) = &mut tc.kind {
                c.proto = Some(proto);
            }
        }
        tc.mark_complete();
        if !self.get(ct).is_incomplete() {
            // Code data-type of this name was already present
            if compare_dependency(self.get(ct), &tc) != 0 {
                return Err(CoreError::low(format!(
                    "Redefinition of code data-type: {}",
                    tc.name
                )));
            }
        } else {
            // If there was a placeholder stub
            let proto = tc.as_code().and_then(|c| c.proto.clone());
            self.set_prototype(proto, ct, tc.flags)?;
        }
        self.resolve_incomplete_typedefs()?;
        Ok(ct)
    }

    /// Run through typedefs that were initially defined on incomplete data-types. If the
    /// data-type is now complete, copy the fields or prototype into the typedef and remove it
    /// from the list (`resolveIncompleteTypedefs`).
    pub fn resolve_incomplete_typedefs(&mut self) -> CoreResult<()> {
        let mut i = 0;
        while i < self.incomplete_typedefs().len() {
            let dt = self.incomplete_typedefs()[i];
            let Some(defed) = self.get(dt).typedef_imm else {
                i += 1;
                continue;
            };
            if self.get(defed).is_incomplete() {
                i += 1;
                continue;
            }
            let (size, alignment, flags) = {
                let d = self.get(defed);
                (d.size, d.alignment, d.flags)
            };
            match self.get(dt).metatype {
                Metatype::Struct => {
                    let (f, b) = match self.get(defed).as_struct() {
                        Some(s) => (s.fields.clone(), s.bitfields.clone()),
                        None => return Err(CoreError::low("Typedef of a non-structure structure")),
                    };
                    self.set_fields_struct(f, b, dt, size, alignment, flags)?;
                    self.incomplete_typedefs_mut().remove(i);
                }
                Metatype::Union => {
                    let f = match self.get(defed).as_union() {
                        Some(u) => u.fields.clone(),
                        None => return Err(CoreError::low("Typedef of a non-union union")),
                    };
                    self.set_fields_union(f, dt, size, alignment, flags)?;
                    self.incomplete_typedefs_mut().remove(i);
                }
                Metatype::Code => {
                    let proto = self.get(defed).as_code().and_then(|c| c.proto.clone());
                    self.set_prototype(proto, dt, flags)?;
                    self.incomplete_typedefs_mut().remove(i);
                }
                _ => i += 1,
            }
        }
        Ok(())
    }

    /// Restore a data-type from a `<type>` element; not for `<typeref>` (`decodeTypeNoRef`).
    /// The new data-type is added to this factory. `forcecore` labels it a core type.
    ///
    /// # Errors
    /// A decoder failure, or a malformed or inconsistent description.
    pub fn decode_type_no_ref<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        forcecore: bool,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<TypeId> {
        let elem = decoder.open_element()?;
        if elem == ELEM_VOID.id {
            let ct = self.get_type_void()?; // Automatically a coretype
            decoder.close_element(elem)?;
            return Ok(ct);
        }
        if elem == ELEM_DEF.id {
            let ct = self.decode_typedef(decoder, ctx)?;
            decoder.close_element(elem)?;
            return Ok(ct);
        }
        let meta = Metatype::from_name(&decoder.read_string_with_id(ATTRIB_METATYPE)?)?;
        let ct = match meta {
            Metatype::Ptr => {
                let mut tp = Datatype::raw(0, -1, Metatype::Ptr, DatatypeKind::Base)?;
                tp.decode_basic(decoder)?;
                decoder.rewind_attributes();
                let mut wordsize = 1u32;
                let mut space = None;
                loop {
                    let attrib = decoder.get_next_attribute_id()?;
                    if attrib == 0 {
                        break;
                    }
                    if attrib == ATTRIB_WORDSIZE.id {
                        wordsize = decoder.read_unsigned_integer()? as u32;
                    } else if attrib == ATTRIB_SPACE.id {
                        space = Some(ctx.spaces.decode_space_ref(decoder)?);
                    }
                }
                let ptrto = self.decode_type(decoder, ctx)?;
                let mut ptr = Datatype::new_pointer(tp.size, ptrto, self.get(ptrto), wordsize)?;
                ptr.copy_basic_properties(&tp);
                if let DatatypeKind::Pointer(p) = &mut ptr.kind {
                    p.space = space;
                }
                // calcSubmeta ran in the constructor; a named pointer does not inherit
                if !ptr.name.is_empty() {
                    ptr.flags = tp.flags;
                    ptr.calc_pointer_submeta(self.get(ptrto));
                }
                if forcecore {
                    ptr.flags |= fl::CORETYPE;
                }
                self.calc_truncate_value(&mut ptr)?;
                self.find_add(ptr)?
            }
            Metatype::Array => {
                let mut ta = Datatype::raw(0, -1, Metatype::Array, DatatypeKind::Base)?;
                ta.decode_basic(decoder)?;
                let mut arraysize: i32 = -1;
                decoder.rewind_attributes();
                loop {
                    let attrib = decoder.get_next_attribute_id()?;
                    if attrib == 0 {
                        break;
                    }
                    if attrib == ATTRIB_ARRAYSIZE.id {
                        arraysize = decoder.read_signed_integer()? as i32;
                    }
                }
                let arrayof = self.decode_type(decoder, ctx)?;
                let el = self.get(arrayof);
                if arraysize <= 0 || arraysize.wrapping_mul(el.align_size) != ta.size {
                    return Err(CoreError::low(format!("Bad size for array of type {}", el.name)));
                }
                ta.alignment = el.alignment;
                ta.kind = DatatypeKind::Array(super::datatype::ArrayData { arrayof, arraysize });
                if arraysize == 1 {
                    ta.flags |= fl::NEEDS_RESOLUTION; // Array of size 1 needs special treatment
                }
                if forcecore {
                    ta.flags |= fl::CORETYPE;
                }
                self.find_add(ta)?
            }
            Metatype::EnumInt | Metatype::EnumUint => self.decode_enum(decoder, forcecore)?,
            Metatype::Spacebase => {
                let mut tsb = Datatype::raw(0, 1, Metatype::Spacebase, DatatypeKind::Base)?;
                tsb.decode_basic(decoder)?;
                let space = ctx.spaces.decode_space_ref_with_id(decoder, ATTRIB_SPACE)?;
                let localframe = Address::decode(decoder, ctx.spaces, ctx.regs)?;
                tsb.kind = DatatypeKind::Spacebase(SpacebaseData { space, localframe });
                if forcecore {
                    tsb.flags |= fl::CORETYPE;
                }
                self.find_add(tsb)?
            }
            Metatype::Code => self.decode_code(decoder, false, false, forcecore, ctx)?,
            Metatype::Void => {
                let mut tv = Datatype::new_void();
                tv.flags = fl::CORETYPE;
                tv.id = 0;
                loop {
                    let attrib = decoder.get_next_attribute_id()?;
                    if attrib == 0 {
                        break;
                    }
                    if attrib == ATTRIB_ID.id {
                        tv.id = decoder.read_unsigned_integer()?;
                    }
                }
                self.find_add(tv)?
            }
            Metatype::Struct => self.decode_struct(decoder, forcecore, ctx)?,
            Metatype::Union => self.decode_union(decoder, forcecore, ctx)?,
            Metatype::PtrRel => {
                let mut tp = Datatype::raw(0, -1, Metatype::Ptr, DatatypeKind::Base)?;
                tp.flags |= fl::IS_PTRREL;
                tp.decode_basic(decoder)?;
                tp.metatype = Metatype::Ptr; // Don't use PtrRel internally
                decoder.rewind_attributes();
                let mut wordsize = 1u32;
                let mut space = None;
                loop {
                    let attrib = decoder.get_next_attribute_id()?;
                    if attrib == 0 {
                        break;
                    }
                    if attrib == ATTRIB_WORDSIZE.id {
                        wordsize = decoder.read_unsigned_integer()? as u32;
                    } else if attrib == ATTRIB_SPACE.id {
                        space = Some(ctx.spaces.decode_space_ref(decoder)?);
                    }
                }
                let ptrto = self.decode_type(decoder, ctx)?;
                let parent = self.decode_type(decoder, ctx)?;
                let sub_id = decoder.open_element_with_id(ELEM_OFF)?;
                let offset = decoder.read_signed_integer_with_id(ATTRIB_CONTENT)? as i32;
                decoder.close_element(sub_id)?;
                if offset == 0 {
                    return Err(CoreError::low(
                        "For metatype=\"ptrstruct\", <off> tag must not be zero",
                    ));
                }
                tp.submeta = super::metatype::SubMetatype::PtrRel;
                tp.kind = DatatypeKind::PointerRel(PointerRelData {
                    ptr: PointerData { ptrto, space, truncate: None, wordsize },
                    stripped: None,
                    parent,
                    offset,
                });
                if tp.name.is_empty() {
                    // If the data-type is not named it is considered ephemeral
                    self.mark_ephemeral(&mut tp)?;
                }
                if forcecore {
                    tp.flags |= fl::CORETYPE;
                }
                self.find_add(tp)?
            }
            Metatype::PartialUnion
            | Metatype::PartialStruct
            | Metatype::PartialEnum
            | Metatype::Float
            | Metatype::Bool
            | Metatype::Uint
            | Metatype::Int
            | Metatype::Unknown => {
                let mut special: Option<Datatype> = None;
                loop {
                    let attrib = decoder.get_next_attribute_id()?;
                    if attrib == 0 {
                        break;
                    }
                    if attrib == ATTRIB_CHAR.id && decoder.read_bool()? {
                        let name = decoder.read_string_with_id(ATTRIB_NAME)?;
                        let mut tc = Datatype::new_char(&name);
                        decoder.rewind_attributes();
                        tc.decode_basic(decoder)?;
                        tc.submeta = if tc.metatype == Metatype::Int {
                            super::metatype::SubMetatype::IntChar
                        } else {
                            super::metatype::SubMetatype::UintChar
                        };
                        special = Some(tc);
                        break;
                    } else if attrib == ATTRIB_UTF.id && decoder.read_bool()? {
                        let mut tu = Datatype::raw(0, -1, Metatype::Int, DatatypeKind::Unicode)?;
                        decoder.rewind_attributes();
                        tu.decode_basic(decoder)?;
                        // Get endianness flag from architecture, rather than specific type encoding
                        tu.set_unicode_flags();
                        tu.submeta = if tu.metatype == Metatype::Int {
                            super::metatype::SubMetatype::IntUnicode
                        } else {
                            super::metatype::SubMetatype::UintUnicode
                        };
                        special = Some(tu);
                        break;
                    }
                }
                let mut dt = match special {
                    Some(dt) => dt,
                    None => {
                        decoder.rewind_attributes();
                        let mut tb = Datatype::new_base(0, Metatype::Unknown)?;
                        tb.decode_basic(decoder)?;
                        tb
                    }
                };
                if forcecore {
                    dt.flags |= fl::CORETYPE;
                }
                self.find_add(dt)?
            }
        };
        decoder.close_element(elem)?;
        Ok(ct)
    }

    /// Scan the elements of a `<typegrp>`, parsing the data-types into this factory (`decode`).
    pub fn decode<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_TYPEGRP)?;
        while decoder.peek_element()? != 0 {
            self.decode_type_no_ref(decoder, false, ctx)?;
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// Parse the data-types of a `<coretypes>` element into this container, which is cleared
    /// first, then cache the common types (`decodeCoreTypes`).
    pub fn decode_core_types<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        ctx: &mut DecodeContext<'_, P>,
    ) -> CoreResult<()> {
        self.clear(); // Make sure this routine flushes
        let elem = decoder.open_element_with_id(ELEM_CORETYPES)?;
        while decoder.peek_element()? != 0 {
            self.decode_type_no_ref(decoder, true, ctx)?;
        }
        decoder.close_element(elem)?;
        self.cache_core_types();
        Ok(())
    }

    /// Recover the sizes relevant to this container (`int`, `long`, pointer, `char`, `wchar_t` and
    /// the size-to-alignment map) from a `<data_organization>` element
    /// (`decodeDataOrganization`).
    pub fn decode_data_organization(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        use crate::program::model::pcode::ids::ATTRIB_VALUE as VALUE;
        let elem = decoder.open_element_with_id(ELEM_DATA_ORGANIZATION)?;
        loop {
            let sub = decoder.open_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_INTEGER_SIZE.id {
                self.set_size_of_int(decoder.read_signed_integer_with_id(VALUE)? as i32);
            } else if sub == ELEM_LONG_SIZE.id {
                self.set_size_of_long(decoder.read_signed_integer_with_id(VALUE)? as i32);
            } else if sub == ELEM_POINTER_SIZE.id {
                self.set_size_of_pointer(decoder.read_signed_integer_with_id(VALUE)? as i32);
            } else if sub == ELEM_CHAR_SIZE.id {
                self.set_size_of_char(decoder.read_signed_integer_with_id(VALUE)? as i32);
            } else if sub == ELEM_WCHAR_SIZE.id {
                self.set_size_of_wchar(decoder.read_signed_integer_with_id(VALUE)? as i32);
            } else if sub == ELEM_SIZE_ALIGNMENT_MAP.id {
                self.decode_alignment_map(decoder)?;
            } else {
                decoder.close_element_skipping(sub)?;
                continue;
            }
            decoder.close_element(sub)?;
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// Recover the map from data-type size to preferred alignment from the `<entry>` children of
    /// an open `<size_alignment_map>` element (`decodeAlignmentMap`).
    ///
    /// # Errors
    /// The map has no entries.
    fn decode_alignment_map(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let mut entries: Vec<(i32, i32)> = Vec::new();
        loop {
            let map_id = decoder.peek_element()?;
            if map_id != ELEM_ENTRY.id {
                break;
            }
            let map_id = decoder.open_element()?;
            let sz = decoder.read_signed_integer_with_id(ATTRIB_SIZE)? as i32;
            let val = decoder.read_signed_integer_with_id(ATTRIB_ALIGNMENT)? as i32;
            entries.push((sz, val));
            decoder.close_element(map_id)?;
        }
        self.set_size_alignment_entries(&entries)
    }

    /// Set the map from data-type size to preferred alignment from `(size, alignment)` entries, as
    /// `decodeAlignmentMap` builds it: the sizes between two entries take the alignment of the
    /// nearest smaller one.
    ///
    /// # Errors
    /// There are no entries.
    pub fn set_size_alignment_entries(&mut self, entries: &[(i32, i32)]) -> CoreResult<()> {
        let mut map: Vec<i32> = Vec::new();
        for &(sz, val) in entries {
            let sz = sz as usize;
            while map.len() <= sz {
                map.push(-1);
            }
            map[sz] = val;
        }
        if map.is_empty() {
            return Err(CoreError::low("Alignment map empty"));
        }
        map[0] = 1;
        let mut cur_align = 1;
        for entry in map.iter_mut().skip(1) {
            if *entry == -1 {
                *entry = cur_align; // Copy alignment from nearest explicitly set value
            } else {
                cur_align = *entry;
            }
        }
        self.set_align_map(map);
        Ok(())
    }

    /// Recover the default enumeration size and metatype from an `<enum>` element
    /// (`parseEnumConfig`). These values are only used by the internal C parser.
    pub fn parse_enum_config(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_ENUM)?;
        let size = decoder.read_signed_integer_with_id(ATTRIB_SIZE)? as i32;
        let meta = if decoder.read_bool_with_id(ATTRIB_SIGNED)? {
            Metatype::EnumInt
        } else {
            Metatype::EnumUint
        };
        self.set_enum_config(size, meta);
        decoder.close_element(elem)?;
        Ok(())
    }
}

impl Datatype {
    /// Copy the properties a freshly decoded `<type>` carries (`decodeBasic`) onto a type that was
    /// then built with its kind-specific constructor.
    pub(super) fn copy_basic_properties(&mut self, decoded: &Datatype) {
        self.id = decoded.id;
        self.name = decoded.name.clone();
        self.display_name = decoded.display_name.clone();
        self.alignment = decoded.alignment;
        self.align_size = decoded.align_size;
        self.flags |= decoded.flags;
    }
}
