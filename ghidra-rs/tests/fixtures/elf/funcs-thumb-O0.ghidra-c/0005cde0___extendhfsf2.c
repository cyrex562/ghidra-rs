
/* WARNING: Unknown calling convention */

f32 __extendhfsf2(f16 a)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 result@[???] */
  uVar1 = (ushort)a & 0x7fff;
  if ((uVar1 - 0x400 & 0xffff) >> 0xb < 0xf) {
    return (f32)(uVar1 * 0x2000 + 0x38000000 | ((ushort)a & 0x8000) << 0x10);
  }
  if (0x7bff < uVar1) {
    return (f32)(uVar1 << 0xd | 0x7f800000 | ((ushort)a & 0x8000) << 0x10);
  }
  if (ABS(a) == FLOAT_UNKNOWN) {
    return (f32)(((ushort)a & 0x8000) << 0x10);
  }
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
  uVar2 = LZCOUNT(uVar1 << 0x10) + 0x1bU & 0x1f;
  return (f32)(uVar1 << uVar2 + 0xd ^ 0x800000 | uVar2 * -0x800000 + 0x38800000 |
              ((ushort)a & 0x8000) << 0x10);
}

