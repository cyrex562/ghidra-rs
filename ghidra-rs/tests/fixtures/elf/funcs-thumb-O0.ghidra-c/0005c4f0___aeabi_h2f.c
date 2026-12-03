
u32 __aeabi_h2f(u16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = (uint)a;
                    /* Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???] */
  uVar2 = uVar1 & 0x7fff;
  if ((uVar2 - 0x400 & 0xffff) >> 0xb < 0xf) {
    return uVar2 * 0x2000 + 0x38000000 | (uVar1 & 0x8000) << 0x10;
  }
  if (0x7bff < uVar2) {
    return uVar2 << 0xd | 0x7f800000 | (uVar1 & 0x8000) << 0x10;
  }
  if ((a & 0x7fff) == 0) {
    return (uVar1 & 0x8000) << 0x10;
  }
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
  uVar3 = LZCOUNT(uVar2 << 0x10) + 0x1bU & 0x1f;
  return uVar2 << uVar3 + 0xd ^ 0x800000 | uVar3 * -0x800000 + 0x38800000 | (uVar1 & 0x8000) << 0x10
  ;
}

