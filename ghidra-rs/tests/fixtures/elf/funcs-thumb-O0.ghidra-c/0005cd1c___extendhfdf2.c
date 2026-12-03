
/* WARNING: Unknown calling convention */

f64 __extendhfdf2(f16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = (uint)(ushort)a;
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u64 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u64 result@[???] */
  uVar1 = uVar3 & 0x7fff;
  if ((uVar1 - 0x400 & 0xffff) >> 0xb < 0xf) {
    uVar1 = uVar1 * 0x400 + 0x3f000000;
  }
  else {
    if (uVar1 < 0x7c00) {
      if (ABS(a) == FLOAT_UNKNOWN) {
        return (f64)((ulonglong)((uVar3 & 0x8000) << 0x10) << 0x20);
      }
                    /* Unresolved local var: u32 resultExponent@[???]
                       Unresolved local var: u32 scale@[???] */
      uVar2 = LZCOUNT(uVar1 << 0x10) + 0x1bU & 0x1f;
      return (f64)((ulonglong)
                   (uVar1 << uVar2 + 10 ^ 0x100000 | (0x3f1 - uVar2) * 0x100000 |
                   (uVar3 & 0x8000) << 0x10) << 0x20);
    }
    uVar1 = uVar1 << 10 | 0x7ff00000;
  }
  return (f64)((ulonglong)(uVar1 | (uVar3 & 0x8000) << 0x10) << 0x20);
}

