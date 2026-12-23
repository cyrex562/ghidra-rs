
f64 __extendhfdf2(u16 a)

{
  uint uVar1;
  ulonglong uVar2;
  undefined6 in_register_00000018;
  ulonglong uVar3;
  uint uVar4;
  
  uVar3 = CONCAT62(in_register_00000018,a);
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u64 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 result@[???] */
  uVar4 = a & 0x7fff;
  if ((uVar4 - 0x400 & 0xffff) < 0x7800) {
    uVar4 = ((uint)((uVar3 & 0xffffffff) << 10) & 0x1fffc00) + 0x3f000000;
  }
  else if (uVar4 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar4 = 0;
    }
    else {
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
      uVar2 = LZCOUNT((uint)((uVar3 & 0xffffffff) << 0x10) & 0x7fff0000) + 0x1bU & 0x1f;
      uVar1 = (int)uVar2 + 0x2aU & 0x3f;
      uVar4 = (uVar4 >> (0x20 - uVar1 & 0x3f) | uVar4 << (uVar1 - 0x20 & 0x3f)) ^ 0x100000 |
              (uint)((0x3f1 - uVar2 & 0xffffffff) << 0x14);
    }
  }
  else {
    uVar4 = (uint)((uVar3 & 0xffffffff) << 10) | 0x7ff00000;
  }
  return (f64)CONCAT44(uVar4 | (uint)((uVar3 & 0xffffffff) << 0x10) & 0x80000000,uVar4);
}

