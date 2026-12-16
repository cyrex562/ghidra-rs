
f32 __extendhfsf2(u16 a)

{
  int iVar1;
  undefined6 in_register_00000018;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = CONCAT62(in_register_00000018,a);
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 result@[???] */
  uVar3 = a & 0x7fff;
  if ((uVar3 - 0x400 & 0xffff) < 0x7800) {
    uVar3 = ((uint)((uVar2 & 0xffffffff) << 0xd) & 0xfffe000) + 0x38000000;
  }
  else if (uVar3 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar3 = 0;
    }
    else {
      iVar1 = (int)LZCOUNT((uint)((uVar2 & 0xffffffff) << 0x10) & 0x7fff0000);
      uVar3 = uVar3 << (iVar1 + 0x28U & 0x1f) ^ 0x800000 |
              0x38800000 - ((iVar1 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar3 = (uint)((uVar2 & 0xffffffff) << 0xd) | 0x7f800000;
  }
  return (f32)(uVar3 | (uint)((uVar2 & 0xffffffff) << 0x10) & 0x80000000);
}

