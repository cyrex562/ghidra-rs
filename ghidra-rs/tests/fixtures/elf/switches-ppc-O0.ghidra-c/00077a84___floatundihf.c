
u16 __floatundihf(u64 a)

{
  uint uVar1;
  ulonglong in_r3;
  uint uVar2;
  ushort uVar3;
  ulonglong in_r4;
  uint uVar4;
  ulonglong uVar5;
  int iVar7;
  ulonglong uVar6;
  uint uVar8;
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r4 == 0 && in_r3 == 0) {
    return 0;
  }
  uVar4 = (uint)in_r4;
  uVar2 = (uint)in_r3;
  if ((in_r3 & 0xffffffff) == 0) {
    uVar5 = LZCOUNT(uVar4) + 0x20;
    uVar6 = uVar5 ^ 0x3f;
    iVar7 = (int)uVar6;
  }
  else {
    uVar5 = LZCOUNT(uVar2);
    uVar6 = uVar5 ^ 0x3f;
    iVar7 = (int)uVar6;
  }
  if (uVar6 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar3 = (ushort)(uVar4 << (10U - iVar7 & 0xf)) ^ 0x400;
  }
  else {
                    /* Unresolved local var: u6 shift_amt@[???] */
    if ((in_r4 & 0xffffffff) == 0) {
      uVar8 = 0x40 - (int)LZCOUNT(uVar2 - 1 & ~uVar2);
    }
    else {
      uVar8 = 0x20 - (int)LZCOUNT(uVar4 - 1 & ~uVar4);
    }
    if (0xf < uVar6) {
      return 0x7c00;
    }
    uVar1 = 0x34U - (int)uVar5 & 0x3f;
    uVar3 = (ushort)((((ulonglong)
                       (uVar4 >> uVar1 | uVar2 << (0x20 - uVar1 & 0x3f) |
                       uVar2 >> (uVar1 - 0x20 & 0x3f)) ^ 0x800) + 1 & 0xffffffff) >> 1) & 0x7fff &
            ~(ushort)(uVar8 == uVar1);
  }
  return uVar3 + (short)((0x4e - uVar5 & 0xffffffff) << 10);
}

