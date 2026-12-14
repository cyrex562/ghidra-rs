
u16 __floatundihf(u64 a)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  u16 uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar6 = (uint)(a >> 0x20);
  uVar5 = (uint)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (a == 0) {
    uVar4 = 0;
  }
  else {
    uVar2 = LZCOUNT(uVar5) + 0x20;
    if (uVar6 != 0) {
      uVar2 = LZCOUNT(uVar6);
    }
    uVar7 = uVar2 ^ 0x3f;
    if (uVar7 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
      uVar3 = (ushort)(uVar5 << (10 - uVar7 & 0xf)) ^ 0x400;
    }
    else {
      if (0xf < uVar7) {
        return 0x7c00;
      }
      uVar7 = 0x40 - LZCOUNT(~uVar6 & uVar6 - 1);
      if (uVar5 != 0) {
        uVar7 = 0x20 - LZCOUNT(~uVar5 & uVar5 - 1);
      }
      uVar1 = 0x34 - uVar2;
      uVar5 = (uVar6 << 1) << ((uVar1 & 0x3f ^ 0x1f) & 0x1f) | uVar5 >> (uVar1 & 0x1f);
      if ((uVar1 & 0x20) != 0) {
        uVar5 = uVar6 >> (uVar1 & 0x1f);
      }
      uVar3 = (ushort)(((uVar5 ^ 0x800) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar7 == (uVar1 & 0x3f));
    }
    uVar4 = uVar3 + (0x4e - (short)uVar2) * 0x400;
  }
  return uVar4;
}

