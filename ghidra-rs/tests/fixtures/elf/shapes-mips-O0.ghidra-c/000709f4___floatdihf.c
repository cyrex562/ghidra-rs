
u16 __floatdihf(i64 a)

{
  ushort uVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
  uVar5 = (uint)((ulonglong)a >> 0x20);
  uVar4 = (uint)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (a == 0) {
    uVar1 = 0;
  }
  else {
    uVar6 = uVar4;
    if (a < 0) {
      uVar6 = -uVar4;
    }
    uVar7 = uVar5;
    if (a < 0) {
      uVar7 = -(uVar5 + (uVar4 != 0));
    }
    uVar2 = LZCOUNT(uVar6) + 0x20;
    if (uVar7 != 0) {
      uVar2 = LZCOUNT(uVar7);
    }
    uVar8 = uVar2 ^ 0x3f;
    uVar1 = (ushort)(a >> 0x3f) & 0x8000;
    if (uVar8 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
      uVar3 = (ushort)(uVar6 << (10 - uVar8 & 0xf)) ^ 0x400;
    }
    else {
      if (0xf < uVar8) {
        return uVar1 | 0x7c00;
      }
      uVar5 = 0x40 - LZCOUNT(~uVar5 & uVar5 - 1);
      if (uVar4 != 0) {
        uVar5 = 0x20 - LZCOUNT(~uVar4 & uVar4 - 1);
      }
      uVar8 = 0x34 - uVar2;
      uVar4 = (uVar7 << 1) << ((uVar8 & 0x3f ^ 0x1f) & 0x1f) | uVar6 >> (uVar8 & 0x1f);
      if ((uVar8 & 0x20) != 0) {
        uVar4 = uVar7 >> (uVar8 & 0x1f);
      }
      uVar3 = (ushort)(((uVar4 ^ 0x800) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar5 == (uVar8 & 0x3f));
    }
    uVar1 = uVar3 + (0x4e - (short)uVar2) * 0x400 | uVar1;
  }
  return uVar1;
}

