
u16 __floatsihf(i32 a)

{
  ushort uVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    uVar1 = 0;
  }
  else {
    uVar1 = (ushort)(a >> 0x1f) & 0x8000;
    uVar4 = (a ^ a >> 0x1f) - (a >> 0x1f);
    uVar2 = LZCOUNT(uVar4);
    uVar5 = uVar2 ^ 0x1f;
    if (uVar5 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
      uVar3 = (ushort)(uVar4 << (10 - uVar5 & 0xf)) ^ 0x400;
    }
    else {
      if (0xf < uVar5) {
        return uVar1 | 0x7c00;
      }
      uVar3 = (ushort)(((uVar4 >> (0x14 - uVar2 & 0x1f) ^ 0x800) + 1 & 0xfffe) >> 1) &
              ~(ushort)(0x20U - LZCOUNT(~a & a - 1U) == (0x14 - uVar2 & 0x1f));
    }
    uVar1 = uVar3 + (0x2e - (short)uVar2) * 0x400 | uVar1;
  }
  return uVar1;
}

