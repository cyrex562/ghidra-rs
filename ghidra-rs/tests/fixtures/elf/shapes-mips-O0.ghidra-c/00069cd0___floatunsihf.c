
u16 __floatunsihf(u32 a)

{
  uint uVar1;
  ushort uVar2;
  u16 uVar3;
  uint uVar4;
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    uVar3 = 0;
  }
  else {
    uVar1 = LZCOUNT(a);
    uVar4 = uVar1 ^ 0x1f;
    if (uVar4 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
      uVar2 = (ushort)(a << (10 - uVar4 & 0xf)) ^ 0x400;
    }
    else {
      if (0xf < uVar4) {
        return 0x7c00;
      }
      uVar2 = (ushort)(((a >> (0x14 - uVar1 & 0x1f) ^ 0x800) + 1 & 0xfffe) >> 1) &
              ~(ushort)(0x20U - LZCOUNT(~a & a - 1) == (0x14 - uVar1 & 0x1f));
    }
    uVar3 = uVar2 + (0x2e - (short)uVar1) * 0x400;
  }
  return uVar3;
}

