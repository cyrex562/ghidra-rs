
u16 __floatunsihf(u32 a)

{
  ushort uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    return 0;
  }
  uVar2 = LZCOUNT(a);
  uVar3 = uVar2 ^ 0x1f;
  if (uVar3 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar1 = (ushort)(a << (10U - (int)uVar3 & 0xf)) ^ 0x400;
  }
  else {
    if (0xf < uVar3) {
      return 0x7c00;
    }
    uVar4 = 0x14U - (int)uVar2 & 0x1f;
    uVar1 = (ushort)((((ulonglong)(a >> uVar4) ^ 0x800) + 1 & 0xffffffff) >> 1) & 0x7fff &
            ~(ushort)(0x20U - (int)LZCOUNT(a - 1 & ~a) == uVar4);
  }
  return uVar1 + (short)((0x2e - uVar2 & 0xffffffff) << 10);
}

