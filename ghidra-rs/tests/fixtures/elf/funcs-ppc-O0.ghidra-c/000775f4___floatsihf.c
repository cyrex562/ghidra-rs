
u16 __floatsihf(i32 a)

{
  ushort uVar1;
  ushort uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  uint uVar6;
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???]
                       Unresolved local var: u16 result@[???] */
  if (a == 0) {
    return 0;
  }
  uVar4 = (a ^ a >> 0x1f) - (a >> 0x1f);
  uVar3 = LZCOUNT(uVar4);
  uVar5 = uVar3 ^ 0x1f;
  uVar1 = (ushort)(a >> 0x1f) & 0x8000;
  if (uVar5 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar2 = (ushort)(uVar4 << (10U - (int)uVar5 & 0xf)) ^ 0x400;
  }
  else {
    if (0xf < uVar5) {
      return uVar1 | 0x7c00;
    }
    uVar6 = 0x14U - (int)uVar3 & 0x1f;
    uVar2 = (ushort)((((ulonglong)(uVar4 >> uVar6) ^ 0x800) + 1 & 0xffffffff) >> 1) & 0x7fff &
            ~(ushort)(0x20U - (int)LZCOUNT(a - 1U & ~a) == uVar6);
  }
  return uVar2 + (short)((0x2e - uVar3 & 0xffffffff) << 10) | uVar1;
}

