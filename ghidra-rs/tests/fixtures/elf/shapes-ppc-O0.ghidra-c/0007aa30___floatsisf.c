
f32 __floatsisf(i32 a)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: u32 result@[???] */
  if (a == 0) {
    return 9.18355e-41;
  }
  uVar2 = (a ^ a >> 0x1f) - (a >> 0x1f);
  uVar1 = LZCOUNT(uVar2) ^ 0x1f;
  if (uVar1 < 0x18) {
                    /* Unresolved local var: u5 shift_amt@[???] */
    uVar2 = uVar2 << (0x17U - (int)uVar1 & 0x3f) ^ 0x800000;
  }
  else {
                    /* Unresolved local var: u5 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
    uVar3 = 7U - (int)LZCOUNT(uVar2) & 0x1f;
    uVar2 = (uint)((((ulonglong)(uVar2 >> uVar3) ^ 0x1000000) + 1 & 0xffffffff) >> 1) &
            ~(uint)(0x20U - (int)LZCOUNT(a - 1U & ~a) == uVar3);
  }
  return (f32)((int)(uVar1 << 0x17) + uVar2 + 0x3f800000 | a & 0x80000000U);
}

