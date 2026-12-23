
f32 __floatunsisf(u32 a)

{
  uint uVar1;
  ulonglong uVar2;
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    return 9.18355e-41;
  }
  uVar2 = LZCOUNT(a) ^ 0x1f;
  if (uVar2 < 0x18) {
                    /* Unresolved local var: u5 shift_amt@[???] */
    uVar1 = a << (0x17U - (int)uVar2 & 0x3f) ^ 0x800000;
  }
  else {
                    /* Unresolved local var: u5 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
    uVar1 = 7U - (int)LZCOUNT(a) & 0x1f;
    uVar1 = (uint)((((ulonglong)(a >> uVar1) ^ 0x1000000) + 1 & 0xffffffff) >> 1) &
            ~(uint)(0x20U - (int)LZCOUNT(a - 1 & ~a) == uVar1);
  }
  return (f32)((int)(uVar2 << 0x17) + uVar1 + 0x3f800000);
}

