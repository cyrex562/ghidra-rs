
f32 __floatundisf(u64 a)

{
  uint uVar1;
  ulonglong in_r3;
  uint uVar2;
  ulonglong in_r4;
  uint uVar3;
  int iVar5;
  ulonglong uVar4;
  uint uVar6;
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r4 == 0 && in_r3 == 0) {
    return 9.18355e-41;
  }
  uVar3 = (uint)in_r4;
  uVar2 = (uint)in_r3;
  if ((in_r3 & 0xffffffff) == 0) {
    uVar4 = LZCOUNT(uVar3) + 0x20;
    iVar5 = (int)uVar4;
  }
  else {
    uVar4 = LZCOUNT(uVar2);
    iVar5 = (int)uVar4;
  }
  uVar4 = uVar4 ^ 0x3f;
  if (uVar4 < 0x18) {
                    /* Unresolved local var: u5 shift_amt@[???] */
    uVar2 = uVar3 << (0x17U - (int)uVar4 & 0x3f) ^ 0x800000;
  }
  else {
                    /* Unresolved local var: u6 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
    if ((in_r4 & 0xffffffff) == 0) {
      uVar6 = 0x40 - (int)LZCOUNT(uVar2 - 1 & ~uVar2);
    }
    else {
      uVar6 = 0x20 - (int)LZCOUNT(uVar3 - 1 & ~uVar3);
    }
    uVar1 = 0x27U - iVar5 & 0x3f;
    uVar2 = (uint)((((ulonglong)
                     (uVar3 >> uVar1 | uVar2 << (0x20 - uVar1 & 0x3f) |
                     uVar2 >> (uVar1 - 0x20 & 0x3f)) ^ 0x1000000) + 1 & 0xffffffff) >> 1) &
            ~(uint)(uVar6 == uVar1);
  }
  return (f32)((int)(uVar4 << 0x17) + uVar2 + 0x3f800000);
}

