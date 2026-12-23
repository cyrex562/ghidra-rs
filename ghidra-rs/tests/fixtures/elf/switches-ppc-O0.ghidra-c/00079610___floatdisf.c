
f32 __floatdisf(i64 a)

{
  uint uVar1;
  ulonglong in_r3;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong in_r4;
  ulonglong uVar5;
  longlong lVar6;
  uint uVar7;
  int iVar8;
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r4 == 0 && in_r3 == 0) {
    return 9.18355e-41;
  }
  uVar2 = (uint)in_r3;
  uVar5 = (ulonglong)((int)uVar2 >> 0x1f);
  uVar7 = (int)(in_r4 ^ uVar5) - ((int)uVar2 >> 0x1f);
  lVar6 = (in_r3 ^ uVar5) - (uVar5 + ((in_r4 ^ uVar5) < uVar5));
  uVar4 = (uint)lVar6;
  if (lVar6 == 0) {
    uVar5 = LZCOUNT(uVar7) + 0x20;
    iVar8 = (int)uVar5;
  }
  else {
    uVar5 = LZCOUNT(uVar4);
    iVar8 = (int)uVar5;
  }
  uVar5 = uVar5 ^ 0x3f;
  if (uVar5 < 0x18) {
                    /* Unresolved local var: u5 shift_amt@[???] */
    uVar4 = uVar7 << (0x17U - (int)uVar5 & 0x3f) ^ 0x800000;
  }
  else {
                    /* Unresolved local var: u6 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
    if ((in_r4 & 0xffffffff) == 0) {
      uVar3 = 0x40 - (int)LZCOUNT(uVar2 - 1 & ~uVar2);
    }
    else {
      uVar3 = 0x20 - (int)LZCOUNT((uint)in_r4 - 1 & ~(uint)in_r4);
    }
    uVar1 = 0x27U - iVar8 & 0x3f;
    uVar4 = (uint)((((ulonglong)
                     (uVar7 >> uVar1 | uVar4 << (0x20 - uVar1 & 0x3f) |
                     uVar4 >> (uVar1 - 0x20 & 0x3f)) ^ 0x1000000) + 1 & 0xffffffff) >> 1) &
            ~(uint)(uVar3 == uVar1);
  }
  return (f32)((int)(uVar5 << 0x17) + uVar4 + 0x3f800000 | uVar2 & 0x80000000);
}

