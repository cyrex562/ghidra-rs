
f32 __floatdisf(i64 a)

{
  uint uVar1;
  f32 fVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
  uVar5 = (uint)((ulonglong)a >> 0x20);
  uVar4 = (uint)a;
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: u32 result@[???] */
  if (a == 0) {
    fVar2 = 0.0;
  }
  else {
    uVar7 = uVar4;
    if (a < 0) {
      uVar7 = -uVar4;
    }
    uVar8 = uVar5;
    if (a < 0) {
      uVar8 = -(uVar5 + (uVar4 != 0));
    }
    uVar1 = LZCOUNT(uVar7) + 0x20;
    if (uVar8 != 0) {
      uVar1 = LZCOUNT(uVar8);
    }
    uVar3 = uVar1 ^ 0x3f;
    if (uVar3 < 0x18) {
                    /* Unresolved local var: u5 shift_amt@[???] */
      uVar4 = uVar7 << (0x17 - uVar3 & 0x1f) ^ 0x800000;
    }
    else {
                    /* Unresolved local var: u6 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
      uVar6 = 0x40 - LZCOUNT(~uVar5 & uVar5 - 1);
      if (uVar4 != 0) {
        uVar6 = 0x20 - LZCOUNT(~uVar4 & uVar4 - 1);
      }
      uVar1 = 0x27 - uVar1;
      uVar4 = (uVar8 << 1) << ((uVar1 & 0x3f ^ 0x1f) & 0x1f) | uVar7 >> (uVar1 & 0x1f);
      if ((uVar1 & 0x20) != 0) {
        uVar4 = uVar8 >> (uVar1 & 0x1f);
      }
      uVar4 = (uVar4 ^ 0x1000000) + 1 >> 1 & ~(uint)(uVar6 == (uVar1 & 0x3f));
    }
    fVar2 = (f32)(uVar3 * 0x800000 + uVar4 + 0x3f800000 | uVar5 & 0x80000000);
  }
  return fVar2;
}

