
f64 __floatdidf(i64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
  uVar2 = (uint)((ulonglong)a >> 0x20);
  uVar4 = (uint)a;
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???] */
  if (a == 0) {
    uVar4 = 0;
    uVar2 = 0;
  }
  else {
    uVar8 = uVar4;
    if (a < 0) {
      uVar8 = -uVar4;
    }
    uVar7 = uVar2;
    if (a < 0) {
      uVar7 = -(uVar2 + (uVar4 != 0));
    }
    uVar1 = LZCOUNT(uVar8) + 0x20;
    if (uVar7 != 0) {
      uVar1 = LZCOUNT(uVar7);
    }
    uVar3 = uVar1 ^ 0x3f;
    if (uVar3 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
      uVar1 = 0x34 - uVar3;
      uVar5 = uVar8 << (uVar1 & 0x1f);
      uVar4 = uVar5;
      if ((uVar1 & 0x20) != 0) {
        uVar4 = 0;
      }
      uVar6 = uVar7 << (uVar1 & 0x1f) | (uVar8 >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
      if ((uVar1 & 0x20) != 0) {
        uVar6 = uVar5;
      }
      uVar6 = uVar6 ^ 0x100000;
    }
    else {
                    /* Unresolved local var: u6 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
      uVar1 = 10 - uVar1;
      uVar6 = uVar7 >> (uVar1 & 0x1f);
      uVar5 = uVar6;
      uVar8 = (uVar7 << 1) << ((uVar1 & 0x3f ^ 0x1f) & 0x1f) | uVar8 >> (uVar1 & 0x1f);
      if ((uVar1 & 0x20) != 0) {
        uVar5 = 0;
        uVar8 = uVar6;
      }
      uVar5 = (uVar5 ^ 0x200000) + (uint)(uVar8 + 1 == 0);
      uVar7 = 0x40 - LZCOUNT(~uVar2 & uVar2 - 1);
      if (uVar4 != 0) {
        uVar7 = 0x20 - LZCOUNT(~uVar4 & uVar4 - 1);
      }
      uVar6 = uVar5 >> 1;
      uVar4 = (uVar8 + 1 >> 1 | uVar5 * -0x80000000) & ~(uint)(uVar7 == (uVar1 & 0x3f));
    }
    uVar2 = uVar3 * 0x100000 + uVar6 + 0x3ff00000 | uVar2 & 0x80000000;
  }
  return (f64)CONCAT44(uVar2,uVar4);
}

