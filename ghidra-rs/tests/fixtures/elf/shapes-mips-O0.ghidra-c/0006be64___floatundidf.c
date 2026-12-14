
f64 __floatundidf(u64 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar6 = (uint)(a >> 0x20);
  uVar5 = (uint)a;
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (a == 0) {
    uVar4 = 0;
    iVar2 = 0;
  }
  else {
    uVar4 = LZCOUNT(uVar5) + 0x20;
    if (uVar6 != 0) {
      uVar4 = LZCOUNT(uVar6);
    }
    uVar3 = uVar4 ^ 0x3f;
    if (uVar3 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
      uVar1 = 0x34 - uVar3;
      uVar7 = uVar5 << (uVar1 & 0x1f);
      uVar4 = uVar7;
      if ((uVar1 & 0x20) != 0) {
        uVar4 = 0;
      }
      uVar5 = uVar6 << (uVar1 & 0x1f) | (uVar5 >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
      if ((uVar1 & 0x20) != 0) {
        uVar5 = uVar7;
      }
      uVar5 = uVar5 ^ 0x100000;
    }
    else {
                    /* Unresolved local var: u6 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
      uVar4 = 10 - uVar4;
      uVar7 = uVar6 >> (uVar4 & 0x1f);
      uVar1 = (uVar6 << 1) << ((uVar4 & 0x3f ^ 0x1f) & 0x1f) | uVar5 >> (uVar4 & 0x1f);
      if ((uVar4 & 0x20) != 0) {
        uVar1 = uVar7;
      }
      if ((uVar4 & 0x20) != 0) {
        uVar7 = 0;
      }
      uVar7 = (uVar7 ^ 0x200000) + (uint)(uVar1 + 1 == 0);
      uVar6 = 0x40 - LZCOUNT(~uVar6 & uVar6 - 1);
      if (uVar5 != 0) {
        uVar6 = 0x20 - LZCOUNT(~uVar5 & uVar5 - 1);
      }
      uVar5 = uVar7 >> 1;
      uVar4 = (uVar1 + 1 >> 1 | uVar7 * -0x80000000) & ~(uint)(uVar6 == (uVar4 & 0x3f));
    }
    iVar2 = uVar3 * 0x100000 + uVar5 + 0x3ff00000;
  }
  return (f64)CONCAT44(iVar2,uVar4);
}

