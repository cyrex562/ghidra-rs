
f64 __floatundidf(u64 a)

{
  uint uVar1;
  ulonglong in_r3;
  uint uVar3;
  uint uVar4;
  ulonglong uVar2;
  ulonglong in_r4;
  int iVar6;
  ulonglong uVar5;
  uint uVar7;
  
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u7 exp@[???] */
  uVar4 = (uint)in_r4;
  if (in_r4 == 0 && in_r3 == 0) {
    return (f64)CONCAT44(0x10000,uVar4);
  }
  uVar3 = (uint)in_r3;
  if ((in_r3 & 0xffffffff) == 0) {
    uVar5 = LZCOUNT(uVar4) + 0x20;
    iVar6 = (int)uVar5;
  }
  else {
    uVar5 = LZCOUNT(uVar3);
    iVar6 = (int)uVar5;
  }
  uVar5 = uVar5 ^ 0x3f;
  if (uVar5 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar1 = 0x34U - (int)uVar5 & 0x3f;
    uVar7 = uVar4 << uVar1;
    uVar4 = (uVar3 << uVar1 | uVar4 >> (0x20 - uVar1 & 0x3f) | uVar4 << (uVar1 - 0x20 & 0x3f)) ^
            0x100000;
  }
  else {
                    /* Unresolved local var: u6 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
    if ((in_r4 & 0xffffffff) == 0) {
      uVar7 = 0x40 - (int)LZCOUNT(uVar3 - 1 & ~uVar3);
    }
    else {
      uVar7 = 0x20 - (int)LZCOUNT(uVar4 - 1 & ~uVar4);
    }
    uVar1 = 10U - iVar6 & 0x3f;
    uVar2 = (ulonglong)
            (uVar4 >> uVar1 | uVar3 << (0x20 - uVar1 & 0x3f) | uVar3 >> (uVar1 - 0x20 & 0x3f));
    uVar3 = (uVar3 >> uVar1 ^ 0x200000) + (uint)(0xfffffffffffffffe < uVar2);
    uVar4 = uVar3 >> 1;
    uVar7 = (uVar3 * -0x80000000 | (uint)((uVar2 + 1 & 0xffffffff) >> 1)) & ~(uint)(uVar7 == uVar1);
  }
  return (f64)CONCAT44((int)(uVar5 << 0x14) + uVar4 + 0x3ff00000,uVar7);
}

