
f64 __floatdidf(i64 a)

{
  ulonglong in_r3;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar1;
  ulonglong in_r4;
  ulonglong uVar6;
  longlong lVar7;
  uint uVar8;
  int iVar9;
  
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u7 exp@[???] */
  uVar3 = (uint)in_r4;
  if (in_r4 == 0 && in_r3 == 0) {
    return (f64)CONCAT44(0x10000,uVar3);
  }
  uVar2 = (uint)in_r3;
  uVar6 = (ulonglong)((int)uVar2 >> 0x1f);
  uVar8 = (int)(in_r4 ^ uVar6) - ((int)uVar2 >> 0x1f);
  lVar7 = (in_r3 ^ uVar6) - (uVar6 + ((in_r4 ^ uVar6) < uVar6));
  uVar5 = (uint)lVar7;
  if (lVar7 == 0) {
    uVar6 = LZCOUNT(uVar8) + 0x20;
    iVar9 = (int)uVar6;
  }
  else {
    uVar6 = LZCOUNT(uVar5);
    iVar9 = (int)uVar6;
  }
  uVar6 = uVar6 ^ 0x3f;
  if (uVar6 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar4 = 0x34U - (int)uVar6 & 0x3f;
    uVar3 = uVar8 << uVar4;
    uVar5 = (uVar5 << uVar4 | uVar8 >> (0x20 - uVar4 & 0x3f) | uVar8 << (uVar4 - 0x20 & 0x3f)) ^
            0x100000;
  }
  else {
                    /* Unresolved local var: u6 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
    if ((in_r4 & 0xffffffff) == 0) {
      uVar3 = 0x40 - (int)LZCOUNT(uVar2 - 1 & ~uVar2);
    }
    else {
      uVar3 = 0x20 - (int)LZCOUNT(uVar3 - 1 & ~uVar3);
    }
    uVar4 = 10U - iVar9 & 0x3f;
    uVar1 = (ulonglong)
            (uVar8 >> uVar4 | uVar5 << (0x20 - uVar4 & 0x3f) | uVar5 >> (uVar4 - 0x20 & 0x3f));
    uVar8 = (uVar5 >> uVar4 ^ 0x200000) + (uint)(0xfffffffffffffffe < uVar1);
    uVar5 = uVar8 >> 1;
    uVar3 = (uVar8 * -0x80000000 | (uint)((uVar1 + 1 & 0xffffffff) >> 1)) & ~(uint)(uVar3 == uVar4);
  }
  return (f64)CONCAT44((int)(uVar6 << 0x14) + uVar5 + 0x3ff00000 | uVar2 & 0x80000000,uVar3);
}

