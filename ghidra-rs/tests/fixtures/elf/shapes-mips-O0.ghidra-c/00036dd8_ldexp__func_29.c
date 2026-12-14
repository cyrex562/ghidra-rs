
f64 ldexp__func_29(f64 x,i32 n)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint in_a0;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  f64 in_f0_1;
  
                    /* Unresolved local var: u64 mantissa_mask@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: u64 repr@[???]
                       Unresolved local var: i32 exponent@[???] */
                    /* Unresolved local var: u64 remove_sign@[???] */
  if ((!NAN((double)in_f0_1)) &&
     (uVar7 = (uint)((ulonglong)in_f0_1 >> 0x20), (uVar7 & 0x7ff00000) >> 0x14 < 0x7ff)) {
    uVar8 = SUB84(in_f0_1,0);
    uVar5 = uVar7 & 0x80000000;
    uVar1 = uVar7 << 1 | uVar8 >> 0x1f;
    uVar6 = (uVar7 & 0x7fffffff) >> 0x14;
    iVar2 = LZCOUNT(uVar8 << 1) + 0x20;
    if (uVar1 != 0) {
      iVar2 = LZCOUNT(uVar1);
    }
    if (uVar6 == 0) {
      uVar6 = 0xb - iVar2;
    }
    if ((int)in_a0 < 0) {
      if ((int)-uVar6 < (int)in_a0) {
        return (f64)CONCAT44(uVar7 + in_a0 * 0x100000,uVar8);
      }
                    /* Unresolved local var: u6 shift@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: bool exact_tie@[???] */
      if ((int)in_a0 < (int)(-0x34 - uVar6)) {
        return (f64)((ulonglong)uVar5 << 0x20);
      }
      uVar1 = 0x100000;
      iVar2 = 1 - (in_a0 + uVar6);
      if ((int)-in_a0 < iVar2) {
        iVar2 = -in_a0;
      }
      uVar5 = iVar2 - 1;
      if ((int)uVar6 < 1) {
        uVar1 = 0;
      }
      uVar1 = uVar1 | uVar7 & 0xfffff;
      uVar3 = uVar1 >> (uVar5 & 0x1f);
      uVar6 = (uVar1 << 1) << ((uVar5 & 0x3f ^ 0x1f) & 0x1f) | uVar8 >> (uVar5 & 0x1f);
      if ((uVar5 & 0x20) != 0) {
        uVar6 = uVar3;
      }
      if ((uVar5 & 0x20) != 0) {
        uVar3 = 0;
      }
      uVar1 = 0x40 - LZCOUNT(~uVar7 & uVar7 - 1);
      if (uVar8 != 0) {
        uVar1 = 0x20 - LZCOUNT(~uVar8 & uVar8 - 1);
      }
      uVar3 = uVar3 + (uVar6 + 1 == 0);
      return (f64)CONCAT44(uVar3 >> 1 | uVar7 & 0x80000000,
                           (uVar6 + 1 >> 1 | uVar3 * -0x80000000) & ~(uint)(uVar1 == (uVar5 & 0x3f))
                          );
    }
    if ((int)in_a0 <= (int)(0x7fe - uVar6)) {
      if ((int)(uVar6 + in_a0) < 1) {
        uVar1 = uVar8 << (in_a0 & 0x1f);
        uVar6 = uVar1;
        uVar7 = uVar7 << (in_a0 & 0x1f) | (uVar8 >> 1) >> ((in_a0 ^ 0x1f) & 0x1f);
        if ((in_a0 & 0x20) != 0) {
          uVar6 = 0;
          uVar7 = uVar1;
        }
        return (f64)CONCAT44(uVar7 | uVar5,uVar6);
      }
      if (0 < (int)uVar6) {
        return (f64)CONCAT44(in_a0 * 0x100000 + uVar7,uVar8);
      }
                    /* Unresolved local var: u64 result@[???] */
      uVar3 = 1 - uVar6;
      uVar4 = uVar8 << (uVar3 & 0x1f);
      uVar1 = uVar7 << (uVar3 & 0x1f) | (uVar8 >> 1) >> ((uVar3 ^ 0x1f) & 0x1f);
      uVar7 = uVar4;
      if ((uVar3 & 0x20) != 0) {
        uVar7 = 0;
        uVar1 = uVar4;
      }
      return (f64)CONCAT44(uVar1 & 0xfffff | (uVar6 + in_a0) * 0x100000 | uVar5,uVar7);
    }
    in_f0_1 = (f64)((ulonglong)(uVar7 & 0x80000000 | 0x7ff00000) << 0x20);
  }
  return in_f0_1;
}

