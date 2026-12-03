
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

f64 __aeabi_ddiv(void)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  byte bVar4;
  uint in_r0;
  int iVar5;
  uint in_r1;
  uint uVar6;
  uint in_r2;
  uint in_r3;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  bool bVar14;
  f64 in_d0;
  int local_30;
  
                    /* Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 quotientSign@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 implicitBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 exponentMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u32 q31b@[???]
                       Unresolved local var: u32 recip32@[???]
                       Unresolved local var: u32 correction32@[???]
                       Unresolved local var: u32 q63blo@[???]
                       Unresolved local var: u64 correction@[???]
                       Unresolved local var: u64 reciprocal@[???]
                       Unresolved local var: u32 cHi@[???]
                       Unresolved local var: u32 cLo@[???]
                       Unresolved local var: u64 quotient@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u64 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar13 = (in_r3 & 0x7fffffff) >> 0x14;
  uVar11 = (in_r1 & 0x7fffffff) >> 0x14;
  uVar8 = 0x7ff;
  bVar14 = 0xfffff801 < uVar11 - 0x7ff;
  uVar9 = in_r3 & 0xfffff;
  uVar12 = in_r1 & 0xfffff;
  if (bVar14) {
    uVar8 = uVar13 - 0x7ff;
  }
  if (bVar14 && 0xfffff801 < uVar8) {
    local_30 = 0;
  }
  else {
                    /* Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???] */
    uVar8 = in_r1 & 0x7fffffff;
    if (0x7ff00000 < uVar8 || uVar8 + 0x80100000 < (uint)(in_r0 != 0)) {
      return in_d0;
    }
    uVar6 = in_r3 & 0x7fffffff;
    if (0x7ff00000 < uVar6 || uVar6 + 0x80100000 < (uint)(in_r2 != 0)) {
      return in_d0;
    }
    if (in_r0 == 0 && uVar8 == 0x7ff00000) {
      if (in_r2 == 0 && uVar6 == 0x7ff00000) {
        return in_d0;
      }
      return in_d0;
    }
    if (in_r2 == 0 && uVar6 == 0x7ff00000) {
      return in_d0;
    }
    if (in_r0 == 0 && uVar8 == 0) {
      return in_d0;
    }
    if (in_r2 == 0 && uVar6 == 0) {
      return in_d0;
    }
    local_30 = 0;
    if (uVar8 < 0x100000) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar7 = LZCOUNT(in_r0) + 0x20;
      if (uVar12 != 0) {
        iVar7 = LZCOUNT(uVar12);
      }
      uVar8 = iVar7 + 0x75U & 0x7f;
      local_30 = 1 - uVar8;
      uVar12 = in_r0 >> (0x20 - uVar8 & 0xff) | uVar12 << uVar8;
      uVar10 = uVar8 - 0x20;
      if (-1 < (int)uVar10) {
        uVar12 = in_r0 << (uVar10 & 0xff);
      }
      in_r0 = in_r0 << uVar8;
      if (-1 < (int)uVar10) {
        in_r0 = 0;
      }
    }
    if (uVar6 < 0x100000) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar7 = LZCOUNT(in_r2) + 0x20;
      if (uVar9 != 0) {
        iVar7 = LZCOUNT(uVar9);
      }
      uVar8 = iVar7 + 0x75U & 0x7f;
      uVar9 = in_r2 >> (0x20 - uVar8 & 0xff) | uVar9 << uVar8;
      uVar6 = uVar8 - 0x20;
      if (-1 < (int)uVar6) {
        uVar9 = in_r2 << (uVar6 & 0xff);
      }
      in_r2 = in_r2 << uVar8;
      if (-1 < (int)uVar6) {
        in_r2 = 0;
      }
      local_30 = uVar8 + local_30 + -1;
    }
  }
  uVar9 = uVar9 | 0x100000;
  uVar8 = in_r2 >> 0x15 | uVar9 << 0xb;
  lVar1 = (ulonglong)(0x7504f333 - uVar8) *
          (ulonglong)(uint)-(int)((ulonglong)(0x7504f333 - uVar8) * (ulonglong)uVar8 >> 0x20);
  uVar6 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
  lVar1 = (ulonglong)(uint)-(int)((ulonglong)uVar8 * (ulonglong)uVar6 >> 0x20) * (ulonglong)uVar6;
  uVar6 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
  lVar1 = (ulonglong)(uint)-(int)((ulonglong)uVar8 * (ulonglong)uVar6 >> 0x20) * (ulonglong)uVar6;
  uVar6 = ((uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1) - 1;
  lVar1 = (ulonglong)uVar6 * (ulonglong)uVar8 +
          ((ulonglong)(in_r2 << 0xb) * (ulonglong)uVar6 >> 0x20);
  iVar7 = (int)lVar1;
  lVar1 = (ulonglong)uVar6 * (ulonglong)-((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar7 != 0)) +
          ((ulonglong)uVar6 * (ulonglong)(uint)-iVar7 >> 0x20);
  uVar6 = (uint)lVar1;
  uVar8 = uVar6 - 2;
  uVar6 = (int)((ulonglong)lVar1 >> 0x20) - (uint)(uVar6 < 2);
                    /* Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 r1@[???]
                       Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 r0@[???] */
  uVar12 = uVar12 << 2 | in_r0 >> 0x1e | 0x400000;
  uVar2 = (ulonglong)(in_r0 << 2) * (ulonglong)uVar6;
  uVar10 = (uint)uVar2;
  uVar3 = (ulonglong)uVar12 * (ulonglong)uVar8;
  lVar1 = (ulonglong)uVar6 * (ulonglong)uVar12 + (uVar3 >> 0x20) + (uVar2 >> 0x20);
  uVar6 = (uint)lVar1;
  uVar8 = (uint)((ulonglong)(in_r0 << 2) * (ulonglong)uVar8 >> 0x20);
  uVar12 = (uint)CARRY4(uVar8,uVar10);
  bVar14 = CARRY4(uVar8 + uVar10,(uint)uVar3);
  uVar8 = uVar6 + uVar12 + (uint)bVar14;
  uVar12 = (int)((ulonglong)lVar1 >> 0x20) +
           (uint)(CARRY4(uVar6,uVar12) || CARRY4(uVar6 + uVar12,(uint)bVar14));
  uVar11 = local_30 + (uVar11 - uVar13);
  if (uVar12 < 0x200000) {
    iVar7 = (int)((ulonglong)in_r2 * (ulonglong)uVar8);
    uVar11 = uVar11 - 1;
    iVar5 = in_r0 * 0x200000 -
            (uVar12 * in_r2 + uVar8 * uVar9 + (int)((ulonglong)in_r2 * (ulonglong)uVar8 >> 0x20) +
            (uint)(iVar7 != 0));
  }
  else {
    bVar4 = (byte)uVar12;
    uVar12 = uVar12 >> 1;
    uVar8 = (uint)(bVar4 & 1) << 0x1f | uVar8 >> 1;
    iVar7 = (int)((ulonglong)in_r2 * (ulonglong)uVar8);
    iVar5 = in_r0 * 0x100000 -
            (uVar12 * in_r2 + uVar8 * uVar9 + (int)((ulonglong)in_r2 * (ulonglong)uVar8 >> 0x20) +
            (uint)(iVar7 != 0));
  }
  if (0x3ff < (int)uVar11) {
    return in_d0;
  }
  uVar13 = iVar5 << 1 | (uint)-iVar7 >> 0x1f;
  if (-0x3ff < (int)uVar11) {
                    /* Unresolved local var: u64 absResult@[???] */
    return in_d0;
  }
                    /* Unresolved local var: u64 roundedQuotient@[???]
                       Unresolved local var: u32 shiftAmount@[???]
                       Unresolved local var: u64 denormQuotient@[???] */
  if (uVar11 == 0xfffffc01) {
    uVar9 = (uint)(uVar9 < uVar13 || uVar13 - uVar9 < (uint)(in_r2 <= (uint)(iVar7 * -2)));
                    /* Unresolved local var: u64 absResult@[???] */
    if (uVar8 + uVar9 == 0 && (uVar12 & 0xfffff) + (uint)CARRY4(uVar8,uVar9) == 0x100000) {
      return in_d0;
    }
  }
  else if (uVar11 < 0xfffffbcd) {
    return in_d0;
  }
  return in_d0;
}

