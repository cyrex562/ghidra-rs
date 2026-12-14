
f64 __divdf3(f64 a,f64 b)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  bool bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  f64 fVar18;
  
  uVar10 = SUB84(b,0);
  uVar15 = (uint)((ulonglong)b >> 0x20);
  uVar9 = SUB84(a,0);
  uVar8 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 implicitBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 exponentMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u64 quotientSign@[???]
                       Unresolved local var: u32 q63blo@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u32 q31b@[???]
                       Unresolved local var: u32 recip32@[???]
                       Unresolved local var: u32 correction32@[???]
                       Unresolved local var: u32 cHi@[???]
                       Unresolved local var: u64 correction@[???]
                       Unresolved local var: u64 reciprocal@[???]
                       Unresolved local var: u32 cLo@[???]
                       Unresolved local var: u64 quotient@[???]
                       Unresolved local var: u64 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar14 = (uVar8 & 0x7fffffff) >> 0x14;
  uVar5 = (uVar15 & 0x7fffffff) >> 0x14;
  uVar11 = uVar15 & 0xfffff;
  uVar6 = (uVar15 ^ uVar8) & 0x80000000;
  uVar7 = uVar8 & 0xfffff;
  if ((uVar14 - 0x7ff < 0xfffff802) || (iVar12 = 0, uVar5 - 0x7ff < 0xfffff802)) {
                    /* Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???] */
    uVar8 = uVar8 & 0x7fffffff;
    bVar4 = uVar8 >> 0x14 < 0x7ff;
    if (uVar8 == 0x7ff00000) {
      bVar4 = uVar9 == 0;
    }
    if (!bVar4) {
      return (f64)((ulonglong)a | 0x8000000000000);
    }
    uVar15 = uVar15 & 0x7fffffff;
    bVar4 = uVar15 >> 0x14 < 0x7ff;
    if (uVar15 == 0x7ff00000) {
      bVar4 = uVar10 == 0;
    }
    if (!bVar4) {
      return (f64)((ulonglong)b | 0x8000000000000);
    }
    if (uVar9 == 0 && uVar8 == 0x7ff00000) {
      if (uVar10 == 0 && uVar15 == 0x7ff00000) {
        return NAN;
      }
      return (f64)((ulonglong)(uVar6 | 0x7ff00000) << 0x20);
    }
    if (uVar10 == 0 && uVar15 == 0x7ff00000) {
      return (f64)((ulonglong)uVar6 << 0x20);
    }
    if (uVar9 == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
      if (uVar10 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
        return NAN;
      }
      return (f64)((ulonglong)uVar6 << 0x20);
    }
    if (uVar10 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
      return (f64)((ulonglong)(uVar6 | 0x7ff00000) << 0x20);
    }
    iVar12 = 0;
    if (uVar8 >> 0x14 == 0) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar12 = LZCOUNT(uVar9) + 0x20;
      if (((ulonglong)a & 0xfffff00000000) != 0) {
        iVar12 = LZCOUNT(uVar7);
      }
      uVar8 = iVar12 + 0x75;
      uVar16 = uVar9 << (uVar8 & 0x1f);
      uVar17 = uVar9 >> 1;
      uVar9 = uVar16;
      if ((uVar8 & 0x20) != 0) {
        uVar9 = 0;
      }
      uVar7 = uVar7 << (uVar8 & 0x1f) | uVar17 >> ((uVar8 & 0x7f ^ 0x1f) & 0x1f);
      if ((uVar8 & 0x20) != 0) {
        uVar7 = uVar16;
      }
      iVar12 = 1 - (uVar8 & 0x7f);
    }
    if (uVar15 >> 0x14 == 0) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar13 = LZCOUNT(uVar10) + 0x20;
      if (((ulonglong)b & 0xfffff00000000) != 0) {
        iVar13 = LZCOUNT(uVar11);
      }
      uVar8 = iVar13 + 0x75;
      uVar16 = uVar10 << (uVar8 & 0x1f);
      uVar15 = uVar10 >> 1;
      uVar10 = uVar16;
      if ((uVar8 & 0x20) != 0) {
        uVar10 = 0;
      }
      iVar12 = (uVar8 & 0x7f) + iVar12 + -1;
      uVar11 = uVar11 << (uVar8 & 0x1f) | uVar15 >> ((uVar8 & 0x7f ^ 0x1f) & 0x1f);
      if ((uVar8 & 0x20) != 0) {
        uVar11 = uVar16;
      }
    }
    else {
    }
  }
  else {
  }
  uVar11 = uVar11 | 0x100000;
  uVar8 = iVar12 + (uVar14 - uVar5);
  uVar5 = uVar10 >> 0x15 | uVar11 << 0xb;
  lVar1 = (ulonglong)(uint)-(int)((ulonglong)uVar5 * (ulonglong)(0x7504f333 - uVar5) >> 0x20) *
          (ulonglong)(0x7504f333 - uVar5);
  uVar14 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
  lVar1 = (ulonglong)uVar14 * (ulonglong)(uint)-(int)((ulonglong)uVar14 * (ulonglong)uVar5 >> 0x20);
  uVar14 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
  lVar1 = (ulonglong)uVar14 * (ulonglong)(uint)-(int)((ulonglong)uVar14 * (ulonglong)uVar5 >> 0x20);
  uVar15 = ((uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1) - 1;
  uVar14 = (uint)((ulonglong)uVar5 * (ulonglong)uVar15);
  uVar16 = uVar14 + (int)((ulonglong)uVar15 * (ulonglong)(uVar10 << 0xb) >> 0x20);
  lVar1 = (ulonglong)
          -((int)((ulonglong)uVar5 * (ulonglong)uVar15 >> 0x20) + (uint)(uVar16 < uVar14) +
           (uint)(uVar16 != 0)) * (ulonglong)uVar15;
  uVar14 = (uint)lVar1;
  uVar5 = uVar14 + (int)((ulonglong)-uVar16 * (ulonglong)uVar15 >> 0x20);
  uVar15 = uVar5 - 2;
  uVar14 = ((int)((ulonglong)lVar1 >> 0x20) + (uint)(uVar5 < uVar14) + (uint)(uVar15 < uVar5)) - 1;
                    /* Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 phihi@[???]
                       Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 r0@[???]
                       Unresolved local var: u64 r1@[???] */
  lVar1 = (ulonglong)uVar14 * (ulonglong)(uVar9 << 2);
  uVar5 = uVar7 << 2 | uVar9 >> 0x1e | 0x400000;
  lVar2 = (ulonglong)uVar14 * (ulonglong)uVar5;
  lVar3 = (ulonglong)uVar15 * (ulonglong)uVar5;
  uVar14 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar5 = (uint)((ulonglong)uVar15 * (ulonglong)(uVar9 << 2) >> 0x20);
  uVar7 = uVar14 + (int)lVar2;
  uVar16 = uVar7 + (int)((ulonglong)lVar1 >> 0x20);
  uVar15 = uVar5 + (int)lVar1;
  uVar5 = uVar16 + (uint)(uVar15 < uVar5) + (uint)(uVar15 + (int)lVar3 < uVar15);
  uVar14 = (int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar7 < uVar14) + (uint)(uVar16 < uVar7) +
           (uint)(uVar5 < uVar16);
  if (uVar14 >> 0x15 == 0) {
    iVar12 = (int)((ulonglong)uVar5 * (ulonglong)uVar10);
    uVar8 = uVar8 - 1;
    iVar13 = (uVar9 * 0x200000 -
             ((int)((ulonglong)uVar5 * (ulonglong)uVar10 >> 0x20) + uVar5 * uVar11 + uVar14 * uVar10
             )) - (uint)(iVar12 != 0);
  }
  else {
    uVar7 = uVar14 * -0x80000000;
    uVar14 = uVar14 >> 1;
    uVar5 = uVar5 >> 1 | uVar7;
    iVar12 = (int)((ulonglong)uVar5 * (ulonglong)uVar10);
    iVar13 = (uVar9 * 0x100000 -
             ((int)((ulonglong)uVar5 * (ulonglong)uVar10 >> 0x20) + uVar5 * uVar11 + uVar14 * uVar10
             )) - (uint)(iVar12 != 0);
  }
  if ((int)uVar8 < 0x400) {
    uVar7 = iVar12 * -2;
    uVar15 = iVar13 << 1 | (uint)-iVar12 >> 0x1f;
    if ((int)uVar8 < -0x3fe) {
                    /* Unresolved local var: u64 roundedQuotient@[???]
                       Unresolved local var: u32 shiftAmount@[???]
                       Unresolved local var: u64 denormQuotient@[???] */
      if (uVar8 + 0x3ff == 0) {
                    /* Unresolved local var: u64 absResult@[???] */
        bVar4 = uVar15 < uVar11;
        if (uVar15 == uVar11) {
          bVar4 = uVar7 < uVar10;
        }
        uVar9 = bVar4 ^ 1;
        if (uVar5 + uVar9 == 0 && (uVar14 & 0xfffff) + (uint)(uVar5 + uVar9 < uVar5) == 0x100000) {
          return (f64)((ulonglong)(uVar6 | 0x100000) << 0x20);
        }
      }
      else {
        if (uVar8 < 0xfffffbcd) {
          return (f64)((ulonglong)uVar6 << 0x20);
        }
        uVar9 = uVar15 < uVar11 ^ 1;
        if (uVar15 == uVar11) {
          uVar9 = uVar7 < uVar10 ^ 1;
        }
      }
      uVar7 = -uVar8 - 0x3fe;
      uVar14 = uVar14 + (uVar5 + uVar9 < uVar5);
      uVar8 = uVar14 >> (uVar7 & 0x1f);
      uVar11 = uVar8;
      uVar14 = uVar14 * 2 << ((uVar7 ^ 0x1f) & 0x1f) | uVar5 + uVar9 >> (uVar7 & 0x1f);
      if ((uVar7 & 0x20) != 0) {
        uVar11 = 0;
        uVar14 = uVar8;
      }
      fVar18 = (f64)CONCAT44(uVar11 & 0xfffff | uVar6,uVar14);
    }
    else {
                    /* Unresolved local var: u64 absResult@[???] */
      bVar4 = uVar15 < uVar11;
      if (uVar15 == uVar11) {
        bVar4 = uVar7 < uVar10;
      }
      uVar11 = uVar5 + (bVar4 ^ 1);
      fVar18 = (f64)CONCAT44((uVar14 & 0xfffff | uVar6) + (uint)(uVar11 < uVar5) +
                             (uVar8 + 0x3ff) * 0x100000,uVar11);
    }
  }
  else {
    fVar18 = (f64)((ulonglong)(uVar6 | 0x7ff00000) << 0x20);
  }
  return fVar18;
}

