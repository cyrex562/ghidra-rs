
f64 __muldf3(f64 a,f64 b)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  bool bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  f64 fVar25;
  
  uVar7 = SUB84(b,0);
  uVar19 = (uint)((ulonglong)b >> 0x20);
  uVar20 = SUB84(a,0);
  uVar8 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 minNormalRep@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u64 productSign@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u64 productHi@[???]
                       Unresolved local var: u64 productLo@[???]
                       Unresolved local var: u64 result@[???] */
  uVar9 = (uVar8 & 0x7fffffff) >> 0x14;
  uVar11 = (uVar19 & 0x7fffffff) >> 0x14;
  uVar14 = uVar19 & 0xfffff;
  uVar6 = (uVar19 ^ uVar8) & 0x80000000;
  uVar13 = uVar8 & 0xfffff;
  if ((uVar9 - 0x7ff < 0xfffff802) || (iVar17 = 0, uVar11 - 0x7ff < 0xfffff802)) {
                    /* Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???] */
    uVar8 = uVar8 & 0x7fffffff;
    bVar5 = uVar8 >> 0x14 < 0x7ff;
    if (uVar8 == 0x7ff00000) {
      bVar5 = uVar20 == 0;
    }
    if (!bVar5) {
      return (f64)((ulonglong)a | 0x8000000000000);
    }
    uVar19 = uVar19 & 0x7fffffff;
    bVar5 = uVar19 >> 0x14 < 0x7ff;
    if (uVar19 == 0x7ff00000) {
      bVar5 = uVar7 == 0;
    }
    if (!bVar5) {
      return (f64)((ulonglong)b | 0x8000000000000);
    }
    if (uVar20 == 0 && uVar8 == 0x7ff00000) {
      if (uVar7 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
        return NAN;
      }
      return (f64)((ulonglong)(uVar6 | 0x7ff00000) << 0x20);
    }
    if (uVar7 == 0 && uVar19 == 0x7ff00000) {
      if (uVar20 == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
        return NAN;
      }
      return (f64)((ulonglong)(uVar6 | 0x7ff00000) << 0x20);
    }
    if (uVar20 == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
      return (f64)((ulonglong)uVar6 << 0x20);
    }
    if (uVar7 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
      return (f64)((ulonglong)uVar6 << 0x20);
    }
    iVar17 = 0;
    if (uVar8 >> 0x14 == 0) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar17 = LZCOUNT(uVar20) + 0x20;
      if (((ulonglong)a & 0xfffff00000000) != 0) {
        iVar17 = LZCOUNT(uVar13);
      }
      uVar8 = iVar17 + 0x75;
      uVar12 = uVar20 << (uVar8 & 0x1f);
      uVar16 = uVar20 >> 1;
      uVar20 = uVar12;
      if ((uVar8 & 0x20) != 0) {
        uVar20 = 0;
      }
      uVar13 = uVar13 << (uVar8 & 0x1f) | uVar16 >> ((uVar8 & 0x7f ^ 0x1f) & 0x1f);
      if ((uVar8 & 0x20) != 0) {
        uVar13 = uVar12;
      }
      iVar17 = 1 - (uVar8 & 0x7f);
    }
    if (uVar19 >> 0x14 == 0) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar15 = LZCOUNT(uVar7) + 0x20;
      if (((ulonglong)b & 0xfffff00000000) != 0) {
        iVar15 = LZCOUNT(uVar14);
      }
      uVar8 = iVar15 + 0x75;
      uVar12 = uVar7 << (uVar8 & 0x1f);
      uVar19 = uVar7 >> 1;
      uVar7 = uVar12;
      if ((uVar8 & 0x20) != 0) {
        uVar7 = 0;
      }
      iVar17 = (iVar17 - (uVar8 & 0x7f)) + 1;
      uVar14 = uVar14 << (uVar8 & 0x1f) | uVar19 >> ((uVar8 & 0x7f ^ 0x1f) & 0x1f);
      if ((uVar8 & 0x20) != 0) {
        uVar14 = uVar12;
      }
    }
    else {
    }
  }
  else {
  }
                    /* Unresolved local var: u64 phihi@[???]
                       Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 r0@[???]
                       Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 r1@[???] */
  iVar17 = uVar9 + uVar11 + iVar17;
  uVar14 = uVar14 << 0xb | uVar7 >> 0x15 | 0x80000000;
  lVar1 = (ulonglong)uVar14 * (ulonglong)(uVar13 | 0x100000);
  lVar2 = (ulonglong)(uVar13 | 0x100000) * (ulonglong)(uVar7 << 0xb);
  uVar9 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar3 = (ulonglong)(uVar7 << 0xb) * (ulonglong)uVar20;
  uVar11 = (uint)lVar3;
  lVar4 = (ulonglong)uVar14 * (ulonglong)uVar20;
  uVar14 = (uint)lVar4;
  iVar15 = iVar17 + -0x3ff;
  uVar20 = uVar9 + (int)lVar1;
  uVar8 = uVar20 + (int)((ulonglong)lVar4 >> 0x20);
  uVar19 = uVar14 + (int)((ulonglong)lVar3 >> 0x20);
  uVar13 = uVar19 + (int)lVar2;
  uVar14 = uVar8 + (uint)(uVar19 < uVar14) + (uint)(uVar13 < uVar19);
  uVar9 = (int)((ulonglong)lVar1 >> 0x20) + (uint)(uVar20 < uVar9) + (uint)(uVar8 < uVar20) +
          (uint)(uVar14 < uVar8);
  if ((uVar9 & 0x100000) == 0) {
    uVar19 = uVar11 >> 0x1f;
    uVar11 = uVar11 << 1;
    uVar9 = uVar9 * 2 | uVar14 >> 0x1f;
    uVar8 = uVar13 >> 0x1f;
    uVar13 = uVar13 * 2 | uVar19;
    uVar14 = uVar14 * 2 | uVar8;
  }
  else {
    iVar15 = iVar17 + -0x3fe;
  }
  if (iVar15 < 0x7ff) {
    if (iVar15 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      uVar8 = 1 - iVar15;
      if (0x3f < uVar8) {
        return (f64)((ulonglong)uVar6 << 0x20);
      }
      uVar16 = iVar15 - 1;
                    /* Unresolved local var: bool inexact@[???]
                       Unresolved local var: u16 typeWidth@[???] */
      uVar21 = uVar14 << (uVar16 & 0x1f);
      uVar22 = uVar16 & 0x20;
      uVar12 = uVar11 << (uVar16 & 0x1f);
      uVar7 = uVar14 >> 1;
      uVar23 = uVar16 & 0x3f ^ 0x1f;
      uVar19 = uVar13 >> (uVar8 & 0x1f);
      uVar18 = uVar9 >> (uVar8 & 0x1f);
      uVar20 = (uVar13 << 1) << ((uVar8 ^ 0x1f) & 0x1f) | uVar11 >> (uVar8 & 0x1f);
      if ((uVar8 & 0x20) != 0) {
        uVar20 = uVar19;
      }
      uVar24 = uVar21;
      if (uVar22 != 0) {
        uVar24 = 0;
      }
      uVar10 = uVar18;
      uVar14 = (uVar9 << 1) << ((uVar8 ^ 0x1f) & 0x1f) | uVar14 >> (uVar8 & 0x1f);
      if ((uVar8 & 0x20) != 0) {
        uVar19 = 0;
        uVar10 = 0;
        uVar14 = uVar18;
      }
      uVar8 = uVar12;
      uVar11 = uVar13 << (uVar16 & 0x1f) | (uVar11 >> 1) >> (uVar23 & 0x1f);
      if (uVar22 != 0) {
        uVar8 = 0;
        uVar11 = uVar12;
      }
      uVar11 = uVar24 | uVar20 | (uint)(uVar8 != 0 || uVar11 != 0);
      uVar13 = uVar9 << (uVar16 & 0x1f) | uVar7 >> (uVar23 & 0x1f);
      if (uVar22 != 0) {
        uVar13 = uVar21;
      }
      uVar13 = uVar13 | uVar19;
    }
    else {
      uVar10 = uVar9 & 0xfffff | iVar15 << 0x14;
    }
    bVar5 = 0x80000000 < uVar13;
    if ((uVar13 ^ 0x80000000) == 0) {
      bVar5 = uVar11 != 0;
    }
    uVar8 = uVar14 + bVar5;
    uVar9 = (uVar11 == 0 && (uVar13 ^ 0x80000000) == 0) & uVar8;
    uVar11 = uVar9 + uVar8;
    fVar25 = (f64)CONCAT44(uVar10 + (uVar8 < uVar14) + (uint)(uVar11 < uVar9) | uVar6,uVar11);
  }
  else {
    fVar25 = (f64)((ulonglong)(uVar6 | 0x7ff00000) << 0x20);
  }
  return fVar25;
}

