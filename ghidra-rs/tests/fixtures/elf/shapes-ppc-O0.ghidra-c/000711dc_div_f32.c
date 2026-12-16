
/* WARNING: Unknown calling convention */

f32 div_f32(f32 a,f32 b)

{
  float fVar1;
  float fVar2;
  float fVar3;
  f32 fVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  int iVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  uint uVar13;
  float fVar14;
  longlong lVar15;
  longlong lVar16;
  ulonglong uVar17;
  undefined4 in_f1;
  undefined4 in_f2;
  
                    /* Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 implicitBit@[???]
                       Unresolved local var: u32 quietBit@[???]
                       Unresolved local var: u32 significandMask@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 exponentMask@[???]
                       Unresolved local var: u32 qnanRep@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u32 quotientSign@[???]
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 q31b@[???]
                       Unresolved local var: u32 reciprocal@[???]
                       Unresolved local var: u32 correction@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u32 residual@[???]
                       Unresolved local var: u32 quotient@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  fVar14 = (float)(double)CONCAT44(a,in_f1);
  fVar1 = (float)(double)CONCAT44(b,in_f2);
  uVar7 = (ulonglong)((uint)fVar14 >> 0x17) & 0xff;
  uVar5 = (ulonglong)(uint)fVar14 & 0x7fffff;
  uVar9 = (ulonglong)((uint)fVar1 >> 0x17) & 0xff;
  fVar4 = (f32)(((uint)fVar1 ^ (uint)fVar14) & 0x80000000);
  uVar10 = (ulonglong)(uint)fVar1 & 0x7fffff;
  if ((0xffffff01 < (uVar7 - 0xff & 0xffffffff)) &&
     (lVar15 = 0, 0xffffff01 < (uVar9 - 0xff & 0xffffffff))) {
LAB_00071230:
    uVar11 = uVar10 | 0x800000;
    uVar10 = uVar10 & 0xffffff | 0x800000;
    lVar16 = uVar10 * 0x100;
    uVar12 = uVar10 * -0x100 + 0x7504f333;
    uVar17 = -((uVar12 & 0xffffffff) * lVar16 >> 0x20);
    uVar10 = lVar15 + (uVar7 - uVar9);
    uVar7 = ((uVar17 & 0xffffffff) * (uVar12 & 0xffffffff) >> 0x20 & 0x7fffffff) << 1 |
            ((longlong)(int)uVar17 * (longlong)(int)uVar12 & 0xffffffffU) >> 0x1f;
    uVar9 = -(uVar7 * lVar16 >> 0x20);
    uVar7 = (uVar7 * (uVar9 & 0xffffffff) >> 0x20 & 0x7fffffff) << 1 |
            ((longlong)(int)uVar7 * (longlong)(int)uVar9 & 0xffffffffU) >> 0x1f;
    uVar9 = -(uVar7 * lVar16 >> 0x20);
    uVar7 = (((uVar7 * (uVar9 & 0xffffffff) >> 0x20 & 0x7fffffff) << 1 |
             ((longlong)(int)uVar7 * (longlong)(int)uVar9 & 0xffffffffU) >> 0x1f) - 2 & 0xffffffff)
            * ((uVar5 & 0x7fffffff) << 1 | 0x1000000);
    uVar9 = uVar7 >> 0x20;
    uVar13 = (uint)(uVar7 >> 0x20);
    if ((uVar9 & 0xff000000) == 0) {
      uVar5 = (uVar5 & 0xff) * 0x1000000 - (longlong)(int)uVar11 * (longlong)(int)uVar13;
      uVar10 = uVar10 - 1;
      iVar8 = (int)uVar10;
    }
    else {
      uVar9 = uVar7 >> 0x21;
      uVar5 = (uVar5 & 0x1ff) * 0x800000 - (longlong)(int)(uVar13 >> 1) * (longlong)(int)uVar11;
      iVar8 = (int)uVar10;
    }
    if (0x7f < iVar8) {
      return (f32)((uint)fVar4 | 0x7f800000);
    }
    uVar13 = (uint)uVar9;
    uVar5 = (uVar5 & 0x7fffffff) << 1;
    if (-0x7f < (int)uVar10) {
                    /* Unresolved local var: u32 absResult@[???] */
      return (f32)((uVar13 & 0x7fffff | (uint)fVar4) + (uint)(uVar11 <= uVar5) +
                  (int)((uVar10 + 0x7f & 0xffffffff) << 0x17));
    }
                    /* Unresolved local var: u32 roundedQuotient@[???]
                       Unresolved local var: u32 shiftAmount@[???]
                       Unresolved local var: u32 denormQuotient@[???] */
    if ((uVar10 + 0x7f & 0xffffffff) == 0) {
                    /* Unresolved local var: u32 absResult@[???] */
      if (((uVar9 & 0x7fffff) + (ulonglong)(uVar11 <= uVar5) & 0xff800000) != 0) {
        return (f32)((uint)fVar4 | 0x800000);
      }
    }
    else if ((uVar10 & 0xffffffff) < 0xffffff6a) {
      return fVar4;
    }
    uVar6 = uVar13 + 1;
    if (uVar5 < uVar11) {
      uVar6 = uVar13;
    }
    return (f32)(uVar6 >> (-(int)uVar10 - 0x7eU & 0x3f) & 0x7fffff | (uint)fVar4);
  }
                    /* Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 aAbs@[???] */
  fVar2 = (float)(double)CONCAT44(a,in_f1);
  fVar3 = (float)(double)CONCAT44(b,in_f2);
  if (0x7f800000 < (uint)ABS(fVar2)) {
    return (f32)((uint)fVar14 | 0x400000);
  }
  fVar14 = ABS(fVar3);
  if (0x7f800000 < (uint)fVar14) {
    return (f32)((uint)fVar1 | 0x400000);
  }
  if (ABS(fVar2) == INFINITY) {
    if (fVar14 != INFINITY) {
      return (f32)((uint)fVar4 | 0x7f800000);
    }
  }
  else {
    if (fVar14 == INFINITY) {
      return fVar4;
    }
    if (ABS(fVar2) != 0.0) {
      if (ABS(fVar3) == 0.0) {
        return (f32)((uint)fVar4 | 0x7f800000);
      }
      lVar15 = 0;
      if (((uint)fVar2 & 0x7f800000) == 0) {
                    /* Unresolved local var: u32 integerBit@[???] */
        uVar11 = LZCOUNT((int)uVar5) + 0x38U & 0x3f;
        uVar5 = (ulonglong)(uint)((int)uVar5 << (int)uVar11);
        lVar15 = 1 - uVar11;
      }
      if (((uint)fVar3 & 0x7f800000) == 0) {
                    /* Unresolved local var: u32 integerBit@[???] */
        uVar11 = LZCOUNT((int)uVar10) + 0x38U & 0x3f;
        uVar10 = (ulonglong)(uint)((int)uVar10 << (int)uVar11);
        lVar15 = uVar11 + lVar15 + -1;
      }
      goto LAB_00071230;
    }
    if (ABS(fVar3) != 0.0) {
      return fVar4;
    }
  }
  return 9.18355e-41;
}

