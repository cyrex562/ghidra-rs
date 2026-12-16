
/* WARNING: Unknown calling convention */

f32 __mulsf3(f32 a,f32 b)

{
  float fVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  f32 fVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  int iVar8;
  uint uVar9;
  ulonglong uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  longlong lVar14;
  uint uVar15;
  undefined4 in_f1;
  undefined4 in_f2;
  
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u32 quietBit@[???]
                       Unresolved local var: u32 significandMask@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 qnanRep@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u32 productSign@[???]
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u32 productHi@[???]
                       Unresolved local var: u32 productLo@[???]
                       Unresolved local var: u32 result@[???] */
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  fVar2 = (float)(double)CONCAT44(b,in_f2);
  uVar6 = (ulonglong)((uint)fVar1 >> 0x17) & 0xff;
  uVar12 = (uint)fVar1 & 0x7fffff;
  uVar10 = (ulonglong)((uint)fVar2 >> 0x17) & 0xff;
  fVar5 = (f32)(((uint)fVar2 ^ (uint)fVar1) & 0x80000000);
  uVar13 = (uint)fVar2 & 0x7fffff;
  if ((0xffffff01 < (uVar6 - 0xff & 0xffffffff)) &&
     (lVar14 = 0, 0xffffff01 < (uVar10 - 0xff & 0xffffffff))) {
LAB_00072fc0:
    uVar15 = uVar13 << 8 | 0x80000000;
                    /* Unresolved local var: u64 product@[???] */
    uVar13 = uVar15 * (uVar12 | 0x800000);
    lVar14 = uVar6 + uVar10 + lVar14;
    uVar7 = lVar14 - 0x7f;
    uVar6 = (ulonglong)uVar15 * (ulonglong)(uVar12 | 0x800000);
    uVar10 = uVar6 >> 0x20;
    uVar12 = (uint)(uVar6 >> 0x20);
    if ((uVar10 & 0x800000) == 0) {
      uVar12 = (uint)((uVar10 & 0x7fffffff) << 1) | uVar13 >> 0x1f;
      uVar13 = uVar13 * 2;
      iVar8 = (int)uVar7;
    }
    else {
      uVar7 = lVar14 - 0x7e;
      iVar8 = (int)uVar7;
    }
    if (0xfe < iVar8) {
      return (f32)((uint)fVar5 | 0x7f800000);
    }
    if ((int)uVar7 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      if (0x1f < (1 - uVar7 & 0xffffffff)) {
        return fVar5;
      }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
      uVar9 = (int)uVar7 - 1U & 0x1f;
      uVar11 = (uint)(1 - uVar7);
      uVar15 = uVar12 >> (uVar11 & 0x3f);
      uVar13 = uVar12 << uVar9 | uVar13 >> (uVar11 & 0x3f) | (uint)(uVar13 << uVar9 != 0);
    }
    else {
      uVar15 = (uint)((uVar7 & 0x1ff) << 0x17) | uVar12 & 0x7fffff;
    }
    uVar12 = 0;
    uVar15 = uVar15 + (0x80000000 < uVar13);
    if (uVar13 == 0x80000000) {
      uVar12 = uVar15 & 1;
    }
    return (f32)(uVar12 + uVar15 | (uint)fVar5);
  }
                    /* Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 aAbs@[???] */
  fVar3 = (float)(double)CONCAT44(a,in_f1);
  fVar4 = (float)(double)CONCAT44(b,in_f2);
  if (0x7f800000 < (uint)ABS(fVar3)) {
    return (f32)((uint)fVar1 | 0x400000);
  }
  if (0x7f800000 < (uint)ABS(fVar4)) {
    return (f32)((uint)fVar2 | 0x400000);
  }
  if (ABS(fVar3) == INFINITY) {
    if (ABS(fVar4) != 0.0) {
      return (f32)((uint)fVar5 | 0x7f800000);
    }
  }
  else {
    if (ABS(fVar4) != INFINITY) {
      if (ABS(fVar3) == 0.0) {
        return fVar5;
      }
      if (ABS(fVar4) == 0.0) {
        return fVar5;
      }
      lVar14 = 0;
      if (((uint)fVar3 & 0x7f800000) == 0) {
                    /* Unresolved local var: u32 integerBit@[???] */
        uVar7 = LZCOUNT(uVar12) + 0x38U & 0x3f;
        uVar12 = uVar12 << (int)uVar7;
        lVar14 = 1 - uVar7;
      }
      if (((uint)fVar4 & 0x7f800000) == 0) {
                    /* Unresolved local var: u32 integerBit@[???] */
        uVar7 = LZCOUNT(uVar13) + 0x38U & 0x3f;
        uVar13 = uVar13 << (int)uVar7;
        lVar14 = (lVar14 - uVar7) + 1;
      }
      goto LAB_00072fc0;
    }
    if (ABS(fVar3) != 0.0) {
      return (f32)((uint)fVar5 | 0x7f800000);
    }
  }
  return 9.18355e-41;
}

