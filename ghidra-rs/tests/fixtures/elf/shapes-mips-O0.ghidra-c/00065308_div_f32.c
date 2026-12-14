
f32 div_f32(f32 a,f32 b)

{
  uint uVar1;
  longlong lVar2;
  uint uVar3;
  int iVar4;
  f32 fVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint in_f0;
  uint in_f1;
  
                    /* Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 implicitBit@[???]
                       Unresolved local var: u32 quietBit@[???]
                       Unresolved local var: u32 significandMask@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 exponentMask@[???]
                       Unresolved local var: u32 qnanRep@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u32 quotientSign@[???]
                       Unresolved local var: u32 q31b@[???]
                       Unresolved local var: u32 reciprocal@[???]
                       Unresolved local var: u32 correction@[???]
                       Unresolved local var: u32 quotient@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u32 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar7 = (in_f0 & 0x7fffffff) >> 0x17;
  uVar8 = in_f1 & 0x7fffff;
  uVar6 = in_f0 & 0x7fffff;
  fVar5 = (f32)((in_f1 ^ in_f0) & 0x80000000);
  uVar1 = (in_f1 & 0x7fffffff) >> 0x17;
  if ((uVar7 - 0xff < 0xffffff02) || (iVar9 = 0, uVar1 - 0xff < 0xffffff02)) {
                    /* Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 bAbs@[???] */
    uVar3 = in_f0 & 0x7fffffff;
    if (0x7f800000 < uVar3) {
      return (f32)(in_f0 | 0x400000);
    }
    uVar10 = in_f1 & 0x7fffffff;
    if (0x7f800000 < uVar10) {
      return (f32)(in_f1 | 0x400000);
    }
    if (uVar3 == 0x7f800000) {
      if (uVar10 == 0x7f800000) {
        return NAN;
      }
      return (f32)((uint)fVar5 | 0x7f800000);
    }
    if (uVar10 == 0x7f800000) {
      return fVar5;
    }
    if (uVar3 == 0) {
      if (uVar10 == 0) {
        return NAN;
      }
      return fVar5;
    }
    if (uVar10 == 0) {
      return (f32)((uint)fVar5 | 0x7f800000);
    }
    iVar9 = 0;
    if (uVar3 >> 0x17 == 0) {
                    /* Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u6 shift@[???] */
      iVar9 = LZCOUNT(uVar6);
      uVar6 = uVar6 << (iVar9 + 0x38U & 0x1f);
      iVar9 = 1 - (iVar9 + 0x38U & 0x3f);
    }
    if (uVar10 >> 0x17 == 0) {
                    /* Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u6 shift@[???] */
      iVar4 = LZCOUNT(uVar8);
      uVar8 = uVar8 << (iVar4 + 0x38U & 0x1f);
      iVar9 = (iVar4 + 0x38U & 0x3f) + iVar9 + -1;
    }
  }
  uVar8 = uVar8 | 0x800000;
  uVar3 = uVar8 * 0x100;
  uVar10 = uVar8 * -0x100 + 0x7504f333;
  lVar2 = (ulonglong)(uint)-(int)((ulonglong)uVar10 * (ulonglong)uVar3 >> 0x20) * (ulonglong)uVar10;
  uVar10 = (uint)lVar2 >> 0x1f | (int)((ulonglong)lVar2 >> 0x20) << 1;
  lVar2 = (ulonglong)uVar10 * (ulonglong)(uint)-(int)((ulonglong)uVar10 * (ulonglong)uVar3 >> 0x20);
  uVar10 = (uint)lVar2 >> 0x1f | (int)((ulonglong)lVar2 >> 0x20) << 1;
  lVar2 = (ulonglong)uVar10 * (ulonglong)(uint)-(int)((ulonglong)uVar10 * (ulonglong)uVar3 >> 0x20);
  uVar3 = (uint)((ulonglong)(((uint)lVar2 >> 0x1f | (int)((ulonglong)lVar2 >> 0x20) << 1) - 2) *
                 (ulonglong)(uVar6 << 1 | 0x1000000) >> 0x20);
  uVar7 = iVar9 + (uVar7 - uVar1);
  if (uVar3 >> 0x18 == 0) {
    uVar7 = uVar7 - 1;
    iVar9 = uVar6 * 0x1000000 - uVar8 * uVar3;
  }
  else {
    uVar3 = uVar3 >> 1;
    iVar9 = uVar6 * 0x800000 - uVar3 * uVar8;
  }
  if ((int)uVar7 < 0x80) {
    uVar6 = iVar9 << 1;
    if ((int)uVar7 < -0x7e) {
                    /* Unresolved local var: u32 roundedQuotient@[???]
                       Unresolved local var: u32 shiftAmount@[???]
                       Unresolved local var: u32 denormQuotient@[???] */
      if (uVar7 + 0x7f == 0) {
                    /* Unresolved local var: u32 absResult@[???] */
        if ((uVar3 & 0x7fffff) + (uVar6 < uVar8 ^ 1) >> 0x17 != 0) {
          return (f32)((uint)fVar5 | 0x800000);
        }
      }
      else if (uVar7 < 0xffffff6a) {
        return fVar5;
      }
      fVar5 = (f32)(uVar3 + (uVar6 < uVar8 ^ 1) >> (-uVar7 - 0x7e & 0x1f) & 0x7fffff | (uint)fVar5);
    }
    else {
      fVar5 = (f32)((uVar3 & 0x7fffff | (uint)fVar5) + (uVar6 < uVar8 ^ 1) +
                   (uVar7 + 0x7f) * 0x800000);
    }
  }
  else {
    fVar5 = (f32)((uint)fVar5 | 0x7f800000);
  }
  return fVar5;
}

