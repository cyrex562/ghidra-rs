
f32 div_f32(f32 a,f32 b)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  f32 fVar6;
  uint uVar7;
  uint uVar8;
  f32 fVar9;
  f32 fVar10;
  bool bVar11;
  
                    /* Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 implicitBit@[???]
                       Unresolved local var: u32 quietBit@[???]
                       Unresolved local var: u32 significandMask@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 exponentMask@[???]
                       Unresolved local var: u32 qnanRep@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u32 quotientSign@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 reciprocal@[???]
                       Unresolved local var: u32 q31b@[???]
                       Unresolved local var: u32 correction@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u32 residual@[???]
                       Unresolved local var: u32 quotient@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  iVar4 = -0xff;
  fVar10 = (f32)(((uint)b ^ (uint)a) & 0x80000000);
  uVar8 = ((uint)a >> 0x17 & 0xff) - 0xff;
  bVar11 = 0xffffff01 < uVar8;
  if (bVar11) {
    uVar8 = (uint)b >> 0x17;
  }
  uVar2 = (uint)b & 0x7fffff;
  uVar3 = (uint)a & 0x7fffff;
  if (bVar11) {
    uVar8 = (uVar8 & 0xff) - 0xff;
    iVar4 = 0;
  }
  if (bVar11 && 0xffffff01 < uVar8) {
LAB_0004df44:
    uVar2 = uVar2 | 0x800000;
    uVar7 = uVar2 * -0x100 + 0x7504f333;
    uVar8 = uVar2 << 8;
    uVar5 = iVar4 + (((uint)ABS((float)a) >> 0x17) - ((uint)ABS((float)b) >> 0x17));
    lVar1 = (ulonglong)uVar7 * (ulonglong)(uint)-(int)((ulonglong)uVar8 * (ulonglong)uVar7 >> 0x20);
    uVar7 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
    lVar1 = (ulonglong)(uint)-(int)((ulonglong)uVar8 * (ulonglong)uVar7 >> 0x20) * (ulonglong)uVar7;
    uVar7 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
    lVar1 = (ulonglong)(uint)-(int)((ulonglong)uVar8 * (ulonglong)uVar7 >> 0x20) * (ulonglong)uVar7;
    uVar8 = (uint)((ulonglong)(uVar3 << 1 | 0x1000000) *
                   (ulonglong)(((uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1) - 2) >>
                  0x20);
    if (uVar8 < 0x1000000) {
      uVar5 = uVar5 - 1;
      iVar4 = uVar3 * 0x1000000 - uVar2 * uVar8;
    }
    else {
      uVar8 = uVar8 >> 1;
      iVar4 = uVar3 * 0x800000 - uVar8 * uVar2;
    }
    if (0x7f < (int)uVar5) {
      return (f32)((uint)fVar10 | 0x7f800000);
    }
    uVar3 = iVar4 << 1;
    if (-0x7f < (int)uVar5) {
      uVar8 = uVar8 & 0x7fffff | (uint)fVar10;
      if (uVar2 <= uVar3) {
        uVar8 = uVar8 + 1;
      }
      return (f32)(uVar8 + (uVar5 + 0x7f) * 0x800000);
    }
                    /* Unresolved local var: u32 roundedQuotient@[???]
                       Unresolved local var: u32 shiftAmount@[???] */
    if (uVar5 + 0x7f == 0) {
                    /* Unresolved local var: u32 absResult@[???] */
      uVar7 = uVar8 & 0x7fffff;
      if (uVar2 <= uVar3) {
        uVar7 = uVar7 + 1;
      }
      if (0x7fffff < uVar7) {
        return (f32)((uint)fVar10 | 0x800000);
      }
    }
    else if (uVar5 < 0xffffff6a) {
      return fVar10;
    }
    if (uVar2 <= uVar3) {
      uVar8 = uVar8 + 1;
    }
    return (f32)(uVar8 >> (-uVar5 - 0x7e & 0xff) & 0x7fffff | (uint)fVar10);
  }
                    /* Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 aAbs@[???] */
  fVar9 = (f32)ABS((float)a);
  if (0x7f800000 < (uint)fVar9) {
    return (f32)((uint)a | 0x400000);
  }
  fVar6 = (f32)ABS((float)b);
  if (0x7f800000 < (uint)fVar6) {
    return (f32)((uint)b | 0x400000);
  }
  if (fVar9 == INFINITY) {
    if (fVar6 == INFINITY) {
      return DAT_0004e098;
    }
  }
  else {
    if (fVar6 == INFINITY) {
      return fVar10;
    }
    if (fVar9 == 0.0) {
      if (fVar6 == 0.0) {
        fVar10 = DAT_0004e098;
      }
      return fVar10;
    }
    if (fVar6 != 0.0) {
      iVar4 = 0;
      if ((uint)fVar9 < 0x800000) {
                    /* Unresolved local var: u32 integerBit@[???] */
        uVar8 = LZCOUNT(uVar3) + 0x38U & 0x3f;
        uVar3 = uVar3 << uVar8;
        iVar4 = 1 - uVar8;
      }
      if ((uint)fVar6 < 0x800000) {
                    /* Unresolved local var: u32 integerBit@[???] */
        uVar8 = LZCOUNT(uVar2) + 0x38U & 0x3f;
        uVar2 = uVar2 << uVar8;
        iVar4 = uVar8 + iVar4 + -1;
      }
      goto LAB_0004df44;
    }
  }
  return (f32)((uint)fVar10 | 0x7f800000);
}

