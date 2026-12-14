
f32 __mulsf3(f32 a,f32 b)

{
  f32 fVar1;
  f32 fVar2;
  ulonglong uVar3;
  f32 fVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  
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
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u32 productSign@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u32 productHi@[???]
                       Unresolved local var: u32 productLo@[???]
                       Unresolved local var: u32 result@[???] */
  uVar7 = (uint)b & 0x7fffff;
  uVar9 = (uint)a & 0x7fffff;
  fVar4 = (f32)(((uint)b ^ (uint)a) & 0x80000000);
  if ((((uint)ABS((float)a) >> 0x17) - 0xff < 0xffffff02) ||
     (iVar10 = 0, ((uint)ABS((float)b) >> 0x17) - 0xff < 0xffffff02)) {
                    /* Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 bAbs@[???] */
    fVar1 = (f32)ABS((float)a);
    if (0x7f800000 < (uint)fVar1) {
      return (f32)((uint)a | 0x400000);
    }
    fVar2 = (f32)ABS((float)b);
    if (0x7f800000 < (uint)fVar2) {
      return (f32)((uint)b | 0x400000);
    }
    if (fVar1 == INFINITY) {
      if (fVar2 == 0.0) {
        return NAN;
      }
      return (f32)((uint)fVar4 | 0x7f800000);
    }
    if (fVar2 == INFINITY) {
      if (fVar1 == 0.0) {
        return NAN;
      }
      return (f32)((uint)fVar4 | 0x7f800000);
    }
    if (fVar1 == 0.0) {
      return fVar4;
    }
    if (fVar2 == 0.0) {
      return fVar4;
    }
    iVar10 = 0;
    if ((uint)fVar1 >> 0x17 == 0) {
                    /* Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u6 shift@[???] */
      iVar10 = LZCOUNT(uVar9);
      uVar9 = uVar9 << (iVar10 + 0x38U & 0x1f);
      iVar10 = 1 - (iVar10 + 0x38U & 0x3f);
    }
    if ((uint)fVar2 >> 0x17 == 0) {
                    /* Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u6 shift@[???] */
      iVar5 = LZCOUNT(uVar7);
      uVar7 = uVar7 << (iVar5 + 0x38U & 0x1f);
      iVar10 = (iVar10 - (iVar5 + 0x38U & 0x3f)) + 1;
    }
  }
  iVar10 = ((uint)ABS((float)a) >> 0x17) + ((uint)ABS((float)b) >> 0x17) + iVar10;
  uVar3 = (ulonglong)(uVar7 << 8 | 0x80000000) * (ulonglong)(uVar9 | 0x800000);
  iVar5 = iVar10 + -0x7f;
  if ((uVar3 & 0x80000000000000) == 0) {
    uVar3 = uVar3 * 2;
  }
  else {
    iVar5 = iVar10 + -0x7e;
  }
  if (iVar5 < 0xff) {
    uVar9 = (uint)(uVar3 >> 0x20);
    uVar7 = (uint)uVar3;
    if (iVar5 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      uVar6 = 1 - iVar5;
      if (0x1f < uVar6) {
        return fVar4;
      }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
      uVar8 = uVar9 >> (uVar6 & 0x1f);
      uVar7 = uVar9 << (iVar5 - 1U & 0x1f) | uVar7 >> (uVar6 & 0x1f) |
              (uint)(uVar7 << (iVar5 - 1U & 0x1f) != 0);
    }
    else {
      uVar8 = uVar9 & 0x7fffff | iVar5 << 0x17;
    }
    uVar8 = uVar8 + (0x80000000 < uVar7);
    fVar4 = (f32)((uVar7 == 0x80000000 & uVar8) + uVar8 | (uint)fVar4);
  }
  else {
    fVar4 = (f32)((uint)fVar4 | 0x7f800000);
  }
  return fVar4;
}

