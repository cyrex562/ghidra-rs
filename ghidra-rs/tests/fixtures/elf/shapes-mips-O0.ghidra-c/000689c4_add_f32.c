
f32 add_f32(f32 a,f32 b)

{
  f32 fVar1;
  f32 fVar2;
  f32 fVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  f32 fVar10;
  f32 in_f0;
  f32 in_f1;
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u32 quietBit@[???]
                       Unresolved local var: u32 significandMask@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 qnanRep@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 bRep@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u32 resultSign@[???]
                       Unresolved local var: u32 roundGuardSticky@[???]
                       Unresolved local var: u32 result@[???] */
  fVar1 = (f32)ABS((float)in_f0);
  fVar2 = (f32)ABS((float)in_f1);
  if (((int)fVar1 + 0x80800000U < 0x80800001) || ((int)fVar2 + 0x80800000U < 0x80800001)) {
    if (0x7f800000 < (uint)fVar1) {
      return (f32)((uint)in_f0 | 0x400000);
    }
    if (0x7f800000 < (uint)fVar2) {
      return (f32)((uint)in_f1 | 0x400000);
    }
    if (fVar1 == INFINITY) {
      if (((uint)in_f1 ^ (uint)in_f0) == 0x80000000) {
        in_f0 = NAN;
      }
      return in_f0;
    }
    if (fVar2 == INFINITY) {
      return in_f1;
    }
    if (fVar1 == 0.0) {
      if (fVar2 == 0.0) {
        return (f32)((uint)in_f1 & (uint)in_f0);
      }
      return in_f1;
    }
    if (fVar2 == 0.0) {
      return in_f0;
    }
  }
  fVar10 = in_f1;
  fVar3 = in_f0;
  if ((uint)fVar1 < (uint)fVar2) {
    fVar10 = in_f0;
    fVar3 = in_f1;
  }
  uVar8 = (uint)fVar3 & 0x7fffff;
  uVar5 = (uint)ABS((float)fVar3) >> 0x17;
  uVar7 = (uint)ABS((float)fVar10) >> 0x17;
  if (uVar5 == 0) {
                    /* Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u6 shift@[???] */
    iVar4 = LZCOUNT(uVar8);
    uVar8 = uVar8 << (iVar4 + 0x38U & 0x1f);
    uVar5 = 1 - (iVar4 + 0x38U & 0x3f);
  }
  uVar6 = (uint)fVar10 & 0x7fffff;
  if (uVar7 == 0) {
                    /* Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u6 shift@[???] */
    uVar7 = LZCOUNT((uint)fVar10 & 0x7fffff) + 0x38;
    uVar6 = ((uint)fVar10 & 0x7fffff) << (uVar7 & 0x1f);
    uVar7 = 1 - (uVar7 & 0x3f);
  }
  uVar6 = uVar6 << 3 | 0x4000000;
  if (uVar5 == uVar7) {
    uVar9 = uVar6;
  }
  else {
    uVar7 = uVar5 - uVar7;
    uVar9 = 1;
    if (uVar7 < 0x20) {
      uVar9 = uVar6 >> (uVar7 & 0x1f) | (uint)(uVar6 << (-uVar7 & 0x1f) != 0);
    }
  }
  uVar7 = (uint)fVar3 & 0x80000000;
  uVar8 = uVar8 << 3 | 0x4000000;
  if ((int)((uint)in_f1 ^ (uint)in_f0) < 0) {
    if (uVar8 == uVar9) {
      return 0.0;
    }
    uVar8 = uVar8 - uVar9;
    if (uVar8 >> 0x1a == 0) {
                    /* Unresolved local var: i32 shift@[???] */
      uVar5 = uVar5 - (LZCOUNT(uVar8) - 5U);
      uVar8 = uVar8 << (LZCOUNT(uVar8) - 5U & 0x1f);
      goto LAB_00068bc0;
    }
  }
  else {
    uVar8 = uVar9 + uVar8;
    if ((uVar8 & 0x8000000) != 0) {
                    /* Unresolved local var: u32 sticky@[???] */
      uVar5 = uVar5 + 1;
      uVar8 = uVar8 >> 1 | uVar9 & 1;
    }
  }
  if (0xfe < (int)uVar5) {
    return (f32)(uVar7 | 0x7f800000);
  }
LAB_00068bc0:
  if ((int)uVar5 < 1) {
    return (f32)(uVar8 >> (4 - uVar5 & 0x1f) | uVar7);
  }
  uVar5 = (uVar8 >> 3 & 0x7fffff | uVar5 << 0x17 | uVar7) + (uint)(4 < (uVar8 & 7));
  return (f32)(((uVar8 & 7) == 4 & uVar5) + uVar5);
}

