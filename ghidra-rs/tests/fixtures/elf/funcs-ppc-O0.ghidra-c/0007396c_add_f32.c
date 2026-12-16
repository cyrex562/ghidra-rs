
/* WARNING: Unknown calling convention */

f32 add_f32(f32 a,f32 b)

{
  float fVar1;
  float fVar2;
  uint uVar3;
  float fVar5;
  ulonglong uVar4;
  f32 fVar6;
  uint uVar7;
  ulonglong uVar8;
  float fVar10;
  longlong lVar9;
  ulonglong uVar11;
  ulonglong uVar12;
  int iVar14;
  ulonglong uVar13;
  undefined4 in_f1;
  undefined4 in_f2;
  
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  fVar2 = (float)(double)CONCAT44(b,in_f2);
  uVar8 = (ulonglong)(uint)fVar2;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u32 quietBit@[???]
                       Unresolved local var: u32 significandMask@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 qnanRep@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 bRep@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: u32 resultSign@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u32 roundGuardSticky@[???]
                       Unresolved local var: u32 result@[???] */
  fVar5 = ABS(fVar1);
  fVar10 = ABS(fVar2);
  if (((int)fVar5 + 0x80800000U < 0x80800001) || ((int)fVar10 + 0x80800000U < 0x80800001)) {
    if (0x7f800000 < (uint)fVar5) {
      return (f32)((uint)fVar1 | 0x400000);
    }
    if (0x7f800000 < (uint)fVar10) {
      return (f32)((uint)fVar2 | 0x400000);
    }
    if (fVar5 == INFINITY) {
      fVar6 = (f32)-(float)((uint)fVar2 ^ (uint)fVar1);
      if (fVar6 == 0.0) {
        fVar6 = 9.18355e-41;
      }
      return fVar6;
    }
    if (fVar10 == INFINITY) {
      return (f32)fVar5;
    }
    if (ABS(fVar1) == 0.0) {
      if (ABS(fVar2) == 0.0) {
        return (f32)((uint)fVar2 & (uint)fVar1);
      }
      return (f32)fVar5;
    }
    if (ABS(fVar2) == 0.0) {
      return (f32)fVar5;
    }
  }
  if ((uint)fVar5 < (uint)fVar10) {
    uVar3 = (uint)fVar2 >> 0x17;
    uVar11 = (ulonglong)((uint)fVar1 >> 0x17) & 0xff;
    uVar13 = (ulonglong)(uint)fVar2 & 0x7fffff;
    iVar14 = (int)uVar13;
    uVar8 = (ulonglong)(uint)fVar1;
    fVar5 = fVar2;
    if ((uVar3 & 0xff) == 0) goto LAB_00073a4c;
LAB_000739d4:
    uVar4 = (ulonglong)uVar3 & 0xff;
    uVar8 = uVar8 & 0x7fffff;
    iVar14 = (int)uVar8;
  }
  else {
    uVar3 = (uint)fVar1 >> 0x17;
    uVar11 = (ulonglong)((uint)fVar2 >> 0x17) & 0xff;
    uVar13 = (ulonglong)(uint)fVar1 & 0x7fffff;
    iVar14 = (int)uVar13;
    fVar5 = fVar1;
    if ((uVar3 & 0xff) != 0) goto LAB_000739d4;
LAB_00073a4c:
                    /* Unresolved local var: u32 integerBit@[???] */
    uVar4 = LZCOUNT(iVar14) + 0x38U & 0x3f;
    uVar13 = (ulonglong)(uint)(iVar14 << (int)uVar4);
    uVar4 = 1 - uVar4;
    uVar8 = uVar8 & 0x7fffff;
    iVar14 = (int)uVar8;
  }
  if (uVar11 == 0) {
                    /* Unresolved local var: u32 integerBit@[???] */
    uVar11 = LZCOUNT(iVar14) + 0x38U & 0x3f;
    uVar8 = (ulonglong)(uint)(iVar14 << (int)uVar11);
    uVar11 = 1 - uVar11;
  }
  uVar8 = (uVar8 & 0x1fffffff) << 3 | 0x4000000;
  if ((uVar4 & 0xffffffff) == (uVar11 & 0xffffffff)) {
    uVar12 = uVar8;
  }
  else {
    uVar12 = 1;
    if ((uVar4 - uVar11 & 0xffffffff) < 0x20) {
      uVar3 = (uint)(uVar4 - uVar11);
                    /* Unresolved local var: u32 sticky@[???] */
      uVar7 = (uint)uVar8;
      uVar12 = (ulonglong)(uVar7 >> (uVar3 & 0x3f)) | (ulonglong)(uVar7 << (-uVar3 & 0x1f) != 0);
    }
  }
  uVar3 = (uint)fVar5 & 0x80000000;
  uVar8 = (uVar13 & 0x1fffffff) << 3 | 0x4000000;
  if ((int)((uint)fVar2 ^ (uint)fVar1) < 0) {
    if (uVar8 == uVar12) {
      return 9.18355e-41;
    }
    uVar8 = uVar8 - uVar12;
    if ((uVar8 & 0xfc000000) == 0) {
                    /* Unresolved local var: i32 shift@[???] */
      lVar9 = LZCOUNT((int)uVar8) + -5;
      uVar8 = (ulonglong)(uint)((int)uVar8 << ((uint)lVar9 & 0x3f));
      uVar4 = uVar4 - lVar9;
      goto LAB_00073ba0;
    }
  }
  else {
    uVar8 = uVar12 + uVar8;
    if ((uVar8 & 0x8000000) != 0) {
                    /* Unresolved local var: u32 sticky@[???] */
      uVar8 = (uVar8 & 0xffffffff) >> 1 | uVar12 & 1;
      uVar4 = uVar4 + 1;
    }
  }
  if (0xfe < (int)uVar4) {
    return (f32)(uVar3 | 0x7f800000);
  }
LAB_00073ba0:
  if ((int)uVar4 < 1) {
    return (f32)((uint)uVar8 >> (4U - (int)uVar4 & 0x3f) | uVar3);
  }
  uVar7 = 0;
  uVar3 = ((uint)((uVar4 & 0x1ff) << 0x17) | (uint)((uVar8 & 0xffffffff) >> 3) & 0x7fffff | uVar3) +
          (uint)(4 < (uVar8 & 7));
  if ((uVar8 & 7) == 4) {
    uVar7 = uVar3 & 1;
  }
  return (f32)(uVar7 + uVar3);
}

