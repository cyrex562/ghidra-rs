
f32 add_f32(f32 a,f32 b)

{
  f32 fVar1;
  f32 fVar2;
  uint uVar3;
  f32 fVar4;
  f32 fVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  bool bVar10;
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u32 quietBit@[???]
                       Unresolved local var: u32 significandMask@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 qnanRep@[???]
                       Unresolved local var: u32 bRep@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u32 resultSign@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u32 roundGuardSticky@[???] */
  uVar7 = 0x80800000;
  fVar4 = (f32)ABS((float)a);
  fVar2 = (f32)ABS((float)b);
  bVar10 = 0x80800000 < (int)fVar4 + 0x80800000U;
  if (bVar10) {
    uVar7 = (int)fVar2 + 0x80800000;
  }
  if (!bVar10 || uVar7 < 0x80800001) {
    if (0x7f800000 < (uint)fVar4) {
      return (f32)((uint)a | 0x400000);
    }
    if (0x7f800000 < (uint)fVar2) {
      return (f32)((uint)b | 0x400000);
    }
    if (fVar4 == INFINITY) {
      if (((uint)b ^ (uint)a) == 0x80000000) {
        a = DAT_00050d68;
      }
      return a;
    }
    if (fVar2 == INFINITY) {
      return b;
    }
    if (fVar4 == 0.0) {
      if (fVar2 == 0.0) {
        return (f32)((uint)b & (uint)a);
      }
      return b;
    }
    if (fVar2 == 0.0) {
      return a;
    }
  }
  fVar5 = b;
  fVar1 = a;
  if ((uint)fVar4 < (uint)fVar2) {
    fVar5 = a;
    fVar1 = b;
  }
  uVar6 = (uint)ABS((float)fVar5) >> 0x17;
  uVar9 = (uint)ABS((float)fVar1) >> 0x17;
  uVar7 = (uint)fVar1 & 0x7fffff;
  if (uVar9 == 0) {
                    /* Unresolved local var: u32 integerBit@[???] */
    uVar8 = LZCOUNT(uVar7) + 0x38U & 0x3f;
    uVar9 = 1 - uVar8;
    uVar7 = uVar7 << uVar8;
  }
  uVar8 = (uint)fVar5 & 0x7fffff;
  if (uVar6 == 0) {
                    /* Unresolved local var: u32 integerBit@[???] */
    uVar6 = LZCOUNT((uint)fVar5 & 0x7fffff) + 0x38U & 0x3f;
    uVar8 = ((uint)fVar5 & 0x7fffff) << uVar6;
    uVar6 = 1 - uVar6;
  }
  uVar8 = uVar8 << 3 | 0x4000000;
  if (uVar9 == uVar6) {
    uVar3 = uVar8;
  }
  else {
    uVar6 = uVar9 - uVar6;
    uVar3 = 1;
    if ((uVar6 < 0x20) && (uVar3 = uVar8 >> (uVar6 & 0xff), uVar8 << (-uVar6 & 0x1f) != 0)) {
      uVar3 = uVar8 >> (uVar6 & 0xff) | 1;
    }
  }
  uVar7 = uVar7 << 3 | 0x4000000;
  uVar6 = (uint)fVar1 & 0x80000000;
  if ((int)((uint)b ^ (uint)a) < 0) {
    if (uVar7 == uVar3) {
      return DAT_00050d64;
    }
    uVar7 = uVar7 - uVar3;
    if (uVar7 < 0x4000000) {
                    /* Unresolved local var: i32 shift@[???] */
      uVar9 = uVar9 - (LZCOUNT(uVar7) - 5U);
      uVar7 = uVar7 << (LZCOUNT(uVar7) - 5U & 0xff);
      goto LAB_00050d08;
    }
  }
  else {
    uVar7 = uVar3 + uVar7;
                    /* Unresolved local var: u32 sticky@[???] */
    if ((uVar7 & 0x8000000) != 0) {
      uVar9 = uVar9 + 1;
      uVar7 = uVar3 & 1 | uVar7 >> 1;
    }
  }
  if (0xfe < (int)uVar9) {
    return (f32)(uVar6 | 0x7f800000);
  }
LAB_00050d08:
  if ((int)uVar9 < 1) {
    return (f32)(uVar6 | uVar7 >> (4 - uVar9 & 0xff));
  }
  fVar2 = (f32)(uVar7 >> 3 & 0x7fffff | uVar9 << 0x17 | uVar6);
  if (4 < (uVar7 & 7)) {
    fVar2 = (f32)((int)fVar2 + 1);
  }
  if ((uVar7 & 7) == 4) {
    fVar2 = (f32)((int)fVar2 + ((uint)fVar2 & 1));
  }
  return fVar2;
}

