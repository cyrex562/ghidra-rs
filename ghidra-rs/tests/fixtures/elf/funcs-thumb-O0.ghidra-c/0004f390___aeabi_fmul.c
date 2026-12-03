
f32 __aeabi_fmul(f32 a,f32 b)

{
  ulonglong uVar1;
  uint in_r0;
  uint uVar2;
  uint in_r1;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  f32 fVar9;
  bool bVar10;
  
                    /* Unresolved local var: u32 productSign@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u32 bSignificand@[???]
                       Unresolved local var: u32 aSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 integerBit@[???]
                       Unresolved local var: u32 quietBit@[???]
                       Unresolved local var: u32 significandMask@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 qnanRep@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 minNormalRep@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u32 productHi@[???]
                       Unresolved local var: u32 productLo@[???]
                       Unresolved local var: u32 result@[???] */
  iVar7 = -0xff;
  fVar9 = (f32)((in_r1 ^ in_r0) & 0x80000000);
  uVar8 = (in_r0 >> 0x17 & 0xff) - 0xff;
  bVar10 = 0xffffff01 < uVar8;
  if (bVar10) {
    uVar8 = in_r1 >> 0x17;
  }
  uVar6 = in_r1 & 0x7fffff;
  uVar3 = in_r0 & 0x7fffff;
  if (bVar10) {
    uVar8 = (uVar8 & 0xff) - 0xff;
    iVar7 = 0;
  }
  if (!bVar10 || uVar8 < 0xffffff02) {
                    /* Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 aAbs@[???] */
    uVar8 = in_r0 & 0x7fffffff;
    if (0x7f800000 < uVar8) {
      return (f32)(in_r0 | 0x400000);
    }
    uVar2 = in_r1 & 0x7fffffff;
    if (0x7f800000 < uVar2) {
      return (f32)(in_r1 | 0x400000);
    }
    uVar5 = uVar2;
    if ((uVar8 == 0x7f800000) || (uVar5 = uVar8, uVar2 == 0x7f800000)) {
      if (uVar5 == 0) {
        return DAT_0004f570;
      }
      return (f32)((uint)fVar9 | 0x7f800000);
    }
    if (uVar8 == 0 || uVar2 == 0) {
      return fVar9;
    }
    iVar7 = 0;
    if (uVar8 < 0x800000) {
                    /* Unresolved local var: u32 integerBit@[???] */
      uVar8 = LZCOUNT(uVar3) + 0x38U & 0x3f;
      iVar7 = 1 - uVar8;
      uVar3 = uVar3 << uVar8;
    }
    if (uVar2 < 0x800000) {
                    /* Unresolved local var: u32 integerBit@[???] */
      uVar8 = LZCOUNT(uVar6) + 0x38U & 0x3f;
      uVar6 = uVar6 << uVar8;
      iVar7 = (iVar7 - uVar8) + 1;
    }
  }
  iVar7 = ((in_r0 & 0x7fffffff) >> 0x17) + ((in_r1 & 0x7fffffff) >> 0x17) + iVar7;
  uVar1 = (ulonglong)(uVar3 | 0x800000) * (ulonglong)(uVar6 << 8 | 0x80000000);
  iVar4 = iVar7 + -0x7f;
  if ((uVar1 & 0x80000000000000) == 0) {
    uVar1 = uVar1 * 2;
  }
  else {
    iVar4 = iVar7 + -0x7e;
  }
  if (0xfe < iVar4) {
    return (f32)((uint)fVar9 | 0x7f800000);
  }
  uVar3 = (uint)(uVar1 >> 0x20);
  uVar8 = (uint)uVar1;
  if (iVar4 < 1) {
                    /* Unresolved local var: u32 shift@[???] */
    uVar6 = 1 - iVar4;
    if (0x1f < uVar6) {
      return fVar9;
    }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
    uVar5 = iVar4 - 1U & 0x1f;
    uVar2 = uVar3 >> (uVar6 & 0xff);
    uVar3 = uVar3 << uVar5 | uVar8 >> (uVar6 & 0xff);
    iVar7 = uVar8 << uVar5;
    uVar8 = uVar3;
    if (iVar7 != 0) {
      uVar8 = uVar3 | 1;
    }
  }
  else {
    uVar2 = uVar3 & 0x7fffff | iVar4 << 0x17;
  }
  if (0x80000000 < uVar8) {
    uVar2 = uVar2 + 1;
  }
  if (uVar8 == 0x80000000) {
    uVar2 = uVar2 + (uVar2 & 1);
  }
  return (f32)(uVar2 | (uint)fVar9);
}

