
u16 __log2h(u16 a)

{
  ushort uVar1;
  float fVar2;
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  uint uVar6;
  float fVar7;
  undefined2 in_register_00000012;
  int iVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  float fVar13;
  
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u32 result@[???] */
  uVar6 = a & 0x7fff;
  if ((uVar6 - 0x400 & 0xffff) < 0x7800) {
    uVar6 = uVar6 * 0x2000 + 0x38000000;
  }
  else if (uVar6 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar6 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar6 = uVar6 << (LZCOUNT(uVar6 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar6 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar6 = CONCAT22(in_register_00000012,a) << 0xd | 0x7f800000;
  }
  fVar7 = (float)(uVar6 | (a & 0x8000) << 0x10);
                    /* Unresolved local var: f32 ivln2hi@[???]
                       Unresolved local var: f32 ivln2lo@[???]
                       Unresolved local var: f32 Lg1@[???]
                       Unresolved local var: f32 Lg2@[???]
                       Unresolved local var: f32 Lg3@[???]
                       Unresolved local var: f32 Lg4@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 R@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 lo@[???] */
  if ((int)fVar7 < 0x800000) {
    if (fVar7 == 0.0) {
      fVar7 = -1.0 / (fVar7 * fVar7);
      goto LAB_00047478;
    }
    if ((int)fVar7 < 0) {
      fVar7 = (fVar7 - fVar7) / 0.0;
      goto LAB_00047478;
    }
    iVar8 = -0x98;
    fVar7 = fVar7 * 33554432.0;
  }
  else {
    if (0xfe < (uint)fVar7 >> 0x17) goto LAB_00047478;
    iVar8 = -0x7f;
    if (fVar7 == 1.0) {
      fVar7 = 0.0;
      goto LAB_00047478;
    }
  }
  fVar9 = (float)(((int)fVar7 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar10 = fVar9 / (fVar9 + 2.0);
  fVar12 = fVar10 * fVar10;
  fVar13 = fVar12 * fVar12;
  fVar11 = fVar9 * fVar9 * 0.5;
  fVar2 = (float)((uint)(fVar9 - fVar11) & 0xfffff000);
  fVar9 = fVar10 * (fVar9 * fVar9 * 0.5 +
                   fVar12 * (fVar13 * 0.28498787 + 0.6666666) +
                   fVar13 * (fVar13 * 0.24279079 + 0.40000972)) + ((fVar9 - fVar2) - fVar11);
  fVar7 = fVar2 * 1.4428711 + fVar9 * 1.4428711 + (fVar9 + fVar2) * -0.00017605285 +
          (float)(int)(((int)fVar7 + 0x4afb0dU >> 0x17) + iVar8);
LAB_00047478:
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u32 aAbs@[???] */
  fVar2 = ABS(fVar7);
  if ((int)fVar2 + 0xc7800000U < (int)fVar2 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar1 = (ushort)((uint)fVar2 >> 0xd);
    if (((uint)fVar7 & 0x1fff) < 0x1001) {
      uVar5 = uVar1 + 0x4000;
      if (((uint)fVar7 & 0x1fff) == 0x1000) {
        uVar5 = uVar5 + (uVar1 & 1);
      }
    }
    else {
      uVar5 = uVar1 + 0x4001;
    }
  }
  else if ((uint)fVar2 < 0x7f800001) {
    uVar6 = (uint)fVar2 >> 0x17;
    uVar5 = 0x7c00;
    if (uVar6 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar5 = 0;
      if (0x71 - uVar6 < 0x18) {
        uVar3 = (uint)fVar7 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar4 = uVar3 >> (0x71 - uVar6 & 0x1f);
        uVar6 = uVar4 & 0x1fff | (uint)(uVar3 << (uVar6 + 0xf & 0x1f) != 0);
        uVar5 = (ushort)(uVar4 >> 0xd);
        if (uVar6 < 0x1001) {
          if (uVar6 == 0x1000) {
            uVar5 = (uVar5 & 1) + uVar5;
          }
        }
        else {
          uVar5 = uVar5 + 1;
        }
      }
    }
  }
  else {
    uVar5 = (ushort)(((uint)fVar7 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  return uVar5 | (ushort)((uint)fVar7 >> 0x10) & 0x8000;
}

