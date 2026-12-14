
u16 __log10h(u16 a)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  float fVar6;
  undefined2 in_register_00000012;
  int iVar7;
  float fVar8;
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
  uVar5 = a & 0x7fff;
  if ((uVar5 - 0x400 & 0xffff) < 0x7800) {
    uVar5 = uVar5 * 0x2000 + 0x38000000;
  }
  else if (uVar5 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar5 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar5 = uVar5 << (LZCOUNT(uVar5 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar5 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar5 = CONCAT22(in_register_00000012,a) << 0xd | 0x7f800000;
  }
  fVar6 = (float)(uVar5 | (a & 0x8000) << 0x10);
                    /* Unresolved local var: f32 ivln10hi@[???]
                       Unresolved local var: f32 ivln10lo@[???]
                       Unresolved local var: f32 log10_2hi@[???]
                       Unresolved local var: f32 log10_2lo@[???]
                       Unresolved local var: f32 Lg1@[???]
                       Unresolved local var: f32 Lg2@[???]
                       Unresolved local var: f32 Lg3@[???]
                       Unresolved local var: f32 Lg4@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 dk@[???]
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 R@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 lo@[???] */
  if ((int)fVar6 < 0x800000) {
    if (fVar6 == 0.0) {
      fVar6 = -1.0 / (fVar6 * fVar6);
      goto LAB_0004ad0c;
    }
    if ((int)fVar6 < 0) {
      fVar6 = (fVar6 - fVar6) / 0.0;
      goto LAB_0004ad0c;
    }
    iVar7 = -0x98;
    fVar6 = fVar6 * 33554432.0;
  }
  else {
    if (0xfe < (uint)fVar6 >> 0x17) goto LAB_0004ad0c;
    iVar7 = -0x7f;
    if (fVar6 == 1.0) {
      fVar6 = 0.0;
      goto LAB_0004ad0c;
    }
  }
  fVar11 = (float)(int)(((int)fVar6 + 0x4afb0dU >> 0x17) + iVar7);
  fVar8 = (float)(((int)fVar6 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar9 = fVar8 / (fVar8 + 2.0);
  fVar12 = fVar9 * fVar9;
  fVar13 = fVar12 * fVar12;
  fVar10 = fVar8 * fVar8 * 0.5;
  fVar6 = (float)((uint)(fVar8 - fVar10) & 0xfffff000);
  fVar8 = fVar9 * (fVar8 * fVar8 * 0.5 +
                  fVar12 * (fVar13 * 0.28498787 + 0.6666666) +
                  fVar13 * (fVar13 * 0.24279079 + 0.40000972)) + ((fVar8 - fVar6) - fVar10);
  fVar6 = fVar11 * 0.3010292 +
          fVar6 * 0.43432617 +
          fVar8 * 0.43432617 + fVar11 * 7.903415e-07 + (fVar8 + fVar6) * -3.168997e-05;
LAB_0004ad0c:
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u32 aAbs@[???] */
  fVar8 = ABS(fVar6);
  if ((int)fVar8 + 0xc7800000U < (int)fVar8 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar1 = (ushort)((uint)fVar8 >> 0xd);
    if (((uint)fVar6 & 0x1fff) < 0x1001) {
      uVar4 = uVar1 + 0x4000;
      if (((uint)fVar6 & 0x1fff) == 0x1000) {
        uVar4 = uVar4 + (uVar1 & 1);
      }
    }
    else {
      uVar4 = uVar1 + 0x4001;
    }
  }
  else if ((uint)fVar8 < 0x7f800001) {
    uVar5 = (uint)fVar8 >> 0x17;
    uVar4 = 0x7c00;
    if (uVar5 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar4 = 0;
      if (0x71 - uVar5 < 0x18) {
        uVar2 = (uint)fVar6 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar3 = uVar2 >> (0x71 - uVar5 & 0x1f);
        uVar5 = uVar3 & 0x1fff | (uint)(uVar2 << (uVar5 + 0xf & 0x1f) != 0);
        uVar4 = (ushort)(uVar3 >> 0xd);
        if (uVar5 < 0x1001) {
          if (uVar5 == 0x1000) {
            uVar4 = (uVar4 & 1) + uVar4;
          }
        }
        else {
          uVar4 = uVar4 + 1;
        }
      }
    }
  }
  else {
    uVar4 = (ushort)(((uint)fVar6 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  return uVar4 | (ushort)((uint)fVar6 >> 0x10) & 0x8000;
}

