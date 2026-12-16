
u16 __log10h(u16 a)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  short sVar5;
  undefined6 in_register_00000018;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  ushort uVar13;
  longlong lVar14;
  uint uVar15;
  uint uVar16;
  
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 result@[???] */
  uVar15 = a & 0x7fff;
  if ((uVar15 - 0x400 & 0xffff) < 0x7800) {
    uVar8 = ((ulonglong)a & 0x7fff) * 0x2000 + 0x38000000;
  }
  else if (uVar15 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar8 = 0;
    }
    else {
      lVar14 = LZCOUNT((uint)((CONCAT62(in_register_00000018,a) & 0xffffffff) << 0x10) & 0x7fff0000)
      ;
      uVar8 = (ulonglong)(uVar15 << ((int)lVar14 + 0x28U & 0x1f)) ^ 0x800000 |
              0x38800000 - ((lVar14 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar8 = (CONCAT62(in_register_00000018,a) & 0x7ffff) << 0xd | 0x7f800000;
  }
  uVar6 = ((ulonglong)a & 0x8000) << 0x10;
  uVar9 = uVar8 | uVar6;
  fVar10 = (float)uVar9;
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
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 t2@[???]
                       Unresolved local var: f32 R@[???]
                       Unresolved local var: f32 lo@[???]
                       Unresolved local var: f32 dk@[???] */
  if ((int)fVar10 < 0x800000) {
    if (fVar10 == 0.0) {
      fVar10 = -1.0 / (fVar10 * fVar10);
      goto LAB_0005d32c;
    }
    if ((int)fVar10 < 0) {
      fVar10 = (fVar10 - fVar10) / 0.0;
      goto LAB_0005d32c;
    }
    iVar7 = -0x98;
    uVar9 = (ulonglong)(uint)(fVar10 * 33554432.0);
  }
  else {
    if (0xfe < (uVar8 & 0xffffffff | uVar6) >> 0x17) goto LAB_0005d32c;
    iVar7 = -0x7f;
    if (((uVar9 ^ 0x3f800000) & 0xffffffff) == 0) {
      fVar10 = 0.0;
      goto LAB_0005d32c;
    }
  }
  fVar10 = (float)(((uint)(uVar9 + 0x4afb0d) & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar12 = fVar10 / (fVar10 + 2.0);
  fVar2 = fVar10 * fVar10 * 0.5;
  fVar3 = fVar12 * fVar12;
  fVar4 = fVar3 * fVar3;
  fVar11 = (float)((uint)(fVar10 - fVar2) & 0xfffff000);
  fVar12 = ((fVar10 - fVar11) - fVar2) +
           fVar12 * (fVar2 + fVar3 * (fVar4 * 0.28498787 + 0.6666666) +
                             fVar4 * (fVar4 * 0.24279079 + 0.40000972));
  fVar10 = (float)((double)CONCAT44(0x43300000,
                                    (int)((uVar9 + 0x4afb0d & 0xffffffff) >> 0x17) + iVar7 ^
                                    0x80000000) - 4503601774854144.0);
  fVar10 = fVar10 * 0.3010292 +
           fVar11 * 0.43432617 +
           fVar12 * 0.43432617 + fVar10 * 7.903415e-07 + (fVar12 + fVar11) * -3.168997e-05;
LAB_0005d32c:
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar12 = ABS(fVar10);
  if ((int)fVar12 + 0xc7800000U < (int)fVar12 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar5 = (short)((uint)fVar10 >> 0xd);
    if (((uint)fVar10 & 0x1fff) < 0x1001) {
      uVar13 = sVar5 + 0x4000;
      if (((uint)fVar10 & 0x1fff) == 0x1000) {
        uVar13 = uVar13 + ((ushort)((uint)fVar10 >> 0xd) & 1);
      }
    }
    else {
      uVar13 = sVar5 + 0x4001;
    }
  }
  else if ((uint)fVar12 < 0x7f800001) {
    uVar15 = (uint)fVar10 >> 0x17 & 0xff;
    uVar13 = 0x7c00;
    if (uVar15 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar13 = 0;
      if (0x71 - uVar15 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar16 = (uint)fVar10 & 0x7fffff | 0x800000;
        uVar1 = uVar16 >> (0x71 - uVar15 & 0x3f);
        uVar15 = uVar1 & 0x1fff | (uint)(uVar16 << (uVar15 + 0xf & 0x1f) != 0);
        uVar13 = (ushort)(uVar1 >> 0xd);
        if (uVar15 < 0x1001) {
          if (uVar15 == 0x1000) {
            uVar13 = ((ushort)(uVar1 >> 0xd) & 1) + uVar13;
          }
        }
        else {
          uVar13 = uVar13 + 1;
        }
      }
    }
  }
  else {
    uVar13 = (ushort)((uint)fVar10 >> 0xd) & 0x1ff | 0x7e00;
  }
  return uVar13 | (ushort)((uint)fVar10 >> 0x10) & 0x8000;
}

