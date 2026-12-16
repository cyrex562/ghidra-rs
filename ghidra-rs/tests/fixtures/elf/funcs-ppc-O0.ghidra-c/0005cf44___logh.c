
u16 __logh(u16 a)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  short sVar6;
  undefined6 in_register_00000018;
  ulonglong uVar7;
  int iVar8;
  ulonglong uVar9;
  ulonglong uVar10;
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
    uVar9 = ((ulonglong)a & 0x7fff) * 0x2000 + 0x38000000;
  }
  else if (uVar15 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar9 = 0;
    }
    else {
      lVar14 = LZCOUNT((uint)((CONCAT62(in_register_00000018,a) & 0xffffffff) << 0x10) & 0x7fff0000)
      ;
      uVar9 = (ulonglong)(uVar15 << ((int)lVar14 + 0x28U & 0x1f)) ^ 0x800000 |
              0x38800000 - ((lVar14 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar9 = (CONCAT62(in_register_00000018,a) & 0x7ffff) << 0xd | 0x7f800000;
  }
  uVar7 = ((ulonglong)a & 0x8000) << 0x10;
  uVar10 = uVar9 | uVar7;
  fVar11 = (float)uVar10;
                    /* Unresolved local var: f32 ln2_hi@[???]
                       Unresolved local var: f32 ln2_lo@[???]
                       Unresolved local var: f32 Lg1@[???]
                       Unresolved local var: f32 Lg2@[???]
                       Unresolved local var: f32 Lg3@[???]
                       Unresolved local var: f32 Lg4@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t2@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 R@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 dk@[???] */
  if ((int)fVar11 < 0x800000) {
    if (fVar11 == 0.0) {
      fVar11 = -1.0 / (fVar11 * fVar11);
      goto LAB_0005d140;
    }
    if ((int)fVar11 < 0) {
      fVar11 = (fVar11 - fVar11) / 0.0;
      goto LAB_0005d140;
    }
    iVar8 = -0x98;
    uVar10 = (ulonglong)(uint)(fVar11 * 33554432.0);
  }
  else {
    if (0xfe < (uVar9 & 0xffffffff | uVar7) >> 0x17) goto LAB_0005d140;
    iVar8 = -0x7f;
    if (((uVar10 ^ 0x3f800000) & 0xffffffff) == 0) {
      fVar11 = 0.0;
      goto LAB_0005d140;
    }
  }
  fVar12 = (float)(((uint)(uVar10 + 0x4afb0d) & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar2 = fVar12 / (fVar12 + 2.0);
  fVar4 = fVar2 * fVar2;
  fVar5 = fVar4 * fVar4;
  fVar3 = fVar12 * fVar12 * 0.5;
  fVar11 = (float)((double)CONCAT44(0x43300000,
                                    (int)((uVar10 + 0x4afb0d & 0xffffffff) >> 0x17) + iVar8 ^
                                    0x80000000) - 4503601774854144.0);
  fVar11 = fVar11 * 0.6931381 +
           fVar12 + ((fVar11 * 9.058001e-06 +
                     fVar2 * (fVar3 + fVar4 * (fVar5 * 0.28498787 + 0.6666666) +
                                      fVar5 * (fVar5 * 0.24279079 + 0.40000972))) - fVar3);
LAB_0005d140:
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar12 = ABS(fVar11);
  if ((int)fVar12 + 0xc7800000U < (int)fVar12 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar6 = (short)((uint)fVar11 >> 0xd);
    if (((uint)fVar11 & 0x1fff) < 0x1001) {
      uVar13 = sVar6 + 0x4000;
      if (((uint)fVar11 & 0x1fff) == 0x1000) {
        uVar13 = uVar13 + ((ushort)((uint)fVar11 >> 0xd) & 1);
      }
    }
    else {
      uVar13 = sVar6 + 0x4001;
    }
  }
  else if ((uint)fVar12 < 0x7f800001) {
    uVar15 = (uint)fVar11 >> 0x17 & 0xff;
    uVar13 = 0x7c00;
    if (uVar15 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar13 = 0;
      if (0x71 - uVar15 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar16 = (uint)fVar11 & 0x7fffff | 0x800000;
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
    uVar13 = (ushort)((uint)fVar11 >> 0xd) & 0x1ff | 0x7e00;
  }
  return uVar13 | (ushort)((uint)fVar11 >> 0x10) & 0x8000;
}

