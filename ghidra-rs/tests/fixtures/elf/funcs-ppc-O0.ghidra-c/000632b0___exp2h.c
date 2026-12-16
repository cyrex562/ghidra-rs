
u16 __exp2h(u16 x)

{
  bool bVar1;
  uint uVar2;
  ulonglong uVar3;
  short sVar4;
  undefined6 in_register_00000018;
  ulonglong uVar5;
  float fVar6;
  ulonglong uVar7;
  float fVar8;
  ushort uVar9;
  longlong lVar10;
  uint uVar11;
  uint uVar12;
  double dVar13;
  double dVar14;
  
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???] */
  uVar11 = x & 0x7fff;
  if ((uVar11 - 0x400 & 0xffff) < 0x7800) {
    uVar7 = ((ulonglong)x & 0x7fff) * 0x2000 + 0x38000000;
  }
  else if (uVar11 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      uVar7 = 0;
    }
    else {
      lVar10 = LZCOUNT((uint)((CONCAT62(in_register_00000018,x) & 0xffffffff) << 0x10) & 0x7fff0000)
      ;
      uVar7 = (ulonglong)(uVar11 << ((int)lVar10 + 0x28U & 0x1f)) ^ 0x800000 |
              0x38800000 - ((lVar10 + 0x1b) * 0x800000 & 0xf800000U);
    }
  }
  else {
    uVar7 = (CONCAT62(in_register_00000018,x) & 0x7ffff) << 0xd | 0x7f800000;
  }
  uVar5 = ((ulonglong)x & 0x8000) << 0x10;
  fVar6 = (float)((uint)uVar7 | (uint)uVar5);
                    /* Unresolved local var: u32 ix@[???]
                       Unresolved local var: u32 tblsiz@[???]
                       Unresolved local var: f32 redux@[???]
                       Unresolved local var: f32 P1@[???]
                       Unresolved local var: f32 P2@[???]
                       Unresolved local var: f32 P3@[???]
                       Unresolved local var: f32 P4@[???]
                       Unresolved local var: u32 i_0@[???]
                       Unresolved local var: f32 uf@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 uk@[???] */
  uVar3 = uVar7 & 0x7fffffff;
  if (uVar3 < 0x42fc0001) {
    if (uVar3 < 0x33000001) {
      fVar6 = fVar6 + 1.0;
      goto LAB_0006347c;
    }
  }
  else {
    if (0x7f800000 < uVar3) goto LAB_0006347c;
    if (0x42ffffff < (int)fVar6) {
      fVar6 = fVar6 * 1.7014118e+38;
      goto LAB_0006347c;
    }
    if (((int)fVar6 < 0) &&
       (((bVar1 = 0x618a < (uVar7 & 0xffffffff | uVar5) >> 0x11, bVar1 || ((uVar7 & 0xffff) != 0))
        && (bVar1)))) {
      fVar6 = 0.0;
      goto LAB_0006347c;
    }
  }
  uVar7 = (ulonglong)(uint)(fVar6 + 786432.0) + 8;
  dVar13 = (double)(fVar6 - (fVar6 + 786432.0 + -786432.0));
  dVar14 = *(double *)(__anon_939536937 + ((uint)((uVar7 & 0xffffffff) << 3) & 0x78)) * dVar13;
  fVar6 = (float)((*(double *)(__anon_939536937 + ((uint)((uVar7 & 0xffffffff) << 3) & 0x78)) +
                   (dVar13 * 0.24022650718688965 + 0.6931471824645996) * dVar14 +
                  (dVar13 * 0.009618354961276054 + 0.055505409836769104) * dVar13 * dVar13 * dVar14)
                 * (double)((ulonglong)
                            (((uint)((uVar7 & 0xffffffff) << 0x10) & 0xfff00000) + 0x3ff00000) <<
                           0x20));
LAB_0006347c:
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar8 = ABS(fVar6);
  if ((int)fVar8 + 0xc7800000U < (int)fVar8 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar4 = (short)((uint)fVar6 >> 0xd);
    if (((uint)fVar6 & 0x1fff) < 0x1001) {
      uVar9 = sVar4 + 0x4000;
      if (((uint)fVar6 & 0x1fff) == 0x1000) {
        uVar9 = uVar9 + ((ushort)((uint)fVar6 >> 0xd) & 1);
      }
    }
    else {
      uVar9 = sVar4 + 0x4001;
    }
  }
  else if ((uint)fVar8 < 0x7f800001) {
    uVar11 = (uint)fVar6 >> 0x17 & 0xff;
    uVar9 = 0x7c00;
    if (uVar11 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar9 = 0;
      if (0x71 - uVar11 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar12 = (uint)fVar6 & 0x7fffff | 0x800000;
        uVar2 = uVar12 >> (0x71 - uVar11 & 0x3f);
        uVar11 = uVar2 & 0x1fff | (uint)(uVar12 << (uVar11 + 0xf & 0x1f) != 0);
        uVar9 = (ushort)(uVar2 >> 0xd);
        if (uVar11 < 0x1001) {
          if (uVar11 == 0x1000) {
            uVar9 = ((ushort)(uVar2 >> 0xd) & 1) + uVar9;
          }
        }
        else {
          uVar9 = uVar9 + 1;
        }
      }
    }
  }
  else {
    uVar9 = (ushort)((uint)fVar6 >> 0xd) & 0x1ff | 0x7e00;
  }
  return uVar9 | (ushort)((uint)fVar6 >> 0x10) & 0x8000;
}

