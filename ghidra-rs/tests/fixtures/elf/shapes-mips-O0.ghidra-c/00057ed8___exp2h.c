
u16 __exp2h(u16 x)

{
  float fVar1;
  bool bVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  undefined2 in_register_00000012;
  float fVar8;
  double dVar9;
  double dVar10;
  
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???] */
  uVar7 = x & 0x7fff;
  if ((uVar7 - 0x400 & 0xffff) < 0x7800) {
    uVar7 = uVar7 * 0x2000 + 0x38000000;
  }
  else if (uVar7 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      uVar7 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar7 = uVar7 << (LZCOUNT(uVar7 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar7 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar7 = CONCAT22(in_register_00000012,x) << 0xd | 0x7f800000;
  }
  fVar8 = (float)(uVar7 | (x & 0x8000) << 0x10);
                    /* Unresolved local var: u32 tblsiz@[???]
                       Unresolved local var: f32 redux@[???]
                       Unresolved local var: f32 P1@[???]
                       Unresolved local var: f32 P2@[???]
                       Unresolved local var: f32 P3@[???]
                       Unresolved local var: f32 P4@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f32 uf@[???]
                       Unresolved local var: u32 i_0@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 uk@[???] */
  uVar4 = uVar7 & 0x7fffffff;
  if (uVar4 < 0x42fc0001) {
    if (uVar4 < 0x33000001) {
      fVar8 = fVar8 + 1.0;
      goto LAB_000580cc;
    }
  }
  else {
    if (0x7f800000 < uVar4) goto LAB_000580cc;
    if (0x42ffffff < (int)fVar8) {
      fVar8 = fVar8 * 1.7014118e+38;
      goto LAB_000580cc;
    }
    if (((int)fVar8 < 0) &&
       ((bVar2 = 0x618a < (uint)fVar8 >> 0x11, bVar2 || ((uVar7 & 0xffff) != 0)))) {
      if (bVar2) {
        fVar8 = 0.0;
        goto LAB_000580cc;
      }
    }
  }
  uVar7 = (int)(fVar8 + 786432.0) + 8;
  dVar9 = (double)(fVar8 - (fVar8 + 786432.0 + -786432.0));
  dVar10 = *(double *)(__anon_973092331 + (uVar7 & 0xf) * 8) * dVar9;
  fVar8 = (float)(((dVar9 * 0.009618354961276054 + 0.055505409836769104) * dVar9 * dVar9 * dVar10 +
                  (dVar9 * 0.24022650718688965 + 0.6931471824645996) * dVar10 +
                  *(double *)(__anon_973092331 + (uVar7 & 0xf) * 8)) *
                 (double)((ulonglong)((uVar7 * 0x10000 & 0xfff00000) + 0x3ff00000) << 0x20));
LAB_000580cc:
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u32 aAbs@[???] */
  fVar1 = ABS(fVar8);
  if ((int)fVar1 + 0xc7800000U < (int)fVar1 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar3 = (ushort)((uint)fVar1 >> 0xd);
    if (((uint)fVar8 & 0x1fff) < 0x1001) {
      uVar6 = uVar3 + 0x4000;
      if (((uint)fVar8 & 0x1fff) == 0x1000) {
        uVar6 = uVar6 + (uVar3 & 1);
      }
    }
    else {
      uVar6 = uVar3 + 0x4001;
    }
  }
  else if ((uint)fVar1 < 0x7f800001) {
    uVar7 = (uint)fVar1 >> 0x17;
    uVar6 = 0x7c00;
    if (uVar7 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar6 = 0;
      if (0x71 - uVar7 < 0x18) {
        uVar4 = (uint)fVar8 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar5 = uVar4 >> (0x71 - uVar7 & 0x1f);
        uVar7 = uVar5 & 0x1fff | (uint)(uVar4 << (uVar7 + 0xf & 0x1f) != 0);
        uVar6 = (ushort)(uVar5 >> 0xd);
        if (uVar7 < 0x1001) {
          if (uVar7 == 0x1000) {
            uVar6 = (uVar6 & 1) + uVar6;
          }
        }
        else {
          uVar6 = uVar6 + 1;
        }
      }
    }
  }
  else {
    uVar6 = (ushort)(((uint)fVar8 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  return uVar6 | (ushort)((uint)fVar8 >> 0x10) & 0x8000;
}

