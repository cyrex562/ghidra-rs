
void FUN_180017ecc(float2 param_1,float2 param_2,undefined1 param_3 [16],float2 param_4)

{
  float fVar1;
  bool bVar2;
  float2 *pfVar3;
  undefined1 in_register_00005022 [14];
  undefined1 auVar4 [16];
  uint uVar5;
  float2 fVar6;
  float fVar7;
  float fVar8;
  float2 fVar9;
  ushort uVar10;
  float2 fVar13;
  undefined8 uVar11;
  float2 fVar14;
  ulonglong uVar12;
  float2 fVar15;
  float2 fVar16;
  float2 fVar17;
  float fVar18;
  float2 fStack_14;
  float2 local_12;
  
  auVar4._2_14_ = in_register_00005022;
  auVar4._0_2_ = param_2;
  fVar6 = param_3._0_2_;
  uVar11 = NEON_rev32(CONCAT26(param_3._6_2_,CONCAT24(param_3._4_2_,CONCAT22(param_4,fVar6))),2);
  fVar8 = (float)param_1;
  fVar7 = (float)param_4;
  fVar18 = (float)param_2 * (float)(float2)uVar11;
  fVar9 = (float2)((float)param_1 * (float)fVar6);
  fVar13 = (float2)(float)(CONCAT26((short)((uint)fVar18 >> 0x10),
                                    CONCAT24(SUB42(fVar18,0),(float)param_1 * (float)fVar6)) >> 0x20
                          );
  fVar14 = (float2)((float)param_2 * (float)(float2)((ulonglong)uVar11 >> 0x10));
  fVar16 = (float2)((float)fVar14 + (float)(float2)(fVar8 * fVar7));
  bVar2 = false;
  if ((NAN((float)(float2)((float)fVar9 - (float)fVar13))) && (bVar2 = true, !NAN((float)fVar16))) {
    bVar2 = false;
  }
  if (!bVar2) {
LAB_180017f40:
    pfVar3 = &local_12;
    goto LAB_1800180ec;
  }
  fVar15 = FLOAT_UNKNOWN;
  uVar5 = param_3._0_4_;
  fVar17 = fVar15;
  if ((ABS(param_1) == FLOAT_UNKNOWN) || (fVar17 = FLOAT_UNKNOWN, (auVar4._0_4_ & 0x7fff) == 0x7c00)
     ) {
    fVar18 = (float)fVar6;
    if ((auVar4._0_4_ & 0x7fff) != 0x7c00) {
      fVar15 = FLOAT_UNKNOWN;
    }
    param_1 = (float2)(float)((uint)(float)param_1 ^
                             ((uint)(float)param_1 ^ (uint)(float)fVar17) & 0x7fffffff);
    fVar1 = (float)param_4;
    param_2 = (float2)(float)((uint)(float)param_2 ^
                             ((uint)(float)param_2 ^ (uint)(float)fVar15) & 0x7fffffff);
    param_3 = ZEXT216((ushort)(float2)(float)((uint)fVar18 ^ (uint)ABS(fVar18)));
    if (!NAN(fVar18)) {
      param_3 = ZEXT416(uVar5);
    }
    if (NAN(fVar1)) {
      param_4 = (float2)(float)((uint)fVar1 ^ (uint)ABS(fVar1));
    }
    bVar2 = true;
    fVar17 = FLOAT_UNKNOWN;
    fVar6 = param_1;
    if ((param_3._0_4_ & 0x7fff) != 0x7c00) goto LAB_18001800c;
LAB_18001801c:
    fVar18 = (float)param_1;
    fVar6 = FLOAT_UNKNOWN;
    if (ABS(param_4) != FLOAT_UNKNOWN) {
      fVar6 = FLOAT_UNKNOWN;
    }
    fVar7 = (float)param_2;
    fVar15 = (float2)(float)((uint)(float)param_3._0_2_ ^
                            ((uint)(float)param_3._0_2_ ^ (uint)(float)fVar17) & 0x7fffffff);
    param_4 = (float2)(float)((uint)(float)param_4 ^
                             ((uint)(float)param_4 ^ (uint)(float)fVar6) & 0x7fffffff);
    fVar6 = (float2)(float)((uint)fVar18 ^ (uint)ABS(fVar18));
    if (!NAN(fVar18)) {
      fVar6 = param_1;
    }
    if (NAN(fVar7)) {
      param_2 = (float2)(float)((uint)fVar7 ^ (uint)ABS(fVar7));
    }
  }
  else {
    bVar2 = false;
    fVar17 = FLOAT_UNKNOWN;
    fVar6 = param_1;
    if ((uVar5 & 0x7fff) == 0x7c00) goto LAB_18001801c;
LAB_18001800c:
    fVar15 = param_3._0_2_;
    fVar17 = FLOAT_UNKNOWN;
    param_1 = fVar6;
    if (ABS(param_4) == FLOAT_UNKNOWN) goto LAB_18001801c;
    if (!bVar2) {
      uVar12 = CONCAT26(fVar14,CONCAT24((float2)(fVar8 * fVar7),CONCAT22(fVar13,fVar9))) &
               0x7fff7fff7fff7fff;
      uVar10 = NEON_umaxv(CONCAT26(-(ushort)((short)(uVar12 >> 0x30) == 0x7c00),
                                   CONCAT24(-(ushort)((short)(uVar12 >> 0x20) == 0x7c00),
                                            CONCAT22(-(ushort)((short)(uVar12 >> 0x10) == 0x7c00),
                                                     -(ushort)((short)uVar12 == 0x7c00)))),2);
      if ((uVar10 & 1) == 0) goto LAB_180017f40;
      fVar7 = (float)fVar6;
      fVar18 = (float)param_2;
      fVar8 = (float)fVar15;
      fVar16 = (float2)(float)((uint)fVar7 ^ (uint)ABS(fVar7));
      if (!NAN(fVar7)) {
        fVar16 = fVar6;
      }
      fVar6 = fVar16;
      fVar7 = (float)param_4;
      fVar16 = (float2)(float)((uint)fVar18 ^ (uint)ABS(fVar18));
      if (!NAN(fVar18)) {
        fVar16 = param_2;
      }
      param_2 = fVar16;
      fVar16 = (float2)(float)((uint)fVar8 ^ (uint)ABS(fVar8));
      if (!NAN(fVar8)) {
        fVar16 = fVar15;
      }
      fVar15 = fVar16;
      if (NAN(fVar7)) {
        param_4 = (float2)(float)((uint)fVar7 ^ (uint)ABS(fVar7));
      }
    }
  }
  pfVar3 = &fStack_14;
  fVar16 = (float2)((float)(float2)((float)(float2)((float)param_2 * (float)fVar15) +
                                   (float)(float2)((float)fVar6 * (float)param_4)) * INFINITY);
LAB_1800180ec:
  *pfVar3 = fVar16;
  return;
}

