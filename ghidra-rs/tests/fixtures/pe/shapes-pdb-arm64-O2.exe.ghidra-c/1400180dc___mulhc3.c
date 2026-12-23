
compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi
__mulhc3(float2 param_1,float2 param_2,float2 param_3,float2 param_4)

{
  float fVar1;
  bool bVar2;
  float2 *pfVar3;
  undefined1 in_register_00005022 [14];
  undefined1 auVar4 [16];
  undefined1 in_register_00005042 [14];
  float2 fVar5;
  float fVar6;
  float fVar7;
  float2 fVar8;
  ushort uVar9;
  float2 fVar12;
  undefined8 uVar10;
  float2 fVar13;
  ulonglong uVar11;
  float2 fVar14;
  float2 fVar15;
  float2 fVar16;
  float fVar17;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi cVar18;
  float2 fStack_14;
  float2 local_12;
  
  auVar4._2_14_ = in_register_00005022;
  auVar4._0_2_ = param_2;
  uVar10 = NEON_rev32(CONCAT26(in_register_00005042._4_2_,
                               CONCAT24(in_register_00005042._2_2_,CONCAT22(param_4,param_3))),2);
  fVar7 = (float)param_1;
  fVar6 = (float)param_4;
  fVar17 = (float)param_2 * (float)(float2)uVar10;
  fVar8 = (float2)((float)param_1 * (float)param_3);
  fVar12 = (float2)(float)(CONCAT26((short)((uint)fVar17 >> 0x10),
                                    CONCAT24(SUB42(fVar17,0),(float)param_1 * (float)param_3)) >>
                          0x20);
  fVar13 = (float2)((float)param_2 * (float)(float2)((ulonglong)uVar10 >> 0x10));
  fVar15 = (float2)((float)fVar13 + (float)(float2)(fVar7 * fVar6));
  fVar5 = (float2)((float)fVar8 - (float)fVar12);
  bVar2 = false;
  if ((NAN((float)fVar5)) && (bVar2 = true, !NAN((float)fVar15))) {
    bVar2 = false;
  }
  if (!bVar2) {
LAB_140018150:
    pfVar3 = &local_12;
    goto LAB_1400182fc;
  }
  fVar14 = FLOAT_UNKNOWN;
  fVar16 = fVar14;
  if ((ABS(param_1) == FLOAT_UNKNOWN) || (fVar16 = FLOAT_UNKNOWN, (auVar4._0_4_ & 0x7fff) == 0x7c00)
     ) {
    fVar17 = (float)param_3;
    if ((auVar4._0_4_ & 0x7fff) != 0x7c00) {
      fVar14 = FLOAT_UNKNOWN;
    }
    param_1 = (float2)(float)((uint)(float)param_1 ^
                             ((uint)(float)param_1 ^ (uint)(float)fVar16) & 0x7fffffff);
    fVar1 = (float)param_4;
    param_2 = (float2)(float)((uint)(float)param_2 ^
                             ((uint)(float)param_2 ^ (uint)(float)fVar14) & 0x7fffffff);
    fVar16 = (float2)(float)((uint)fVar17 ^ (uint)ABS(fVar17));
    if (!NAN(fVar17)) {
      fVar16 = param_3;
    }
    param_3 = fVar16;
    if (NAN(fVar1)) {
      param_4 = (float2)(float)((uint)fVar1 ^ (uint)ABS(fVar1));
    }
    bVar2 = true;
    fVar14 = FLOAT_UNKNOWN;
    fVar16 = param_1;
    if (ABS(param_3) != FLOAT_UNKNOWN) goto LAB_14001821c;
LAB_14001822c:
    fVar17 = (float)param_1;
    fVar5 = FLOAT_UNKNOWN;
    if (ABS(param_4) != FLOAT_UNKNOWN) {
      fVar5 = FLOAT_UNKNOWN;
    }
    fVar6 = (float)param_2;
    param_3 = (float2)(float)((uint)(float)param_3 ^
                             ((uint)(float)param_3 ^ (uint)(float)fVar14) & 0x7fffffff);
    param_4 = (float2)(float)((uint)(float)param_4 ^
                             ((uint)(float)param_4 ^ (uint)(float)fVar5) & 0x7fffffff);
    fVar16 = (float2)(float)((uint)fVar17 ^ (uint)ABS(fVar17));
    if (!NAN(fVar17)) {
      fVar16 = param_1;
    }
    if (NAN(fVar6)) {
      param_2 = (float2)(float)((uint)fVar6 ^ (uint)ABS(fVar6));
    }
  }
  else {
    bVar2 = false;
    fVar14 = FLOAT_UNKNOWN;
    fVar16 = param_1;
    if (ABS(param_3) == FLOAT_UNKNOWN) goto LAB_14001822c;
LAB_14001821c:
    fVar14 = FLOAT_UNKNOWN;
    param_1 = fVar16;
    if (ABS(param_4) == FLOAT_UNKNOWN) goto LAB_14001822c;
    if (!bVar2) {
      uVar11 = CONCAT26(fVar13,CONCAT24((float2)(fVar7 * fVar6),CONCAT22(fVar12,fVar8))) &
               0x7fff7fff7fff7fff;
      uVar9 = NEON_umaxv(CONCAT26(-(ushort)((short)(uVar11 >> 0x30) == 0x7c00),
                                  CONCAT24(-(ushort)((short)(uVar11 >> 0x20) == 0x7c00),
                                           CONCAT22(-(ushort)((short)(uVar11 >> 0x10) == 0x7c00),
                                                    -(ushort)((short)uVar11 == 0x7c00)))),2);
      if ((uVar9 & 1) == 0) goto LAB_140018150;
      fVar6 = (float)fVar16;
      fVar17 = (float)param_2;
      fVar7 = (float)param_3;
      fVar5 = (float2)(float)((uint)fVar6 ^ (uint)ABS(fVar6));
      if (!NAN(fVar6)) {
        fVar5 = fVar16;
      }
      fVar16 = fVar5;
      fVar6 = (float)param_4;
      fVar5 = (float2)(float)((uint)fVar17 ^ (uint)ABS(fVar17));
      if (!NAN(fVar17)) {
        fVar5 = param_2;
      }
      param_2 = fVar5;
      fVar5 = (float2)(float)((uint)fVar7 ^ (uint)ABS(fVar7));
      if (!NAN(fVar7)) {
        fVar5 = param_3;
      }
      param_3 = fVar5;
      if (NAN(fVar6)) {
        param_4 = (float2)(float)((uint)fVar6 ^ (uint)ABS(fVar6));
      }
    }
  }
  pfVar3 = &fStack_14;
  fVar5 = (float2)((float)(float2)((float)(float2)((float)fVar16 * (float)param_3) -
                                  (float)(float2)((float)param_2 * (float)param_4)) * INFINITY);
  fVar15 = (float2)((float)(float2)((float)(float2)((float)param_2 * (float)param_3) +
                                   (float)(float2)((float)fVar16 * (float)param_4)) * INFINITY);
LAB_1400182fc:
  *pfVar3 = fVar15;
  cVar18.imag = fVar15;
  cVar18.real = fVar5;
  return cVar18;
}

