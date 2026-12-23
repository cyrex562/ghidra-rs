
compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi
__divhc3(float2 param_1,float2 param_2,float2 param_3,float2 param_4)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  float2 *pfVar5;
  uint uVar6;
  float fVar7;
  undefined2 extraout_var_00;
  float fVar10;
  undefined2 extraout_var_01;
  undefined1 extraout_var [14];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  float2 fVar11;
  float2 fVar12;
  float2 fVar13;
  undefined2 in_register_00005024;
  undefined2 in_register_00005026;
  undefined4 in_register_00005028;
  undefined4 in_register_0000502c;
  undefined2 in_register_00005044;
  undefined2 in_register_00005046;
  ulonglong uVar14;
  undefined8 uVar15;
  float fVar16;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi cVar17;
  float2 afStack_8 [4];
  
  uVar6 = (uint)(ushort)param_4;
  auVar9._12_4_ = in_register_0000502c;
  auVar9._8_4_ = in_register_00005028;
  auVar9._6_2_ = in_register_00005026;
  auVar9._4_2_ = in_register_00005024;
  fVar10 = (float)ABS(param_3);
  if ((float)ABS(param_3) <= (float)ABS(param_4)) {
    fVar10 = (float)ABS(param_4);
  }
  fVar11 = (float2)fVar10;
  uVar1 = (uint)((ushort)fVar11 >> 10);
  if (uVar1 == 0x1f) {
    iVar3 = -0x80000000;
    if ((ushort)fVar11 < 0x7c01) {
      iVar3 = 0x7fffffff;
    }
    if (1 < iVar3 + 0x80000001U) goto LAB_14001674c;
LAB_140016730:
    iVar4 = 0;
  }
  else if (uVar1 == 0) {
    if (fVar11 != FLOAT_UNKNOWN) {
      iVar4 = -(int)LZCOUNT((uint)(ushort)fVar11 << 0x10);
      iVar3 = iVar4 + -9;
      uVar1 = iVar4 + 0x7ffffff8;
      goto joined_r0x000140016748;
    }
    iVar4 = 0;
    iVar3 = -0x80000000;
  }
  else {
    iVar3 = uVar1 - 0xf;
    uVar1 = uVar1 + 0x7ffffff2;
joined_r0x000140016748:
    if (uVar1 < 2) goto LAB_140016730;
LAB_14001674c:
    param_3 = ldexp__func_93(param_3,-iVar3);
    auVar8._0_2_ = ldexp__func_93(param_4,-iVar3);
    auVar8._2_14_ = extraout_var;
    uVar6 = auVar8._0_4_;
    in_register_00005044 = extraout_var_00;
    in_register_00005046 = extraout_var_01;
    iVar4 = iVar3;
  }
  fVar12 = (float2)uVar6;
  fVar13 = (float2)((float)(float2)((float)param_3 * (float)param_3) +
                   (float)(float2)((float)fVar12 * (float)fVar12));
  fVar11 = ldexp__func_93((float2)((float)(float2)((float)(float2)((float)param_2 * (float)fVar12) +
                                                  (float)(float2)(float)(CONCAT26((short)((uint)((
                                                  float)param_1 * (float)param_3) >> 0x10),
                                                  CONCAT24(SUB42((float)param_1 * (float)param_3,0),
                                                           (float)fVar12 * (float)fVar12)) >> 0x20))
                                  / (float)fVar13),-iVar4);
  fVar10 = (float)param_3;
  fVar16 = (float)fVar13;
  fVar13 = ldexp__func_93((float2)((float)(float2)((float)(float2)((float)param_2 * fVar10) -
                                                  (float)(float2)((float)param_1 * (float)fVar12)) /
                                  fVar16),-iVar4);
  bVar2 = false;
  if ((NAN((float)fVar11)) && (bVar2 = true, !NAN((float)fVar13))) {
    bVar2 = false;
  }
  if (bVar2) {
    if ((fVar16 != 0.0) || ((NAN((float)param_1) && (NAN((float)param_2))))) {
      auVar9._0_4_ = CONCAT22(param_1,param_2);
      uVar14 = (ulonglong)CONCAT24(param_1,CONCAT22(param_2,param_2)) & 0x7fff00007fff;
      if (((int)(uVar14 >> 0x20) == 0x7c00 || (int)uVar14 == 0x7c00) &&
         ((((ushort)param_3 & 0x7c00) >> 10 < 0x1f && ((uVar6 >> 10 & 0x1f) < 0x1f)))) {
        pfVar5 = afStack_8 + 1;
        uVar14 = (ulonglong)CONCAT24(param_1,CONCAT22(param_2,param_2)) & 0x7fff00007fff;
        uVar14 = auVar9._0_8_ ^
                 (auVar9._0_8_ ^
                 CONCAT26(in_register_00005024,
                          CONCAT24(param_2,CONCAT22(-(ushort)((short)(uVar14 >> 0x20) == 0x7c00),
                                                    -(ushort)((short)uVar14 == 0x7c00)))) &
                 0x3c003c003c003c00) & 0x7fff7fff7fff7fff;
        uVar15 = NEON_rev32(uVar14,2);
        fVar10 = (float)(float2)uVar15 * (float)fVar12;
        fVar16 = (float)(float2)((ulonglong)uVar15 >> 0x10) * (float)fVar12;
        fVar7 = (float)(float2)((float)(float2)((float)(float2)uVar14 * (float)param_3) -
                               (float)(float2)fVar10) * INFINITY;
        fVar10 = (float)(float2)((float)(float2)((float)(float2)(uVar14 >> 0x10) * (float)param_3) -
                                (float)(float2)(float)(CONCAT26((short)((uint)fVar16 >> 0x10),
                                                                CONCAT24(SUB42(fVar16,0),fVar10)) >>
                                                      0x20)) * INFINITY;
      }
      else {
        pfVar5 = afStack_8 + 3;
        if ((iVar3 != 0x7fffffff) ||
           ((0x1e < (auVar9._0_4_ & 0x7fff7fff) >> 0x1a || (0x1e < ((ushort)param_2 & 0x7fff) >> 10)
            ))) goto LAB_140016a74;
        pfVar5 = afStack_8 + 2;
        uVar14 = (ulonglong)CONCAT24(fVar12,CONCAT22(param_3,param_3)) & 0x7fff00007fff;
        uVar14 = CONCAT26(in_register_00005024,
                          CONCAT24(param_2,CONCAT22(-(ushort)((short)(uVar14 >> 0x20) == 0x7c00),
                                                    -(ushort)((short)uVar14 == 0x7c00)))) &
                 0x3c003c003c003c00 ^
                 CONCAT44(CONCAT22(in_register_00005046,in_register_00005044),
                          CONCAT22(fVar12,param_3)) & 0x8000800080008000;
        uVar15 = NEON_rev32(uVar14,2);
        fVar10 = (float)param_2 * (float)(float2)uVar14;
        fVar16 = (float)param_2 * (float)(float2)(uVar14 >> 0x10);
        fVar7 = (float)(float2)((float)(float2)fVar10 -
                               (float)(float2)((float)param_1 * (float)(float2)uVar15)) * 0.0;
        fVar10 = (float)(float2)((float)(float2)(float)(CONCAT26((short)((uint)fVar16 >> 0x10),
                                                                 CONCAT24(SUB42(fVar16,0),fVar10))
                                                       >> 0x20) +
                                (float)(float2)((float)param_1 *
                                               (float)(float2)((ulonglong)uVar15 >> 0x10))) * 0.0;
      }
    }
    else {
      pfVar5 = afStack_8;
      fVar11 = (float2)(float)((uint)fVar10 ^ ((uint)fVar10 ^ 0x7f800000) & 0x7fffffff);
      fVar7 = (float)param_2 * (float)fVar11;
      fVar10 = (float)param_1 * (float)fVar11;
    }
    fVar13 = (float2)fVar7;
    fVar11 = (float2)fVar10;
  }
  else {
    pfVar5 = afStack_8 + 3;
  }
LAB_140016a74:
  *pfVar5 = fVar13;
  cVar17.imag = fVar13;
  cVar17.real = fVar11;
  return cVar17;
}

