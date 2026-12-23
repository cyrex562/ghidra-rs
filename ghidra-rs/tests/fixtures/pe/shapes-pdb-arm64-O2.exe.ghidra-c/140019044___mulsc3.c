
compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi
__mulsc3(float param_1,float param_2,float param_3,float param_4)

{
  bool bVar1;
  float *pfVar2;
  float fVar3;
  undefined4 in_register_00005008;
  undefined4 in_register_0000500c;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar9;
  float fVar10;
  undefined1 auVar7 [16];
  float fVar11;
  undefined1 auVar8 [16];
  float fVar12;
  uint uVar13;
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar14;
  float fStack_18;
  float local_14;
  
  auVar7._4_4_ = param_2;
  auVar7._0_4_ = param_1;
  auVar7._8_4_ = in_register_00005008;
  auVar7._12_4_ = in_register_0000500c;
  auVar7 = NEON_rev64(auVar7,4);
  fVar6 = param_1 * param_3;
  fVar9 = auVar7._0_4_ * param_4;
  fVar10 = param_2 * param_3;
  fVar11 = auVar7._4_4_ * param_4;
  fVar12 = fVar10 + fVar11;
  fVar5 = fVar6 - fVar9;
  bVar1 = false;
  if ((NAN(fVar5)) && (bVar1 = true, !NAN(fVar12))) {
    bVar1 = false;
  }
  if (!bVar1) {
LAB_140019090:
    pfVar2 = &local_14;
    goto LAB_1400191a4;
  }
  uVar13 = 0x3f800000;
  if ((ABS(param_1) == INFINITY) || (uVar13 = 0, ABS(param_2) == INFINITY)) {
    param_1 = (float)((uint)param_1 ^ ((uint)param_1 ^ uVar13) & 0x7fffffff);
    uVar13 = 0x3f800000;
    if (ABS(param_2) != INFINITY) {
      uVar13 = 0;
    }
    param_2 = (float)((uint)param_2 ^ ((uint)param_2 ^ uVar13) & 0x7fffffff);
    fVar4 = (float)((uint)param_3 ^ (uint)ABS(param_3));
    if (!NAN(param_3)) {
      fVar4 = param_3;
    }
    if (NAN(param_4)) {
      param_4 = (float)((uint)param_4 ^ (uint)ABS(param_4));
    }
    bVar1 = true;
    uVar13 = 0x3f800000;
    param_3 = fVar4;
    if (ABS(fVar4) != INFINITY) goto LAB_140019130;
LAB_140019140:
    fVar4 = (float)((uint)fVar4 ^ ((uint)fVar4 ^ uVar13) & 0x7fffffff);
    uVar13 = 0x3f800000;
    if (ABS(param_4) != INFINITY) {
      uVar13 = 0;
    }
    param_4 = (float)((uint)param_4 ^ ((uint)param_4 ^ uVar13) & 0x7fffffff);
    fVar3 = (float)((uint)param_1 ^ (uint)ABS(param_1));
    if (!NAN(param_1)) {
      fVar3 = param_1;
    }
    if (NAN(param_2)) {
      param_2 = (float)((uint)param_2 & 0x80000000);
    }
  }
  else {
    bVar1 = false;
    uVar13 = 0x3f800000;
    fVar4 = param_3;
    if (ABS(param_3) == INFINITY) goto LAB_140019140;
LAB_140019130:
    uVar13 = 0;
    fVar4 = param_3;
    if (ABS(param_4) == INFINITY) goto LAB_140019140;
    fVar3 = param_1;
    if (!bVar1) {
      auVar8._0_4_ = -(uint)(ABS(fVar6) == INFINITY);
      auVar8._4_4_ = -(uint)(ABS(fVar9) == INFINITY);
      auVar8._8_4_ = -(uint)(ABS(fVar10) == INFINITY);
      auVar8._12_4_ = -(uint)(ABS(fVar11) == INFINITY);
      uVar13 = NEON_umaxv(auVar8,4);
      if ((uVar13 & 1) == 0) goto LAB_140019090;
      fVar3 = (float)((uint)param_1 ^ (uint)ABS(param_1));
      if (!NAN(param_1)) {
        fVar3 = param_1;
      }
      fVar5 = (float)((uint)param_2 ^ (uint)ABS(param_2));
      if (!NAN(param_2)) {
        fVar5 = param_2;
      }
      fVar4 = (float)((uint)param_3 ^ (uint)ABS(param_3));
      if (!NAN(param_3)) {
        fVar4 = param_3;
      }
      if (NAN(param_4)) {
        param_4 = (float)((uint)param_4 & 0x80000000);
      }
      param_2 = fVar5;
    }
  }
  pfVar2 = &fStack_18;
  fVar5 = (fVar3 * fVar4 - param_2 * param_4) * INFINITY;
  fVar12 = (param_2 * fVar4 + fVar3 * param_4) * INFINITY;
LAB_1400191a4:
  *pfVar2 = fVar12;
  cVar14.imag = fVar12;
  cVar14.real = fVar5;
  return cVar14;
}

