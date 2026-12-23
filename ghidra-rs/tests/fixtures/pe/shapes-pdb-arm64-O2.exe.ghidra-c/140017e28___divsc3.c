
compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi
__divsc3(float param_1,float param_2,float param_3,float param_4)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  float *pfVar5;
  float fVar6;
  float fVar7;
  ulonglong uVar8;
  float fVar10;
  undefined8 uVar9;
  float fVar11;
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar12;
  float fStack_8;
  float local_4;
  
  fVar6 = ABS(param_3);
  if (ABS(param_3) <= ABS(param_4)) {
    fVar6 = ABS(param_4);
  }
  uVar1 = (uint)fVar6 >> 0x17;
  if (uVar1 == 0xff) {
    iVar3 = -0x80000000;
    if ((uint)fVar6 < 0x7f800001) {
      iVar3 = 0x7fffffff;
    }
    if (1 < iVar3 + 0x80000001U) goto LAB_140017ec4;
LAB_140017ea8:
    iVar4 = 0;
  }
  else if (uVar1 == 0) {
    if (fVar6 != 0.0) {
      iVar3 = -(int)LZCOUNT(fVar6) + -0x76;
      uVar1 = -(int)LZCOUNT(fVar6) + 0x7fffff8b;
      goto joined_r0x000140017ec0;
    }
    iVar3 = -0x80000000;
    iVar4 = 0;
  }
  else {
    iVar3 = uVar1 - 0x7f;
    uVar1 = uVar1 + 0x7fffff82;
joined_r0x000140017ec0:
    if (uVar1 < 2) goto LAB_140017ea8;
LAB_140017ec4:
    param_3 = ldexp__func_89(param_3,-iVar3);
    param_4 = ldexp__func_89(param_4,-iVar3);
    iVar4 = iVar3;
  }
  fVar11 = param_3 * param_3 + param_4 * param_4;
  fVar6 = ldexp__func_89((param_1 * param_3 + param_2 * param_4) / fVar11,-iVar4);
  fVar7 = ldexp__func_89((param_2 * param_3 - param_1 * param_4) / fVar11,-iVar4);
  bVar2 = false;
  if ((NAN(fVar6)) && (bVar2 = true, !NAN(fVar7))) {
    bVar2 = false;
  }
  if (bVar2) {
    if ((fVar11 != 0.0) || ((NAN(param_1) && (NAN(param_2))))) {
      fVar11 = ABS(param_2);
      fVar10 = ABS(param_1);
      if (((fVar10 == INFINITY) || (fVar11 == INFINITY)) &&
         ((((uint)param_3 >> 0x17 & 0xff) < 0xff && (((uint)param_4 >> 0x17 & 0xff) < 0xff)))) {
        uVar8 = NEON_fmov(0x3f800000,4);
        uVar8 = CONCAT44(param_1,param_2) ^
                (CONCAT44(param_1,param_2) ^
                CONCAT44(-(uint)(fVar10 == INFINITY),-(uint)(fVar11 == INFINITY)) & uVar8) &
                0x7fffffff7fffffff;
        uVar9 = NEON_rev64(uVar8,4);
        fVar7 = ((float)uVar8 * param_3 - (float)uVar9 * param_4) * INFINITY;
        fVar6 = ((float)(uVar8 >> 0x20) * param_3 - (float)((ulonglong)uVar9 >> 0x20) * param_4) *
                INFINITY;
      }
      else {
        pfVar5 = &local_4;
        if (((iVar3 != 0x7fffffff) || (0xfe < (uint)fVar10 >> 0x17)) ||
           (0xfe < (uint)fVar11 >> 0x17)) goto LAB_1400180c0;
        uVar8 = NEON_fmov(0x3f800000,4);
        uVar8 = CONCAT44(-(uint)(ABS(param_4) == INFINITY),-(uint)(ABS(param_3) == INFINITY)) &
                uVar8;
        uVar8 = uVar8 ^ (uVar8 ^ CONCAT44(param_4,param_3)) & 0x8000000080000000;
        uVar9 = NEON_rev64(uVar8,4);
        fVar7 = ((float)uVar8 * param_2 - (float)uVar9 * param_1) * 0.0;
        fVar6 = ((float)(uVar8 >> 0x20) * param_2 + (float)((ulonglong)uVar9 >> 0x20) * param_1) *
                0.0;
      }
    }
    else {
      fVar6 = (float)((uint)param_3 ^ ((uint)param_3 ^ 0x7f800000) & 0x7fffffff);
      fVar7 = param_2 * fVar6;
      fVar6 = param_1 * fVar6;
    }
    pfVar5 = &fStack_8;
  }
  else {
    pfVar5 = &local_4;
  }
LAB_1400180c0:
  *pfVar5 = fVar7;
  cVar12.imag = fVar7;
  cVar12.real = fVar6;
  return cVar12;
}

