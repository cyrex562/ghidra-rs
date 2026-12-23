
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi __cdecl
__divhc3(float2 param_1,float2 param_2,float2 param_3,float2 param_4)

{
  ushort uVar1;
  ushort uVar2;
  int iVar3;
  float2 fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi local_184;
  float2 local_180;
  float2 local_170;
  float2 local_150;
  float2 local_140;
  float2 local_130;
  float2 local_110;
  float2 local_40;
  
  fVar4 = ABS(param_3);
  fVar7 = __extendhfsf2(ABS(param_3));
  fVar8 = __extendhfsf2(ABS(param_4));
  fVar7 = fmaxf(fVar7,fVar8);
  __truncsfhf2(fVar7);
  uVar1 = (ushort)fVar4 >> 10;
  if (uVar1 == 0x1f) {
    iVar3 = -0x80000000 - (uint)((ushort)fVar4 < 0x7c01);
LAB_0041ffe9:
    if (1 < iVar3 + 0x80000001U) {
LAB_0041fffc:
      ldexp__func_90(param_3,(int)fVar8);
      ldexp__func_90(param_4,(int)fVar8);
      param_3 = fVar4;
    }
  }
  else {
    if (uVar1 != 0) {
      iVar3 = uVar1 - 0xf;
      goto LAB_0041ffe9;
    }
    if (fVar4 != FLOAT_UNKNOWN) {
      uVar1 = 0xf;
      if (fVar4 != FLOAT_UNKNOWN) {
        for (; (ushort)fVar4 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      iVar3 = -(uint)(uVar1 ^ 0xf) + -9;
      if (-(uint)(uVar1 ^ 0xf) + 0x7ffffff8 < 2) goto LAB_00420043;
      goto LAB_0041fffc;
    }
    iVar3 = -0x80000000;
  }
LAB_00420043:
  fVar9 = __extendhfsf2(param_3);
  fVar7 = fVar9 * fVar9;
  __truncsfhf2(fVar7);
  fVar10 = __extendhfsf2(param_4);
  fVar5 = fVar10 * fVar10;
  __truncsfhf2(fVar5);
  local_140 = SUB42(fVar7,0);
  fVar7 = __extendhfsf2(local_140);
  local_110 = SUB42(fVar5,0);
  fVar5 = __extendhfsf2(local_110);
  fVar7 = fVar7 + fVar5;
  __truncsfhf2(fVar7);
  fVar11 = __extendhfsf2(param_1);
  fVar5 = fVar11 * fVar9;
  __truncsfhf2(fVar5);
  fVar12 = __extendhfsf2(param_2);
  fVar6 = fVar12 * fVar10;
  __truncsfhf2(fVar6);
  local_140 = SUB42(fVar5,0);
  fVar5 = __extendhfsf2(local_140);
  local_40 = SUB42(fVar6,0);
  fVar6 = __extendhfsf2(local_40);
  fVar5 = fVar5 + fVar6;
  __truncsfhf2(fVar5);
  local_110 = SUB42(fVar7,0);
  fVar6 = __extendhfsf2(local_110);
  local_140 = SUB42(fVar5,0);
  fVar7 = __extendhfsf2(local_140);
  fVar7 = fVar7 / fVar6;
  __truncsfhf2(fVar7);
  local_180 = SUB42(fVar7,0);
  ldexp__func_90(local_180,(int)fVar8);
  fVar12 = fVar12 * fVar9;
  __truncsfhf2(fVar12);
  local_170 = SUB42(fVar12,0);
  fVar11 = fVar11 * fVar10;
  __truncsfhf2(fVar11);
  fVar7 = __extendhfsf2(local_170);
  local_130 = SUB42(fVar11,0);
  fVar5 = __extendhfsf2(local_130);
  fVar7 = fVar7 - fVar5;
  __truncsfhf2(fVar7);
  fVar7 = __extendhfsf2(SUB42(fVar7,0));
  fVar7 = fVar7 / fVar6;
  __truncsfhf2(fVar7);
  local_184.imag = SUB42(fVar7,0);
  ldexp__func_90(local_184.imag,(int)fVar8);
  fVar7 = __extendhfsf2(local_180);
  if ((NAN(fVar7)) && (fVar7 = __extendhfsf2(local_184.imag), NAN(fVar7))) {
    fVar7 = __extendhfsf2(local_110);
    if (fVar7 == 0.0) {
      fVar7 = __extendhfsf2(param_1);
      fVar8 = __extendhfsf2(param_2);
      if (!(NAN(fVar8) && NAN(fVar7))) {
        fVar8 = __extendhfsf2((float2)((ushort)param_3 & (ushort)DAT_00438930 | 0x7c00));
        fVar7 = __extendhfsf2(param_1);
        fVar7 = fVar7 * fVar8;
        __truncsfhf2(fVar7);
        fVar5 = __extendhfsf2(param_2);
        fVar8 = fVar8 * fVar5;
        __truncsfhf2(fVar8);
        local_184.imag = SUB42(fVar8,0);
        local_180 = SUB42(fVar7,0);
        goto LAB_00420a9c;
      }
    }
    if (((ABS(param_2) == FLOAT_UNKNOWN || ABS(param_1) == FLOAT_UNKNOWN) &&
        ((ushort)ABS(param_3) < 0x7c00)) && ((ushort)ABS(param_4) < 0x7c00)) {
      uVar1 = 0;
      uVar2 = 0;
      if (ABS(param_1) == FLOAT_UNKNOWN) {
        uVar2 = 0x3c00;
      }
      if (ABS(param_2) == FLOAT_UNKNOWN) {
        uVar1 = 0x3c00;
      }
      fVar12 = __extendhfsf2(param_3);
      fVar6 = __extendhfsf2((float2)(uVar2 | (ushort)param_1 & 0x8000));
      fVar7 = fVar6 * fVar12;
      __truncsfhf2(fVar7);
      fVar5 = __extendhfsf2((float2)((ushort)param_2 & 0x8000 | uVar1));
      fVar11 = __extendhfsf2(param_4);
      fVar8 = fVar5 * fVar11;
      __truncsfhf2(fVar8);
      local_130 = SUB42(fVar7,0);
      fVar7 = __extendhfsf2(local_130);
      local_110 = SUB42(fVar8,0);
      fVar8 = __extendhfsf2(local_110);
      fVar7 = fVar7 - fVar8;
      __truncsfhf2(fVar7);
      fVar7 = __extendhfsf2(SUB42(fVar7,0));
      fVar7 = fVar7 * INFINITY;
      __truncsfhf2(fVar7);
      fVar5 = fVar5 * fVar12;
      __truncsfhf2(fVar5);
      fVar6 = fVar6 * fVar11;
      __truncsfhf2(fVar6);
      local_180 = SUB42(fVar5,0);
      fVar8 = __extendhfsf2(local_180);
      local_150 = SUB42(fVar6,0);
      fVar5 = __extendhfsf2(local_150);
      fVar8 = fVar8 - fVar5;
      __truncsfhf2(fVar8);
      fVar8 = __extendhfsf2(SUB42(fVar8,0));
      fVar8 = fVar8 * INFINITY;
      __truncsfhf2(fVar8);
      local_184.imag = SUB42(fVar8,0);
      local_130 = SUB42(fVar7,0);
      local_180 = local_130;
    }
    else if (((iVar3 == 0x7fffffff) && (((ushort)param_1 & (ushort)DAT_00438920) < 0x7c00)) &&
            ((ushort)ABS(param_2) < 0x7c00)) {
      uVar1 = 0;
      uVar2 = 0;
      if (ABS(param_3) == FLOAT_UNKNOWN) {
        uVar2 = 0x3c00;
      }
      if (ABS(param_4) == FLOAT_UNKNOWN) {
        uVar1 = 0x3c00;
      }
      fVar12 = __extendhfsf2((float2)((ushort)param_3 & (ushort)DAT_00438930 | uVar2));
      fVar6 = __extendhfsf2(param_1);
      fVar7 = fVar6 * fVar12;
      __truncsfhf2(fVar7);
      fVar5 = __extendhfsf2(param_2);
      fVar11 = __extendhfsf2((float2)((ushort)param_4 & 0x8000 | uVar1));
      fVar8 = fVar5 * fVar11;
      __truncsfhf2(fVar8);
      local_110 = SUB42(fVar7,0);
      local_170 = SUB42(fVar8,0);
      fVar7 = __extendhfsf2(local_110);
      fVar8 = __extendhfsf2(local_170);
      fVar7 = fVar7 + fVar8;
      __truncsfhf2(fVar7);
      fVar7 = __extendhfsf2(SUB42(fVar7,0));
      fVar7 = fVar7 * 0.0;
      __truncsfhf2(fVar7);
      local_170 = SUB42(fVar7,0);
      fVar5 = fVar5 * fVar12;
      __truncsfhf2(fVar5);
      fVar6 = fVar6 * fVar11;
      __truncsfhf2(fVar6);
      local_180 = SUB42(fVar5,0);
      fVar7 = __extendhfsf2(local_180);
      local_150 = SUB42(fVar6,0);
      fVar8 = __extendhfsf2(local_150);
      fVar7 = fVar7 - fVar8;
      __truncsfhf2(fVar7);
      fVar7 = __extendhfsf2(SUB42(fVar7,0));
      fVar7 = fVar7 * 0.0;
      __truncsfhf2(fVar7);
      local_184.imag = SUB42(fVar7,0);
      local_180 = local_170;
    }
  }
LAB_00420a9c:
  local_184.real = local_180;
  return local_184;
}

