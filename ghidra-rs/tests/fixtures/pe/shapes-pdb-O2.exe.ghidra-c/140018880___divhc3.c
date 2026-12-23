
compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi __cdecl
__divhc3(float2 param_1,float2 param_2,float2 param_3,float2 param_4)

{
  ushort uVar1;
  float2 fVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  int iVar6;
  ushort in_XMM0_Wa;
  ushort extraout_XMM0_Wa;
  ushort extraout_XMM0_Wa_00;
  ushort extraout_XMM0_Wa_01;
  float2 extraout_XMM0_Wa_02;
  float2 extraout_XMM0_Wa_03;
  float2 extraout_XMM0_Wa_04;
  float2 extraout_XMM0_Wa_05;
  float2 extraout_XMM0_Wa_06;
  float2 extraout_XMM0_Wa_07;
  float2 extraout_XMM0_Wa_08;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  float2 in_XMM1_Wa;
  ushort in_XMM2_Wa;
  ushort in_XMM3_Wa;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi local_cc;
  
  fVar7 = __extendhfsf2(param_1);
  fVar8 = __extendhfsf2(param_1);
  fVar7 = fmaxf(fVar7,fVar8);
  __truncsfhf2(fVar7);
  fVar2 = (float2)(extraout_XMM0_Wa >> 10);
  uVar3 = (uint)(ushort)fVar2;
  uVar4 = (ulonglong)uVar3;
  if (fVar2 == FLOAT_UNKNOWN) {
    iVar6 = -(uint)(extraout_XMM0_Wa < 0x7c01) + -0x80000000;
    uVar3 = -(uint)(extraout_XMM0_Wa < 0x7c01) + 1;
joined_r0x00014001897f:
    iVar5 = 0;
    if (1 < uVar3) {
      ldexp__func_90(fVar2,-iVar6);
      ldexp__func_90((float2)uVar4,-iVar6);
      iVar5 = iVar6;
      in_XMM2_Wa = extraout_XMM0_Wa_00;
      in_XMM3_Wa = extraout_XMM0_Wa_01;
    }
  }
  else {
    if (uVar3 != 0) {
      iVar6 = uVar3 - 0xf;
      uVar3 = uVar3 + 0x7ffffff2;
      goto joined_r0x00014001897f;
    }
    if (extraout_XMM0_Wa != 0) {
      uVar1 = 0xf;
      if (extraout_XMM0_Wa != 0) {
        for (; extraout_XMM0_Wa >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      iVar6 = -(uint)(uVar1 ^ 0xf) + -9;
      uVar3 = -(uint)(uVar1 ^ 0xf) + 0x7ffffff8;
      goto joined_r0x00014001897f;
    }
    iVar5 = 0;
    iVar6 = -0x80000000;
  }
  fVar7 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar7 * fVar7);
  fVar8 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar8 * fVar8);
  fVar9 = __extendhfsf2((float2)uVar4);
  fVar10 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar10 + fVar9);
  fVar9 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar9 * fVar7);
  fVar10 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar10 * fVar8);
  fVar11 = __extendhfsf2((float2)uVar4);
  fVar12 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar12 + fVar11);
  fVar11 = __extendhfsf2((float2)uVar4);
  fVar12 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar11 / fVar12);
  ldexp__func_90((float2)uVar4,-iVar5);
  __truncsfhf2(fVar10 * fVar7);
  __truncsfhf2(fVar9 * fVar8);
  fVar7 = __extendhfsf2((float2)uVar4);
  fVar8 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar8 - fVar7);
  fVar7 = __extendhfsf2((float2)uVar4);
  __truncsfhf2(fVar7 / fVar12);
  ldexp__func_90((float2)uVar4,-iVar5);
  fVar7 = __extendhfsf2((float2)uVar4);
  if ((NAN(fVar7)) && (fVar7 = __extendhfsf2((float2)uVar4), NAN(fVar7))) {
    fVar7 = __extendhfsf2((float2)uVar4);
    fVar2 = (float2)CONCAT71((int7)(uVar4 >> 8),fVar7 != 0.0);
    if (fVar7 != 0.0) {
LAB_140018b4a:
      if (((ABS(in_XMM1_Wa) != FLOAT_UNKNOWN && (in_XMM0_Wa & 0x7fff) != 0x7c00) ||
          (0x7bff < (in_XMM2_Wa & 0x7fff))) || (0x7bff < (in_XMM3_Wa & 0x7fff))) {
        if (((iVar6 == 0x7fffffff) && ((in_XMM0_Wa & 0x7fff) < 0x7c00)) &&
           ((ushort)ABS(in_XMM1_Wa) < 0x7c00)) {
          fVar2 = FLOAT_UNKNOWN;
          if ((in_XMM3_Wa & 0x7fff) == 0x7c00) {
            fVar2 = FLOAT_UNKNOWN;
          }
          fVar7 = __extendhfsf2(fVar2);
          fVar8 = __extendhfsf2(fVar2);
          __truncsfhf2(fVar8 * fVar7);
          fVar9 = __extendhfsf2(fVar2);
          fVar10 = __extendhfsf2(fVar2);
          __truncsfhf2(fVar10 * fVar9);
          fVar11 = __extendhfsf2(fVar2);
          fVar12 = __extendhfsf2(fVar2);
          __truncsfhf2(fVar12 + fVar11);
          fVar11 = __extendhfsf2(fVar2);
          __truncsfhf2(fVar11 * 0.0);
          __truncsfhf2(fVar10 * fVar7);
          __truncsfhf2(fVar8 * fVar9);
          fVar7 = __extendhfsf2(fVar2);
          fVar8 = __extendhfsf2(fVar2);
          __truncsfhf2(fVar8 - fVar7);
          fVar7 = __extendhfsf2(fVar2);
          __truncsfhf2(fVar7 * 0.0);
          local_cc.real = extraout_XMM0_Wa_05;
          local_cc.imag = extraout_XMM0_Wa_06;
          goto LAB_140018ec5;
        }
        goto LAB_140018e6e;
      }
      fVar2 = ABS(in_XMM1_Wa);
      fVar7 = __extendhfsf2(fVar2);
      fVar8 = __extendhfsf2(fVar2);
      __truncsfhf2(fVar7 * fVar8);
      fVar9 = __extendhfsf2(fVar2);
      fVar10 = __extendhfsf2(fVar2);
      __truncsfhf2(fVar9 * fVar10);
      fVar11 = __extendhfsf2(fVar2);
      fVar12 = __extendhfsf2(fVar2);
      __truncsfhf2(fVar11 - fVar12);
      fVar11 = __extendhfsf2(fVar2);
      __truncsfhf2(fVar11 * INFINITY);
      __truncsfhf2(fVar9 * fVar8);
      __truncsfhf2(fVar7 * fVar10);
      fVar7 = __extendhfsf2(fVar2);
      fVar8 = __extendhfsf2(fVar2);
      __truncsfhf2(fVar8 - fVar7);
      fVar7 = __extendhfsf2(fVar2);
      fVar7 = fVar7 * INFINITY;
      local_cc.real = extraout_XMM0_Wa_04;
    }
    else {
      fVar7 = __extendhfsf2(fVar2);
      fVar8 = __extendhfsf2(fVar2);
      if (NAN(fVar8) && NAN(fVar7)) goto LAB_140018b4a;
      fVar8 = __extendhfsf2(fVar2);
      fVar7 = __extendhfsf2(fVar2);
      __truncsfhf2(fVar7 * fVar8);
      fVar7 = __extendhfsf2(fVar2);
      fVar7 = fVar7 * fVar8;
      local_cc.real = extraout_XMM0_Wa_07;
    }
    __truncsfhf2(fVar7);
    local_cc.imag = extraout_XMM0_Wa_08;
  }
  else {
LAB_140018e6e:
    local_cc.real = extraout_XMM0_Wa_02;
    local_cc.imag = extraout_XMM0_Wa_03;
  }
LAB_140018ec5:
  return local_cc;
}

