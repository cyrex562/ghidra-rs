
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi __cdecl
__mulhc3(float2 param_1,float2 param_2,float2 param_3,float2 param_4)

{
  undefined1 auVar1 [12];
  undefined1 auVar2 [16];
  undefined1 auVar3 [12];
  ushort uVar4;
  undefined4 uVar5;
  int iVar6;
  undefined8 extraout_RAX;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi *pcVar7;
  float2 fVar8;
  ushort in_XMM0_Wa;
  undefined2 extraout_XMM0_Wa;
  undefined2 extraout_XMM0_Wa_00;
  undefined2 extraout_XMM0_Wa_01;
  float2 extraout_XMM0_Wa_02;
  float2 extraout_XMM0_Wa_03;
  float2 extraout_XMM0_Wa_04;
  float2 extraout_XMM0_Wa_05;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  undefined2 extraout_XMM0_Wb_01;
  float fVar13;
  float fVar14;
  undefined2 extraout_XMM0_Wb;
  undefined2 extraout_XMM0_Wb_00;
  undefined2 extraout_XMM0_Wc;
  undefined2 extraout_XMM0_Wd;
  undefined1 extraout_XMM0 [16];
  ushort in_XMM1_Wa;
  ushort in_XMM2_Wa;
  float2 in_XMM3_Wa;
  undefined1 auVar17 [16];
  undefined1 auVar16 [16];
  undefined1 auVar15 [16];
  undefined1 auVar18 [16];
  undefined1 auVar20 [16];
  undefined1 auVar19 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi local_d0;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi local_cc [43];
  
  fVar9 = __extendhfsf2(param_1);
  fVar10 = __extendhfsf2(param_1);
  fVar11 = __extendhfsf2(param_1);
  fVar12 = __extendhfsf2(param_1);
  __truncsfhf2(fVar11 * fVar12);
  __truncsfhf2(fVar9 * fVar10);
  __truncsfhf2(fVar9 * fVar12);
  __truncsfhf2(fVar11 * fVar10);
  fVar9 = __extendhfsf2(param_1);
  fVar10 = __extendhfsf2(param_1);
  __truncsfhf2(fVar10 - fVar9);
  fVar9 = __extendhfsf2(param_1);
  fVar10 = __extendhfsf2(param_1);
  __truncsfhf2(fVar10 + fVar9);
  fVar9 = __extendhfsf2(param_1);
  fVar10 = __extendhfsf2(param_1);
  if (NAN(fVar9) && NAN(fVar10)) {
    if (((in_XMM0_Wa & 0x7fff) == 0x7c00) || ((in_XMM1_Wa & 0x7fff) == 0x7c00)) {
      fVar8 = FLOAT_UNKNOWN;
      fVar9 = __extendhfsf2(FLOAT_UNKNOWN);
      uVar4 = 0;
      if (!NAN(fVar9)) {
        uVar4 = in_XMM2_Wa;
      }
      fVar9 = __extendhfsf2(fVar8);
      uVar5 = (undefined4)CONCAT71((int7)((ulonglong)extraout_RAX >> 8),1);
      if (NAN(fVar9)) {
        in_XMM3_Wa = FLOAT_UNKNOWN;
      }
    }
    else {
      uVar5 = 0;
      uVar4 = in_XMM2_Wa;
    }
    if (((uVar4 & 0x7fff) == 0x7c00) || (fVar8 = ABS(in_XMM3_Wa), fVar8 == FLOAT_UNKNOWN)) {
      fVar8 = FLOAT_UNKNOWN;
      __extendhfsf2(FLOAT_UNKNOWN);
      __extendhfsf2(fVar8);
    }
    else if ((char)uVar5 == '\0') {
      auVar17._0_12_ = extraout_XMM0._0_12_;
      auVar17._12_2_ = extraout_XMM0._6_2_;
      auVar17._14_2_ = extraout_XMM0_Wd;
      auVar16._12_4_ = auVar17._12_4_;
      auVar16._0_10_ = extraout_XMM0._0_10_;
      auVar16._10_2_ = extraout_XMM0_Wc;
      auVar15._10_6_ = auVar16._10_6_;
      auVar15._0_8_ = extraout_XMM0._0_8_;
      auVar15._8_2_ = extraout_XMM0._4_2_;
      auVar1._4_8_ = auVar15._8_8_;
      auVar1._2_2_ = extraout_XMM0_Wb_01;
      auVar1._0_2_ = extraout_XMM0._2_2_;
      auVar21._0_2_ = extraout_XMM0._0_2_;
      auVar18._0_8_ = auVar1._0_8_ << 0x20;
      auVar18._14_2_ = extraout_XMM0_Wb;
      auVar18._12_2_ = extraout_XMM0_Wb_00;
      auVar18._8_4_ = auVar1._0_4_;
      auVar2._4_8_ = auVar18._8_8_;
      auVar2._0_4_ = CONCAT22(extraout_XMM0_Wa,extraout_XMM0_Wa_00);
      auVar2._12_4_ = 0;
      auVar20._0_12_ = SUB1612(auVar2 << 0x20,0);
      auVar20._12_2_ = extraout_XMM0_Wa;
      auVar20._14_2_ = extraout_XMM0_Wa;
      auVar19._12_4_ = auVar20._12_4_;
      auVar19._0_10_ = SUB1610(auVar2 << 0x20,0);
      auVar19._10_2_ = extraout_XMM0_Wa_00;
      auVar3._4_2_ = extraout_XMM0_Wa_00;
      auVar3._0_4_ = CONCAT22(extraout_XMM0_Wa,extraout_XMM0_Wa_00);
      auVar3._6_6_ = auVar19._10_6_;
      auVar21._8_8_ = auVar3._4_8_;
      auVar21._6_2_ = extraout_XMM0_Wa_01;
      auVar21._4_2_ = extraout_XMM0_Wa_01;
      auVar21._2_2_ = auVar21._0_2_;
      auVar21 = auVar21 & _DAT_1400597b0;
      auVar22._0_2_ = -(ushort)(auVar21._0_2_ == 0x7c00);
      auVar22._2_2_ = -(ushort)(auVar21._2_2_ == 0x7c00);
      auVar22._4_2_ = -(ushort)(auVar21._4_2_ == 0x7c00);
      auVar22._6_2_ = -(ushort)(auVar21._6_2_ == 0x7c00);
      auVar22._8_2_ = -(ushort)(auVar21._8_2_ == 0x7c00);
      auVar22._10_2_ = -(ushort)(auVar21._10_2_ == 0x7c00);
      auVar22._12_2_ = -(ushort)(auVar21._12_2_ == 0x7c00);
      auVar22._14_2_ = -(ushort)(auVar21._14_2_ == 0x7c00);
      iVar6 = movmskps(uVar5,auVar22);
      if (iVar6 == 0) goto LAB_140027927;
      __extendhfsf2(fVar8);
      __extendhfsf2(fVar8);
      __extendhfsf2(fVar8);
      __extendhfsf2(fVar8);
    }
    fVar9 = __extendhfsf2(fVar8);
    fVar10 = __extendhfsf2(fVar8);
    __truncsfhf2(fVar9 * fVar10);
    fVar11 = __extendhfsf2(fVar8);
    fVar12 = __extendhfsf2(fVar8);
    __truncsfhf2(fVar12 * fVar11);
    fVar13 = __extendhfsf2(fVar8);
    fVar14 = __extendhfsf2(fVar8);
    __truncsfhf2(fVar14 - fVar13);
    fVar13 = __extendhfsf2(fVar8);
    __truncsfhf2(fVar13 * INFINITY);
    __truncsfhf2(fVar9 * fVar11);
    __truncsfhf2(fVar12 * fVar10);
    fVar9 = __extendhfsf2(fVar8);
    fVar10 = __extendhfsf2(fVar8);
    __truncsfhf2(fVar10 + fVar9);
    fVar9 = __extendhfsf2(fVar8);
    __truncsfhf2(fVar9 * INFINITY);
    local_cc[0].real = extraout_XMM0_Wa_04;
    pcVar7 = local_cc;
    fVar8 = extraout_XMM0_Wa_05;
  }
  else {
LAB_140027927:
    local_d0.real = extraout_XMM0_Wa_02;
    pcVar7 = &local_d0;
    fVar8 = extraout_XMM0_Wa_03;
  }
  pcVar7->imag = fVar8;
  return *pcVar7;
}

