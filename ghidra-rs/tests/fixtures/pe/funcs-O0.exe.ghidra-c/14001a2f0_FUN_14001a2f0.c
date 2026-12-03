
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 FUN_14001a2f0(void)

{
  undefined1 auVar1 [12];
  undefined1 auVar2 [16];
  undefined1 auVar3 [12];
  ushort uVar4;
  undefined4 uVar5;
  int iVar6;
  undefined8 extraout_RAX;
  undefined4 *puVar7;
  ushort in_XMM0_Wa;
  undefined2 uVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  float fVar13;
  float fVar14;
  ulonglong uVar15;
  undefined4 uVar48;
  undefined4 extraout_XMM0_Dc;
  undefined1 extraout_var [12];
  undefined1 extraout_var_00 [12];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  undefined1 extraout_var_01 [12];
  undefined1 auVar25 [16];
  ulonglong uVar19;
  undefined1 extraout_var_02 [12];
  undefined1 auVar26 [16];
  ulonglong uVar20;
  undefined1 extraout_var_03 [12];
  undefined1 auVar27 [16];
  undefined1 extraout_var_04 [12];
  undefined1 auVar28 [16];
  undefined1 extraout_var_05 [12];
  undefined1 auVar29 [16];
  undefined1 extraout_var_06 [12];
  undefined1 auVar30 [16];
  undefined1 extraout_var_07 [12];
  undefined1 auVar31 [16];
  undefined1 extraout_var_08 [12];
  undefined1 auVar32 [16];
  ushort in_XMM1_Wa;
  ushort in_XMM2_Wa;
  ushort in_XMM3_Wa;
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  undefined2 uVar35;
  undefined2 uVar36;
  undefined1 auVar37 [12];
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  undefined1 auVar42 [16];
  undefined1 auVar41 [16];
  undefined1 auVar40 [16];
  undefined1 auVar43 [16];
  undefined1 auVar45 [16];
  undefined1 auVar44 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined2 local_d0 [2];
  undefined2 local_cc [86];
  
  fVar9 = (float)FUN_1400265a0();
  auVar38._0_8_ = CONCAT44(extraout_var._0_4_,fVar9);
  auVar23._8_4_ = extraout_var._4_4_;
  auVar38._8_4_ = auVar23._8_4_;
  auVar23._12_4_ = extraout_var._8_4_;
  auVar38._12_4_ = auVar23._12_4_;
  fVar10 = (float)FUN_1400265a0();
  auVar21._0_4_ = (float)FUN_1400265a0();
  register0x00001204 = extraout_var_00._0_4_;
  auVar21._8_4_ = extraout_var_00._4_4_;
  auVar21._12_4_ = extraout_var_00._8_4_;
  fVar11 = (float)FUN_1400265a0();
  auVar22._4_12_ = auVar21._4_12_;
  auVar22._0_4_ = auVar21._0_4_ * fVar11;
  uVar15 = FUN_1400258f0(auVar22._0_8_);
  auVar23._0_8_ = auVar38._0_8_;
  auVar24._4_12_ = auVar23._4_12_;
  auVar24._0_4_ = fVar9 * fVar10;
  uVar16 = FUN_1400258f0(auVar24._0_8_);
  uVar36 = (undefined2)uVar16;
  auVar39._4_12_ = auVar38._4_12_;
  auVar39._0_4_ = fVar9 * fVar11;
  uVar17 = FUN_1400258f0(auVar39._0_8_);
  auVar37._8_4_ = extraout_XMM0_Dc;
  auVar37._0_8_ = uVar17;
  uVar18 = CONCAT44(register0x00001204,auVar21._0_4_ * fVar10);
  uVar18 = FUN_1400258f0(uVar18);
  fVar9 = (float)FUN_1400265a0();
  fVar10 = (float)FUN_1400265a0();
  auVar25._0_4_ = fVar10 - fVar9;
  auVar25._4_12_ = extraout_var_01;
  uVar19 = FUN_1400258f0(auVar25._0_8_);
  fVar9 = (float)FUN_1400265a0();
  fVar10 = (float)FUN_1400265a0();
  auVar26._0_4_ = fVar10 + fVar9;
  auVar26._4_12_ = extraout_var_02;
  uVar20 = FUN_1400258f0(auVar26._0_8_);
  uVar8 = (undefined2)uVar20;
  fVar9 = (float)FUN_1400265a0();
  fVar10 = (float)FUN_1400265a0();
  if (NAN(fVar9) && NAN(fVar10)) {
    if (((in_XMM0_Wa & 0x7fff) == 0x7c00) || ((in_XMM1_Wa & 0x7fff) == 0x7c00)) {
      fVar9 = (float)FUN_1400265a0();
      uVar4 = 0;
      if (!NAN(fVar9)) {
        uVar4 = in_XMM2_Wa;
      }
      fVar9 = (float)FUN_1400265a0();
      uVar5 = (undefined4)CONCAT71((int7)((ulonglong)extraout_RAX >> 8),1);
      if (NAN(fVar9)) {
        in_XMM3_Wa = 0;
      }
    }
    else {
      uVar5 = 0;
      uVar4 = in_XMM2_Wa;
    }
    if (((uVar4 & 0x7fff) == 0x7c00) || ((in_XMM3_Wa & 0x7fff) == 0x7c00)) {
      FUN_1400265a0();
      FUN_1400265a0();
    }
    else if ((char)uVar5 == '\0') {
      auVar42._12_2_ = (short)(uVar17 >> 0x30);
      auVar42._0_12_ = auVar37;
      auVar42._14_2_ = (short)(uVar18 >> 0x30);
      auVar41._12_4_ = auVar42._12_4_;
      auVar41._0_10_ = auVar37._0_10_;
      auVar41._10_2_ = (short)(uVar18 >> 0x20);
      auVar40._10_6_ = auVar41._10_6_;
      auVar40._8_2_ = (short)(uVar17 >> 0x20);
      auVar40._0_8_ = uVar17;
      auVar1._4_8_ = auVar40._8_8_;
      auVar1._2_2_ = (short)(uVar18 >> 0x10);
      auVar1._0_2_ = (short)(uVar17 >> 0x10);
      auVar46._0_2_ = (undefined2)uVar17;
      auVar43._0_8_ = auVar1._0_8_ << 0x20;
      uVar35 = (undefined2)uVar15;
      auVar43._14_2_ = (short)(uVar15 >> 0x10);
      auVar43._12_2_ = (short)(uVar16 >> 0x10);
      auVar43._8_4_ = auVar1._0_4_;
      auVar2._4_8_ = auVar43._8_8_;
      auVar2._0_4_ = CONCAT22(uVar35,uVar36);
      auVar2._12_4_ = 0;
      auVar45._0_12_ = SUB1612(auVar2 << 0x20,0);
      auVar45._12_2_ = uVar35;
      auVar45._14_2_ = uVar35;
      auVar44._12_4_ = auVar45._12_4_;
      auVar44._0_10_ = SUB1610(auVar2 << 0x20,0);
      auVar44._10_2_ = uVar36;
      auVar3._4_2_ = uVar36;
      auVar3._0_4_ = CONCAT22(uVar35,uVar36);
      auVar3._6_6_ = auVar44._10_6_;
      auVar46._8_8_ = auVar3._4_8_;
      auVar46._6_2_ = (short)uVar18;
      auVar46._4_2_ = (short)uVar18;
      auVar46._2_2_ = auVar46._0_2_;
      auVar46 = auVar46 & _DAT_14002c8e0;
      auVar47._0_2_ = -(ushort)(auVar46._0_2_ == 0x7c00);
      auVar47._2_2_ = -(ushort)(auVar46._2_2_ == 0x7c00);
      auVar47._4_2_ = -(ushort)(auVar46._4_2_ == 0x7c00);
      auVar47._6_2_ = -(ushort)(auVar46._6_2_ == 0x7c00);
      auVar47._8_2_ = -(ushort)(auVar46._8_2_ == 0x7c00);
      auVar47._10_2_ = -(ushort)(auVar46._10_2_ == 0x7c00);
      auVar47._12_2_ = -(ushort)(auVar46._12_2_ == 0x7c00);
      auVar47._14_2_ = -(ushort)(auVar46._14_2_ == 0x7c00);
      iVar6 = movmskps(uVar5,auVar47);
      if (iVar6 == 0) goto LAB_14001a757;
      FUN_1400265a0();
      FUN_1400265a0();
      FUN_1400265a0();
      FUN_1400265a0();
    }
    fVar9 = (float)FUN_1400265a0();
    fVar10 = (float)FUN_1400265a0();
    auVar27._0_4_ = fVar9 * fVar10;
    auVar27._4_12_ = extraout_var_03;
    FUN_1400258f0(auVar27._0_8_);
    fVar11 = (float)FUN_1400265a0();
    fVar12 = (float)FUN_1400265a0();
    auVar28._0_4_ = fVar12 * fVar11;
    auVar28._4_12_ = extraout_var_04;
    FUN_1400258f0(auVar28._0_8_);
    fVar13 = (float)FUN_1400265a0();
    fVar14 = (float)FUN_1400265a0();
    auVar29._0_4_ = fVar14 - fVar13;
    auVar29._4_12_ = extraout_var_05;
    FUN_1400258f0(auVar29._0_8_);
    fVar13 = (float)FUN_1400265a0();
    auVar30._0_4_ = fVar13 * INFINITY;
    auVar30._4_12_ = extraout_var_06;
    uVar15 = FUN_1400258f0(auVar30._0_8_);
    auVar34._0_4_ = fVar9 * fVar11;
    auVar34._4_12_ = extraout_var_03;
    FUN_1400258f0(auVar34._0_8_);
    auVar33._0_4_ = fVar12 * fVar10;
    auVar33._4_12_ = extraout_var_04;
    FUN_1400258f0(auVar33._0_8_);
    fVar9 = (float)FUN_1400265a0();
    fVar10 = (float)FUN_1400265a0();
    auVar31._0_4_ = fVar10 + fVar9;
    auVar31._4_12_ = extraout_var_07;
    FUN_1400258f0(auVar31._0_8_);
    fVar9 = (float)FUN_1400265a0();
    auVar32._0_4_ = fVar9 * INFINITY;
    auVar32._4_12_ = extraout_var_08;
    uVar16 = FUN_1400258f0(auVar32._0_8_);
    uVar8 = (undefined2)uVar16;
    local_cc[0] = (short)uVar15;
    puVar7 = (undefined4 *)local_cc;
  }
  else {
LAB_14001a757:
    local_d0[0] = (short)uVar19;
    puVar7 = (undefined4 *)local_d0;
  }
  *(undefined2 *)((longlong)puVar7 + 2) = uVar8;
  return *puVar7;
}

