
undefined4 FUN_140019aa0(ulonglong param_1,ulonglong param_2)

{
  ushort uVar1;
  ushort uVar2;
  undefined2 uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  ushort in_XMM0_Wa;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  float fVar13;
  ulonglong uVar14;
  undefined1 extraout_var [12];
  undefined1 auVar16 [16];
  undefined1 extraout_var_00 [12];
  undefined1 auVar17 [16];
  undefined1 extraout_var_01 [12];
  undefined1 auVar18 [16];
  undefined1 extraout_var_02 [12];
  undefined1 auVar19 [16];
  undefined1 extraout_var_03 [12];
  undefined1 auVar20 [16];
  undefined1 extraout_var_04 [12];
  undefined1 auVar21 [16];
  undefined1 extraout_var_05 [12];
  undefined1 auVar22 [16];
  undefined1 extraout_var_06 [12];
  undefined1 extraout_var_07 [12];
  undefined1 auVar23 [16];
  undefined1 extraout_var_08 [12];
  undefined1 auVar24 [16];
  ulonglong uVar15;
  undefined1 extraout_var_09 [12];
  undefined1 auVar25 [16];
  undefined1 extraout_var_10 [12];
  undefined1 auVar26 [16];
  undefined1 extraout_var_11 [12];
  undefined1 extraout_var_12 [12];
  undefined1 auVar27 [16];
  undefined1 extraout_var_13 [12];
  undefined1 auVar28 [16];
  undefined1 extraout_var_14 [12];
  undefined1 auVar29 [16];
  undefined1 extraout_var_15 [12];
  undefined1 auVar30 [16];
  undefined1 extraout_var_16 [12];
  undefined1 auVar31 [16];
  undefined1 extraout_var_17 [12];
  undefined1 auVar32 [16];
  undefined1 extraout_var_18 [12];
  undefined1 auVar33 [16];
  undefined1 extraout_var_19 [12];
  undefined1 auVar34 [16];
  undefined1 extraout_var_20 [12];
  undefined1 auVar35 [16];
  undefined1 extraout_var_21 [12];
  undefined1 auVar36 [16];
  undefined1 extraout_var_22 [12];
  undefined1 auVar37 [16];
  ushort in_XMM1_Wa;
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  undefined1 auVar40 [16];
  undefined1 auVar41 [16];
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  undefined2 uVar46;
  ushort local_f8;
  undefined4 local_cc;
  
  fVar8 = (float)FUN_140028290();
  fVar9 = (float)FUN_140028290();
  auVar16._0_4_ = FUN_140015d20(fVar8,fVar9);
  auVar16._4_12_ = extraout_var;
  uVar14 = FUN_1400275e0(auVar16._0_8_);
  uVar2 = (ushort)uVar14;
  uVar5 = (uint)uVar14 & 0xffff;
  uVar4 = uVar5 >> 10;
  if ((short)uVar4 == 0x1f) {
    iVar6 = -(uint)(uVar5 < 0x7c01);
    iVar7 = iVar6 + -0x80000000;
    uVar4 = iVar6 + 1;
joined_r0x000140019b9f:
    iVar6 = 0;
    if (1 < uVar4) {
      param_1 = FUN_14001a9e0(param_1,-iVar7);
      param_2 = FUN_14001a9e0(param_2,-iVar7);
      iVar6 = iVar7;
    }
  }
  else {
    if (uVar4 != 0) {
      iVar7 = uVar4 - 0xf;
      uVar4 = uVar4 + 0x7ffffff2;
      goto joined_r0x000140019b9f;
    }
    if (uVar2 != 0) {
      uVar1 = 0xf;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      iVar7 = -(uint)(uVar1 ^ 0xf) + -9;
      uVar4 = -(uint)(uVar1 ^ 0xf) + 0x7ffffff8;
      goto joined_r0x000140019b9f;
    }
    iVar6 = 0;
    iVar7 = -0x80000000;
  }
  fVar8 = (float)FUN_140028290();
  auVar17._0_4_ = fVar8 * fVar8;
  auVar17._4_12_ = extraout_var_00;
  FUN_1400275e0(auVar17._0_8_);
  fVar9 = (float)FUN_140028290();
  auVar18._0_4_ = fVar9 * fVar9;
  auVar18._4_12_ = extraout_var_01;
  FUN_1400275e0(auVar18._0_8_);
  fVar10 = (float)FUN_140028290();
  fVar11 = (float)FUN_140028290();
  auVar19._0_4_ = fVar11 + fVar10;
  auVar19._4_12_ = extraout_var_02;
  FUN_1400275e0(auVar19._0_8_);
  fVar10 = (float)FUN_140028290();
  auVar20._0_4_ = fVar10 * fVar8;
  auVar20._4_12_ = extraout_var_03;
  FUN_1400275e0(auVar20._0_8_);
  fVar11 = (float)FUN_140028290();
  auVar41._4_4_ = extraout_var_04._0_4_;
  auVar41._0_4_ = fVar11;
  auVar41._8_4_ = extraout_var_04._4_4_;
  auVar41._12_4_ = extraout_var_04._8_4_;
  auVar21._0_4_ = fVar11 * fVar9;
  auVar21._4_12_ = extraout_var_04;
  FUN_1400275e0(auVar21._0_8_);
  fVar12 = (float)FUN_140028290();
  fVar13 = (float)FUN_140028290();
  auVar22._0_4_ = fVar13 + fVar12;
  auVar22._4_12_ = extraout_var_05;
  FUN_1400275e0(auVar22._0_8_);
  fVar12 = (float)FUN_140028290();
  fVar13 = (float)FUN_140028290();
  uVar14 = FUN_1400275e0(CONCAT44(extraout_var_06._0_4_,fVar12 / fVar13));
  uVar14 = FUN_14001a9e0(uVar14,-iVar6);
  auVar42._4_12_ = auVar41._4_12_;
  auVar42._0_4_ = fVar11 * fVar8;
  FUN_1400275e0(auVar42._0_8_);
  FUN_1400275e0(CONCAT44(extraout_var_03._0_4_,fVar10 * fVar9));
  fVar8 = (float)FUN_140028290();
  fVar9 = (float)FUN_140028290();
  auVar23._0_4_ = fVar9 - fVar8;
  auVar23._4_12_ = extraout_var_07;
  FUN_1400275e0(auVar23._0_8_);
  fVar8 = (float)FUN_140028290();
  auVar24._0_4_ = fVar8 / fVar13;
  auVar24._4_12_ = extraout_var_08;
  uVar15 = FUN_1400275e0(auVar24._0_8_);
  uVar15 = FUN_14001a9e0(uVar15,-iVar6);
  uVar46 = (undefined2)uVar15;
  fVar8 = (float)FUN_140028290();
  if ((NAN(fVar8)) && (fVar8 = (float)FUN_140028290(), NAN(fVar8))) {
    fVar8 = (float)FUN_140028290();
    if (fVar8 == 0.0) {
      fVar8 = (float)FUN_140028290();
      fVar9 = (float)FUN_140028290();
      if (NAN(fVar9) && NAN(fVar8)) goto LAB_140019d6a;
      fVar8 = (float)FUN_140028290();
      fVar9 = (float)FUN_140028290();
      auVar36._0_4_ = fVar9 * fVar8;
      auVar36._4_12_ = extraout_var_21;
      uVar14 = FUN_1400275e0(auVar36._0_8_);
      uVar3 = (undefined2)uVar14;
      fVar9 = (float)FUN_140028290();
      auVar37._0_4_ = fVar9 * fVar8;
      auVar37._4_12_ = extraout_var_22;
      uVar14 = auVar37._0_8_;
    }
    else {
LAB_140019d6a:
      local_f8 = (ushort)param_2;
      if ((((in_XMM1_Wa & 0x7fff) != 0x7c00 && (in_XMM0_Wa & 0x7fff) != 0x7c00) ||
          (0x7bff < ((ushort)param_1 & 0x7fff))) || (0x7bff < (local_f8 & 0x7fff))) {
        if (((iVar7 == 0x7fffffff) && ((in_XMM0_Wa & 0x7fff) < 0x7c00)) &&
           ((in_XMM1_Wa & 0x7fff) < 0x7c00)) {
          fVar8 = (float)FUN_140028290();
          fVar9 = (float)FUN_140028290();
          auVar38._4_4_ = extraout_var_15._0_4_;
          auVar38._0_4_ = fVar9;
          auVar38._8_4_ = extraout_var_15._4_4_;
          auVar38._12_4_ = extraout_var_15._8_4_;
          auVar30._0_4_ = fVar9 * fVar8;
          auVar30._4_12_ = extraout_var_15;
          FUN_1400275e0(auVar30._0_8_);
          fVar10 = (float)FUN_140028290();
          fVar11 = (float)FUN_140028290();
          auVar44._4_4_ = extraout_var_16._0_4_;
          auVar44._0_4_ = fVar11;
          auVar44._8_4_ = extraout_var_16._4_4_;
          auVar44._12_4_ = extraout_var_16._8_4_;
          auVar31._0_4_ = fVar11 * fVar10;
          auVar31._4_12_ = extraout_var_16;
          FUN_1400275e0(auVar31._0_8_);
          fVar12 = (float)FUN_140028290();
          fVar13 = (float)FUN_140028290();
          auVar32._0_4_ = fVar13 + fVar12;
          auVar32._4_12_ = extraout_var_17;
          FUN_1400275e0(auVar32._0_8_);
          fVar12 = (float)FUN_140028290();
          auVar33._0_4_ = fVar12 * 0.0;
          auVar33._4_12_ = extraout_var_18;
          uVar14 = FUN_1400275e0(auVar33._0_8_);
          auVar45._4_12_ = auVar44._4_12_;
          auVar45._0_4_ = fVar11 * fVar8;
          FUN_1400275e0(auVar45._0_8_);
          auVar39._4_12_ = auVar38._4_12_;
          auVar39._0_4_ = fVar9 * fVar10;
          FUN_1400275e0(auVar39._0_8_);
          fVar8 = (float)FUN_140028290();
          fVar9 = (float)FUN_140028290();
          auVar34._0_4_ = fVar9 - fVar8;
          auVar34._4_12_ = extraout_var_19;
          FUN_1400275e0(auVar34._0_8_);
          fVar8 = (float)FUN_140028290();
          auVar35._0_4_ = fVar8 * 0.0;
          auVar35._4_12_ = extraout_var_20;
          uVar15 = FUN_1400275e0(auVar35._0_8_);
          uVar46 = (undefined2)uVar15;
          uVar3 = (undefined2)uVar14;
          goto LAB_14001a0e5;
        }
        goto LAB_14001a08e;
      }
      fVar8 = (float)FUN_140028290();
      fVar9 = (float)FUN_140028290();
      auVar25._0_4_ = fVar8 * fVar9;
      auVar25._4_12_ = extraout_var_09;
      FUN_1400275e0(auVar25._0_8_);
      fVar10 = (float)FUN_140028290();
      fVar11 = (float)FUN_140028290();
      auVar26._0_4_ = fVar10 * fVar11;
      auVar26._4_12_ = extraout_var_10;
      FUN_1400275e0(auVar26._0_8_);
      fVar12 = (float)FUN_140028290();
      fVar13 = (float)FUN_140028290();
      FUN_1400275e0(CONCAT44(extraout_var_11._0_4_,fVar12 - fVar13));
      fVar12 = (float)FUN_140028290();
      auVar27._0_4_ = fVar12 * INFINITY;
      auVar27._4_12_ = extraout_var_12;
      uVar14 = FUN_1400275e0(auVar27._0_8_);
      uVar3 = (undefined2)uVar14;
      auVar43._0_4_ = fVar10 * fVar9;
      auVar43._4_12_ = extraout_var_10;
      FUN_1400275e0(auVar43._0_8_);
      auVar40._0_4_ = fVar8 * fVar11;
      auVar40._4_12_ = extraout_var_09;
      FUN_1400275e0(auVar40._0_8_);
      fVar8 = (float)FUN_140028290();
      fVar9 = (float)FUN_140028290();
      auVar28._0_4_ = fVar9 - fVar8;
      auVar28._4_12_ = extraout_var_13;
      FUN_1400275e0(auVar28._0_8_);
      fVar8 = (float)FUN_140028290();
      auVar29._0_4_ = fVar8 * INFINITY;
      auVar29._4_12_ = extraout_var_14;
      uVar14 = auVar29._0_8_;
    }
    uVar14 = FUN_1400275e0(uVar14);
    uVar46 = (undefined2)uVar14;
  }
  else {
LAB_14001a08e:
    uVar3 = (undefined2)uVar14;
  }
LAB_14001a0e5:
  local_cc = CONCAT22(uVar46,uVar3);
  return local_cc;
}

