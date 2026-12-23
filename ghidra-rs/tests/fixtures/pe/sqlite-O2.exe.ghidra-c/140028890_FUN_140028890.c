
undefined8 FUN_140028890(longlong *param_1,undefined1 *param_2,uint param_3)

{
  undefined4 uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  undefined6 uVar6;
  undefined1 auVar7 [12];
  undefined1 auVar8 [12];
  uint uVar9;
  undefined8 uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  uint uVar13;
  ulonglong uVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  undefined1 uVar27;
  short sVar23;
  undefined2 uVar28;
  undefined1 auVar26 [16];
  undefined1 auVar25 [16];
  undefined1 auVar24 [16];
  short sVar29;
  undefined1 auVar32 [16];
  undefined1 auVar31 [16];
  undefined1 auVar30 [16];
  longlong local_40;
  uint local_38;
  undefined4 uStack_34;
  
  *param_2 = 0;
  uVar10 = (**(code **)(*param_1 + 0x30))(param_1,&local_40);
  if (local_40 < 0x10 || (int)uVar10 != 0) {
    return uVar10;
  }
  uVar10 = (**(code **)(*param_1 + 0x10))(param_1,&local_38,4,local_40 + -0x10);
  if ((int)uVar10 != 0) {
    return uVar10;
  }
  uVar2 = local_38 >> 0x18;
  uVar3 = (local_38 & 0xff0000) >> 8;
  uVar4 = (local_38 & 0xff00) << 8;
  uVar9 = local_38 << 0x18;
  uVar13 = uVar2 | uVar3 | uVar4 | uVar9;
  if (param_3 <= uVar13) {
    return 0;
  }
  uVar14 = (ulonglong)uVar13;
  if (uVar13 == 0 || local_40 + -0x10 < (longlong)uVar14) {
    return 0;
  }
  uVar10 = (**(code **)(*param_1 + 0x10))(param_1,&local_38,4,local_40 + -0xc);
  uVar15 = local_38;
  if ((int)uVar10 != 0) {
    return uVar10;
  }
  uVar10 = (**(code **)(*param_1 + 0x10))(param_1,&local_38,8,local_40 + -8);
  if ((int)uVar10 != 0) {
    return uVar10;
  }
  if (CONCAT44(uStack_34,local_38) != -0x289c5edf06fa2a27) {
    return 0;
  }
  uVar10 = (**(code **)(*param_1 + 0x10))(param_1,param_2,uVar13,(local_40 - uVar14) + -0x10);
  if ((int)uVar10 != 0) {
    return uVar10;
  }
  uVar15 = uVar15 >> 0x18 | (uVar15 & 0xff0000) >> 8 | (uVar15 & 0xff00) << 8 | uVar15 << 0x18;
  if (uVar13 < 8) {
    uVar11 = 0;
  }
  else {
    uVar9 = uVar2 & 0xfffffff8 | uVar3 | uVar4 | uVar9;
    uVar11 = (ulonglong)uVar9;
    iVar20 = 0;
    iVar21 = 0;
    iVar22 = 0;
    iVar16 = 0;
    iVar17 = 0;
    iVar18 = 0;
    iVar19 = 0;
    uVar12 = 0;
    do {
      uVar1 = *(undefined4 *)(param_2 + uVar12);
      uVar27 = (undefined1)((uint)uVar1 >> 0x18);
      uVar28 = CONCAT11(uVar27,uVar27);
      uVar27 = (undefined1)((uint)uVar1 >> 0x10);
      uVar10 = CONCAT35(CONCAT21(uVar28,uVar27),CONCAT14(uVar27,uVar1));
      uVar27 = (undefined1)((uint)uVar1 >> 8);
      uVar6 = CONCAT51(CONCAT41((int)((ulonglong)uVar10 >> 0x20),uVar27),uVar27);
      sVar23 = CONCAT11((char)uVar1,(char)uVar1);
      uVar5 = CONCAT62(uVar6,sVar23);
      auVar26._8_4_ = 0;
      auVar26._0_8_ = uVar5;
      auVar26._12_2_ = uVar28;
      auVar26._14_2_ = uVar28;
      uVar28 = (undefined2)((ulonglong)uVar10 >> 0x20);
      auVar25._12_4_ = auVar26._12_4_;
      auVar25._8_2_ = 0;
      auVar25._0_8_ = uVar5;
      auVar25._10_2_ = uVar28;
      auVar24._10_6_ = auVar25._10_6_;
      auVar24._8_2_ = uVar28;
      auVar24._0_8_ = uVar5;
      uVar28 = (undefined2)uVar6;
      auVar7._4_8_ = auVar24._8_8_;
      auVar7._2_2_ = uVar28;
      auVar7._0_2_ = uVar28;
      uVar1 = *(undefined4 *)(param_2 + uVar12 + 4);
      uVar27 = (undefined1)((uint)uVar1 >> 0x18);
      uVar28 = CONCAT11(uVar27,uVar27);
      uVar27 = (undefined1)((uint)uVar1 >> 0x10);
      uVar10 = CONCAT35(CONCAT21(uVar28,uVar27),CONCAT14(uVar27,uVar1));
      uVar27 = (undefined1)((uint)uVar1 >> 8);
      uVar6 = CONCAT51(CONCAT41((int)((ulonglong)uVar10 >> 0x20),uVar27),uVar27);
      sVar29 = CONCAT11((char)uVar1,(char)uVar1);
      uVar5 = CONCAT62(uVar6,sVar29);
      auVar32._8_4_ = 0;
      auVar32._0_8_ = uVar5;
      auVar32._12_2_ = uVar28;
      auVar32._14_2_ = uVar28;
      uVar28 = (undefined2)((ulonglong)uVar10 >> 0x20);
      auVar31._12_4_ = auVar32._12_4_;
      auVar31._8_2_ = 0;
      auVar31._0_8_ = uVar5;
      auVar31._10_2_ = uVar28;
      auVar30._10_6_ = auVar31._10_6_;
      auVar30._8_2_ = uVar28;
      auVar30._0_8_ = uVar5;
      uVar28 = (undefined2)uVar6;
      auVar8._4_8_ = auVar30._8_8_;
      auVar8._2_2_ = uVar28;
      auVar8._0_2_ = uVar28;
      uVar15 = uVar15 - ((int)sVar23 >> 8);
      iVar20 = iVar20 - (auVar7._0_4_ >> 0x18);
      iVar21 = iVar21 - (auVar24._8_4_ >> 0x18);
      iVar22 = iVar22 - (auVar25._12_4_ >> 0x18);
      iVar16 = iVar16 - ((int)sVar29 >> 8);
      iVar17 = iVar17 - (auVar8._0_4_ >> 0x18);
      iVar18 = iVar18 - (auVar30._8_4_ >> 0x18);
      iVar19 = iVar19 - (auVar31._12_4_ >> 0x18);
      uVar12 = uVar12 + 8;
    } while (uVar11 != uVar12);
    uVar15 = iVar19 + iVar22 + iVar17 + iVar20 + iVar18 + iVar21 + iVar16 + uVar15;
    if (uVar9 == uVar13) goto LAB_140028a24;
  }
  do {
    uVar15 = uVar15 - (int)(char)param_2[uVar11];
    uVar11 = uVar11 + 1;
  } while (uVar14 != uVar11);
LAB_140028a24:
  uVar14 = (ulonglong)uVar13;
  if (uVar15 != 0) {
    uVar14 = 0;
  }
  *(undefined2 *)(param_2 + uVar14) = 0;
  return 0;
}

