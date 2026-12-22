
long fact(uint param_1)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  uint uVar9;
  uint uVar11;
  long lVar10;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  undefined8 in_vs0;
  undefined8 in_vs1;
  undefined1 in_vs33 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 in_vs35 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 in_vs36 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  
  uVar14 = 1;
  if ((int)param_1 < 2) goto LAB_010117bc;
  uVar14 = 1;
  if (param_1 < 5) {
    uVar12 = param_1;
  }
  else {
    uVar13 = param_1 - 1;
    auVar16 = ZEXT416(0xfffffffc);
    auVar16 = auVar16 | auVar16 << 0x20 | auVar16 << 0x40 | auVar16 << 0x60;
    uVar11 = 0;
    uVar14 = 1;
    uVar12 = param_1;
    if (0x20 < param_1) {
      uVar11 = uVar13 & 0xffffffe0;
      auVar18._4_4_ = param_1;
      auVar18._8_8_ = in_vs0;
      auVar18._0_4_ = 0;
      auVar15 = ZEXT416(1);
      auVar17 = auVar15 | auVar15 << 0x20 | auVar15 << 0x40 | auVar15 << 0x60;
      auVar15 = ZEXT416(0xfffffff4);
      in_vs36 = auVar15 | auVar15 << 0x20 | auVar15 << 0x40 | auVar15 << 0x60;
      uVar12 = param_1 - uVar11;
      xxspltwOp(auVar18,in_vs33);
      lVar10 = (ulong)(uVar11 - 0x20 >> 5) + 1;
      iVar21 = in_vs33._0_4_;
      iVar22 = in_vs33._4_4_ + -1;
      iVar23 = in_vs33._8_4_ + -2;
      iVar24 = in_vs33._12_4_ + -3;
      auVar15 = auVar17;
      auVar18 = auVar17;
      auVar20 = auVar17;
      auVar25 = auVar17;
      auVar26 = auVar17;
      auVar27 = auVar17;
      auVar28 = auVar17;
      do {
        auVar1._0_4_ = iVar21;
        auVar1._4_4_ = iVar22;
        auVar1._8_4_ = iVar23;
        auVar1._12_4_ = iVar24;
        auVar18 = altv207_31(auVar1,auVar18);
        auVar2._0_4_ = iVar21 + auVar16._0_4_;
        auVar2._4_4_ = iVar22 + auVar16._4_4_;
        auVar2._8_4_ = iVar23 + auVar16._8_4_;
        auVar2._12_4_ = iVar24 + auVar16._12_4_;
        auVar17 = altv207_31(auVar2,auVar17);
        auVar3._0_4_ = iVar21 + -8;
        auVar3._4_4_ = iVar22 + -8;
        auVar3._8_4_ = iVar23 + -8;
        auVar3._12_4_ = iVar24 + -8;
        auVar15 = altv207_31(auVar3,auVar15);
        auVar4._0_4_ = iVar21 + in_vs36._0_4_;
        auVar4._4_4_ = iVar22 + in_vs36._4_4_;
        auVar4._8_4_ = iVar23 + in_vs36._8_4_;
        auVar4._12_4_ = iVar24 + in_vs36._12_4_;
        auVar20 = altv207_31(auVar4,auVar20);
        auVar8._0_4_ = iVar21 + -0x10;
        auVar8._4_4_ = iVar22 + -0x10;
        auVar8._8_4_ = iVar23 + -0x10;
        auVar8._12_4_ = iVar24 + -0x10;
        auVar25 = altv207_31(auVar8,auVar25);
        auVar7._0_4_ = iVar21 + -0x14;
        auVar7._4_4_ = iVar22 + -0x14;
        auVar7._8_4_ = iVar23 + -0x14;
        auVar7._12_4_ = iVar24 + -0x14;
        auVar26 = altv207_31(auVar7,auVar26);
        auVar6._0_4_ = iVar21 + in_vs36._0_4_ * 2;
        auVar6._4_4_ = iVar22 + in_vs36._4_4_ * 2;
        auVar6._8_4_ = iVar23 + in_vs36._8_4_ * 2;
        auVar6._12_4_ = iVar24 + in_vs36._12_4_ * 2;
        auVar27 = altv207_31(auVar6,auVar27);
        auVar5._0_4_ = iVar21 + -0x1c;
        auVar5._4_4_ = iVar22 + -0x1c;
        auVar5._8_4_ = iVar23 + -0x1c;
        auVar5._12_4_ = iVar24 + -0x1c;
        auVar28 = altv207_31(auVar5,auVar28);
        iVar21 = iVar21 + -0x20;
        iVar22 = iVar22 + -0x20;
        iVar23 = iVar23 + -0x20;
        iVar24 = iVar24 + -0x20;
        lVar10 = lVar10 + -1;
      } while (lVar10 != 0);
      auVar18 = altv207_31(auVar17,auVar18);
      auVar15 = altv207_31(auVar15,auVar18);
      auVar15 = altv207_31(auVar20,auVar15);
      auVar15 = altv207_31(auVar25,auVar15);
      auVar15 = altv207_31(auVar26,auVar15);
      auVar15 = altv207_31(auVar27,auVar15);
      auVar15 = altv207_31(auVar28,auVar15);
      xxpermdiOp(auVar15,auVar15,in_vs36);
      auVar15 = altv207_31(auVar15,in_vs36);
      xxspltwOp(auVar15,in_vs36);
      in_vs35 = altv207_31(auVar15,in_vs36);
      in_vs0 = in_vs35._4_8_;
      uVar14 = in_vs35._0_4_;
      if (uVar13 == uVar11) goto LAB_010117bc;
      if ((uVar13 & 0x1c) == 0) goto LAB_0101176c;
    }
    uVar9 = uVar13 & 0xfffffffc;
    auVar20._4_4_ = uVar12;
    auVar20._8_8_ = in_vs0;
    auVar20._0_4_ = 0;
    uVar12 = param_1 - uVar9;
    lVar10 = (ulong)((uVar9 - uVar11) - 4 >> 2) + 1;
    xxspltwOp(auVar20,in_vs36);
    auVar25._0_8_ = 0x100000001;
    auVar25._8_8_ = in_vs0;
    auVar26._0_4_ = in_vs36._0_4_;
    auVar26._8_8_ = in_vs36._8_8_;
    auVar26._4_4_ = in_vs36._4_4_ + -1;
    auVar27._0_8_ = auVar26._0_8_;
    auVar27._12_4_ = in_vs36._12_4_;
    auVar27._8_4_ = in_vs36._8_4_ + -2;
    auVar28._0_12_ = auVar27._0_12_;
    auVar28._12_4_ = auVar27._12_4_ + -3;
    auVar15._0_8_ = (ulong)uVar14 << 0x20 | 1;
    auVar15._8_8_ = in_vs1;
    xxpermdiOp(auVar15,auVar25,in_vs35);
    do {
      in_vs35 = altv207_31(auVar28,in_vs35);
      auVar17._0_4_ = auVar28._0_4_ + auVar16._0_4_;
      auVar17._8_8_ = auVar28._8_8_;
      auVar17._4_4_ = auVar28._4_4_ + auVar16._4_4_;
      auVar19._0_8_ = auVar17._0_8_;
      auVar19._12_4_ = auVar28._12_4_;
      auVar19._8_4_ = auVar28._8_4_ + auVar16._8_4_;
      auVar28._0_12_ = auVar19._0_12_;
      auVar28._12_4_ = auVar19._12_4_ + auVar16._12_4_;
      lVar10 = lVar10 + -1;
    } while (lVar10 != 0);
    xxpermdiOp(in_vs35,in_vs35,auVar16);
    auVar16 = altv207_31(in_vs35,auVar16);
    xxspltwOp(auVar16,in_vs35);
    auVar16 = altv207_31(auVar16,in_vs35);
    uVar14 = auVar16._0_4_;
    if (uVar13 == uVar9) goto LAB_010117bc;
  }
LAB_0101176c:
  uVar11 = uVar12 - 2;
  if (uVar12 < uVar11) {
    uVar11 = 0;
  }
  lVar10 = (ulong)uVar11 + 1;
  do {
    uVar14 = uVar12 * uVar14;
    uVar12 = uVar12 - 1;
    lVar10 = lVar10 + -1;
  } while (lVar10 != 0);
LAB_010117bc:
  return (long)(int)uVar14;
}

