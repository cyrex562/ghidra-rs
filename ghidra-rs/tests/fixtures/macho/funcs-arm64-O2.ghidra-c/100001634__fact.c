
int _fact(uint param_1)

{
  bool bVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  uint uVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  undefined1 auVar14 [16];
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  int iVar26;
  int iVar27;
  int iVar28;
  int iVar29;
  
  if ((int)param_1 < 2) {
    return 1;
  }
  if (param_1 < 5) {
    iVar8 = 1;
    uVar6 = param_1;
  }
  else {
    uVar2 = param_1 - 1;
    if (param_1 < 0x11) {
      uVar7 = 0;
      iVar8 = 1;
      uVar13 = param_1;
    }
    else {
      iVar15 = param_1 - 1;
      iVar17 = param_1 - 2;
      iVar19 = param_1 - 3;
      iVar8 = 1;
      iVar9 = 1;
      iVar11 = 1;
      iVar18 = 1;
      uVar7 = uVar2 & 0xfffffff0;
      uVar6 = param_1 - uVar7;
      uVar13 = uVar2 & 0xfffffff0;
      iVar21 = 1;
      iVar22 = 1;
      iVar23 = 1;
      iVar24 = 1;
      iVar25 = 1;
      iVar26 = 1;
      iVar27 = 1;
      iVar28 = 1;
      iVar29 = 1;
      iVar10 = 1;
      iVar16 = 1;
      iVar20 = 1;
      uVar12 = param_1;
      do {
        iVar8 = uVar12 * iVar8;
        iVar9 = iVar15 * iVar9;
        iVar11 = iVar17 * iVar11;
        iVar18 = iVar19 * iVar18;
        iVar21 = (uVar12 - 4) * iVar21;
        iVar22 = (iVar15 + -4) * iVar22;
        iVar23 = (iVar17 + -4) * iVar23;
        iVar24 = (iVar19 + -4) * iVar24;
        iVar25 = (uVar12 - 8) * iVar25;
        iVar26 = (iVar15 + -8) * iVar26;
        iVar27 = (iVar17 + -8) * iVar27;
        iVar28 = (iVar19 + -8) * iVar28;
        iVar29 = (uVar12 - 0xc) * iVar29;
        iVar10 = (iVar15 + -0xc) * iVar10;
        iVar16 = (iVar17 + -0xc) * iVar16;
        iVar20 = (iVar19 + -0xc) * iVar20;
        uVar12 = uVar12 - 0x10;
        iVar15 = iVar15 + -0x10;
        iVar17 = iVar17 + -0x10;
        iVar19 = iVar19 + -0x10;
        uVar13 = uVar13 - 0x10;
      } while (uVar13 != 0);
      iVar29 = iVar29 * iVar25 * iVar21 * iVar8;
      iVar10 = iVar10 * iVar26 * iVar22 * iVar9;
      iVar16 = iVar16 * iVar27 * iVar23 * iVar11;
      iVar20 = iVar20 * iVar28 * iVar24 * iVar18;
      auVar14._4_4_ = iVar10;
      auVar14._0_4_ = iVar29;
      auVar14._8_4_ = iVar16;
      auVar14._12_4_ = iVar20;
      auVar5._4_4_ = iVar10;
      auVar5._0_4_ = iVar29;
      auVar5._8_4_ = iVar16;
      auVar5._12_4_ = iVar20;
      auVar14 = NEON_ext(auVar14,auVar5,8,1);
      iVar8 = iVar29 * auVar14._0_4_ * iVar10 * auVar14._4_4_;
      if (uVar2 == uVar7) {
        return iVar8;
      }
      uVar13 = uVar6;
      if ((uVar2 & 0xc) == 0) goto LAB_100001754;
    }
    uVar12 = uVar2 & 0xfffffffc;
    uVar6 = param_1 - uVar12;
    iVar9 = 1;
    iVar10 = 1;
    iVar11 = 1;
    iVar16 = uVar13 - 1;
    iVar18 = uVar13 - 2;
    iVar20 = uVar13 - 3;
    iVar29 = uVar7 - uVar12;
    do {
      iVar8 = uVar13 * iVar8;
      iVar9 = iVar16 * iVar9;
      iVar10 = iVar18 * iVar10;
      iVar11 = iVar20 * iVar11;
      uVar13 = uVar13 - 4;
      iVar16 = iVar16 + -4;
      iVar18 = iVar18 + -4;
      iVar20 = iVar20 + -4;
      iVar29 = iVar29 + 4;
    } while (iVar29 != 0);
    auVar3._4_4_ = iVar9;
    auVar3._0_4_ = iVar8;
    auVar3._8_4_ = iVar10;
    auVar3._12_4_ = iVar11;
    auVar4._4_4_ = iVar9;
    auVar4._0_4_ = iVar8;
    auVar4._8_4_ = iVar10;
    auVar4._12_4_ = iVar11;
    auVar14 = NEON_ext(auVar3,auVar4,8,1);
    iVar8 = iVar8 * auVar14._0_4_ * iVar9 * auVar14._4_4_;
    if (uVar2 == uVar12) {
      return iVar8;
    }
  }
LAB_100001754:
  do {
    iVar8 = uVar6 * iVar8;
    bVar1 = 2 < uVar6;
    uVar6 = uVar6 - 1;
  } while (bVar1);
  return iVar8;
}

