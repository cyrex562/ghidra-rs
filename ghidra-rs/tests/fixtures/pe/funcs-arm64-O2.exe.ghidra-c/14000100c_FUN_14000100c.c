
int FUN_14000100c(uint param_1)

{
  bool bVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  uint uVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar12;
  int iVar13;
  int iVar14;
  undefined1 auVar11 [16];
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  
  if ((int)param_1 < 2) {
    return 1;
  }
  if (param_1 < 9) {
    iVar6 = 1;
    uVar4 = param_1;
  }
  else {
    iVar6 = 1;
    iVar7 = 1;
    iVar8 = 1;
    iVar9 = 1;
    iVar13 = 1;
    iVar10 = 1;
    iVar12 = 1;
    iVar14 = 1;
    uVar2 = param_1 - 1;
    uVar5 = uVar2 & 0xfffffff8;
    iVar15 = param_1 - 1;
    iVar16 = param_1 - 2;
    iVar17 = param_1 - 3;
    uVar4 = param_1 - (uVar2 & 0xfffffff8);
    do {
      iVar18 = param_1 - 4;
      iVar19 = iVar15 + -4;
      iVar20 = iVar16 + -4;
      iVar21 = iVar17 + -4;
      iVar6 = param_1 * iVar6;
      iVar7 = iVar15 * iVar7;
      iVar8 = iVar16 * iVar8;
      iVar9 = iVar17 * iVar9;
      uVar5 = uVar5 - 8;
      param_1 = param_1 - 8;
      iVar15 = iVar15 + -8;
      iVar16 = iVar16 + -8;
      iVar17 = iVar17 + -8;
      iVar10 = iVar18 * iVar10;
      iVar12 = iVar19 * iVar12;
      iVar13 = iVar20 * iVar13;
      iVar14 = iVar21 * iVar14;
    } while (uVar5 != 0);
    iVar10 = iVar10 * iVar6;
    iVar12 = iVar12 * iVar7;
    auVar11._4_4_ = iVar12;
    auVar11._0_4_ = iVar10;
    auVar11._8_4_ = iVar13 * iVar8;
    auVar11._12_4_ = iVar14 * iVar9;
    auVar3._4_4_ = iVar12;
    auVar3._0_4_ = iVar10;
    auVar3._8_4_ = iVar13 * iVar8;
    auVar3._12_4_ = iVar14 * iVar9;
    auVar11 = NEON_ext(auVar11,auVar3,8,1);
    iVar6 = iVar10 * auVar11._0_4_ * iVar12 * auVar11._4_4_;
    if (uVar2 == (uVar2 & 0xfffffff8)) {
      return iVar6;
    }
  }
  do {
    iVar6 = uVar4 * iVar6;
    bVar1 = 2 < uVar4;
    uVar4 = uVar4 - 1;
  } while (bVar1);
  return iVar6;
}

