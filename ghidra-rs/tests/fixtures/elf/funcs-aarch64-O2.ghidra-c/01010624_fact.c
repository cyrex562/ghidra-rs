
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int fact(uint param_1)

{
  bool bVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  uint uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar11;
  int iVar12;
  int iVar13;
  undefined1 auVar10 [16];
  int iVar14;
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
    iVar5 = 1;
  }
  else {
    iVar5 = 1;
    iVar6 = 1;
    iVar7 = 1;
    iVar8 = 1;
    iVar12 = 1;
    iVar9 = 1;
    iVar11 = 1;
    iVar13 = 1;
    uVar2 = param_1 - 1;
    uVar4 = uVar2 & 0xfffffff8;
    iVar14 = param_1 + (int)_DAT_01000440;
    iVar15 = param_1 + (int)((ulong)_DAT_01000440 >> 0x20);
    iVar16 = param_1 + (int)_UNK_01000448;
    iVar17 = param_1 + (int)((ulong)_UNK_01000448 >> 0x20);
    param_1 = param_1 - (uVar2 & 0xfffffff8);
    do {
      iVar18 = iVar14 + -4;
      iVar19 = iVar15 + -4;
      iVar20 = iVar16 + -4;
      iVar21 = iVar17 + -4;
      iVar5 = iVar14 * iVar5;
      iVar6 = iVar15 * iVar6;
      iVar7 = iVar16 * iVar7;
      iVar8 = iVar17 * iVar8;
      uVar4 = uVar4 - 8;
      iVar14 = iVar14 + -8;
      iVar15 = iVar15 + -8;
      iVar16 = iVar16 + -8;
      iVar17 = iVar17 + -8;
      iVar9 = iVar18 * iVar9;
      iVar11 = iVar19 * iVar11;
      iVar12 = iVar20 * iVar12;
      iVar13 = iVar21 * iVar13;
    } while (uVar4 != 0);
    iVar9 = iVar9 * iVar5;
    iVar11 = iVar11 * iVar6;
    auVar10._4_4_ = iVar11;
    auVar10._0_4_ = iVar9;
    auVar10._8_4_ = iVar12 * iVar7;
    auVar10._12_4_ = iVar13 * iVar8;
    auVar3._4_4_ = iVar11;
    auVar3._0_4_ = iVar9;
    auVar3._8_4_ = iVar12 * iVar7;
    auVar3._12_4_ = iVar13 * iVar8;
    auVar10 = NEON_ext(auVar10,auVar3,8,1);
    iVar5 = iVar9 * auVar10._0_4_ * iVar11 * auVar10._4_4_;
    if (uVar2 == (uVar2 & 0xfffffff8)) {
      return iVar5;
    }
  }
  do {
    iVar5 = param_1 * iVar5;
    bVar1 = 2 < param_1;
    param_1 = param_1 - 1;
  } while (bVar1);
  return iVar5;
}

