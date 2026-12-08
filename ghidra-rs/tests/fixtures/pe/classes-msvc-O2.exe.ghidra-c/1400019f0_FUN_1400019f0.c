
int FUN_1400019f0(uint param_1)

{
  int *piVar1;
  uint uVar2;
  size_t sVar3;
  void *_Memory;
  int iVar4;
  longlong lVar5;
  int iVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  
  auVar8._8_8_ = 0;
  auVar8._0_8_ = (longlong)(int)param_1;
  sVar3 = SUB168(ZEXT816(4) * auVar8,0);
  if (SUB168(ZEXT816(4) * auVar8,8) != 0) {
    sVar3 = 0xffffffffffffffff;
  }
  _Memory = (void *)thunk_FUN_140002900(sVar3);
  if ((int)param_1 < 1) {
LAB_140001b48:
    iVar6 = 0;
    if ((int)param_1 < 1) goto LAB_140001c04;
  }
  else {
    iVar6 = 0;
    if ((0xf < param_1) && (1 < DAT_140006000)) {
      do {
        lVar5 = (longlong)iVar6;
        auVar16._12_4_ = iVar6 + 7;
        auVar16._8_4_ = iVar6 + 6;
        auVar7._4_4_ = iVar6 + 1;
        auVar7._0_4_ = iVar6;
        auVar7._8_4_ = iVar6 + 2;
        auVar7._12_4_ = iVar6 + 3;
        auVar8 = pmulld(auVar7,auVar7);
        *(undefined1 (*) [16])((longlong)_Memory + lVar5 * 4) = auVar8;
        iVar4 = iVar6 + 0xf;
        auVar16._4_4_ = iVar6 + 5;
        auVar16._0_4_ = iVar6 + 4;
        auVar8 = pmulld(auVar16,auVar16);
        *(undefined1 (*) [16])((longlong)_Memory + lVar5 * 4 + 0x10) = auVar8;
        iVar9 = iVar6 + 0xd;
        iVar10 = iVar6 + 0xc;
        auVar17._4_4_ = iVar6 + 9;
        auVar17._0_4_ = iVar6 + 8;
        iVar11 = iVar6 + 0xe;
        auVar17._12_4_ = iVar6 + 0xb;
        auVar17._8_4_ = iVar6 + 10;
        iVar6 = iVar6 + 0x10;
        auVar18._12_4_ = iVar4;
        auVar18._8_4_ = iVar11;
        auVar8 = pmulld(auVar17,auVar17);
        *(undefined1 (*) [16])((longlong)_Memory + lVar5 * 4 + 0x20) = auVar8;
        auVar18._4_4_ = iVar9;
        auVar18._0_4_ = iVar10;
        auVar8 = pmulld(auVar18,auVar18);
        *(undefined1 (*) [16])((longlong)_Memory + lVar5 * 4 + 0x30) = auVar8;
      } while (iVar6 < (int)(param_1 & 0xfffffff0));
      if ((int)param_1 <= iVar6) goto LAB_140001b48;
    }
    do {
      lVar5 = (longlong)iVar6;
      iVar4 = iVar6 * iVar6;
      iVar6 = iVar6 + 1;
      *(int *)((longlong)_Memory + lVar5 * 4) = iVar4;
    } while (iVar6 < (int)param_1);
  }
  if (param_1 < 8) {
    iVar6 = 0;
    iVar4 = 0;
  }
  else {
    uVar2 = param_1 & 0x80000007;
    if ((int)uVar2 < 0) {
      uVar2 = (uVar2 - 1 | 0xfffffff8) + 1;
    }
    iVar12 = 0;
    iVar13 = 0;
    iVar14 = 0;
    iVar15 = 0;
    iVar6 = 0;
    iVar9 = 0;
    iVar10 = 0;
    iVar11 = 0;
    iVar4 = 0;
    do {
      lVar5 = (longlong)iVar4;
      iVar4 = iVar4 + 8;
      piVar1 = (int *)((longlong)_Memory + lVar5 * 4);
      iVar12 = iVar12 + *piVar1;
      iVar13 = iVar13 + piVar1[1];
      iVar14 = iVar14 + piVar1[2];
      iVar15 = iVar15 + piVar1[3];
      piVar1 = (int *)((longlong)_Memory + lVar5 * 4 + 0x10);
      iVar6 = iVar6 + *piVar1;
      iVar9 = iVar9 + piVar1[1];
      iVar10 = iVar10 + piVar1[2];
      iVar11 = iVar11 + piVar1[3];
    } while (iVar4 < (int)(param_1 - uVar2));
    iVar6 = iVar6 + iVar12 + iVar10 + iVar14 + iVar9 + iVar13 + iVar11 + iVar15;
    if ((int)param_1 <= iVar4) goto LAB_140001c04;
  }
  iVar9 = 0;
  iVar10 = 0;
  if ((int)(param_1 - iVar4) < 2) {
LAB_140001bf7:
    iVar6 = iVar6 + *(int *)((longlong)_Memory + (longlong)iVar4 * 4);
  }
  else {
    do {
      lVar5 = (longlong)iVar4;
      iVar4 = iVar4 + 2;
      iVar9 = iVar9 + *(int *)((longlong)_Memory + lVar5 * 4);
      iVar10 = iVar10 + *(int *)((longlong)_Memory + lVar5 * 4 + 4);
    } while (iVar4 < (int)(param_1 - 1));
    if (iVar4 < (int)param_1) goto LAB_140001bf7;
  }
  iVar6 = iVar6 + iVar10 + iVar9;
LAB_140001c04:
  free(_Memory);
  return iVar6;
}

