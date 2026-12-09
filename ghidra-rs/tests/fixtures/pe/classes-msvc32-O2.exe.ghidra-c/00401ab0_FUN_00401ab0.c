
int __cdecl FUN_00401ab0(uint param_1)

{
  int *piVar1;
  size_t sVar2;
  void *_Memory;
  uint uVar3;
  int iVar4;
  int iVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  
  sVar2 = (size_t)((ulonglong)param_1 * 4);
  if ((int)((ulonglong)param_1 * 4 >> 0x20) != 0) {
    sVar2 = 0xffffffff;
  }
  _Memory = (void *)FUN_00402640(sVar2);
  iVar4 = 0;
  if ((int)param_1 < 1) {
LAB_00401b86:
    iVar5 = 0;
    iVar4 = 0;
    if (0 < (int)param_1) goto LAB_00401b8e;
  }
  else {
    if ((0xf < param_1) && (1 < DAT_004061e8)) {
      iVar5 = iVar4;
      iVar10 = 0;
      do {
        auVar6._4_4_ = iVar5 + 1;
        auVar6._0_4_ = iVar5;
        auVar6._8_4_ = iVar5 + 2;
        auVar6._12_4_ = iVar5 + 3;
        auVar6 = pmulld(auVar6,auVar6);
        *(undefined1 (*) [16])(iVar10 + (int)_Memory) = auVar6;
        auVar7._4_4_ = iVar5 + 5;
        auVar7._0_4_ = iVar5 + 4;
        auVar7._8_4_ = iVar5 + 6;
        auVar7._12_4_ = iVar5 + 7;
        auVar6 = pmulld(auVar7,auVar7);
        *(undefined1 (*) [16])(iVar10 + 0x10 + (int)_Memory) = auVar6;
        iVar4 = iVar5 + 0x10;
        auVar8._4_4_ = iVar5 + 9;
        auVar8._0_4_ = iVar5 + 8;
        auVar8._8_4_ = iVar5 + 10;
        auVar8._12_4_ = iVar5 + 0xb;
        auVar6 = pmulld(auVar8,auVar8);
        *(undefined1 (*) [16])(iVar10 + 0x20 + (int)_Memory) = auVar6;
        auVar9._4_4_ = iVar5 + 0xd;
        auVar9._0_4_ = iVar5 + 0xc;
        auVar9._8_4_ = iVar5 + 0xe;
        auVar9._12_4_ = iVar5 + 0xf;
        auVar6 = pmulld(auVar9,auVar9);
        *(undefined1 (*) [16])(iVar10 + 0x30 + (int)_Memory) = auVar6;
        iVar5 = iVar4;
        iVar10 = iVar10 + 0x40;
      } while (iVar4 < (int)(param_1 & 0xfffffff0));
      if ((int)param_1 <= iVar4) goto LAB_00401b86;
    }
    do {
      *(int *)((int)_Memory + iVar4 * 4) = iVar4 * iVar4;
      iVar4 = iVar4 + 1;
    } while (iVar4 < (int)param_1);
LAB_00401b8e:
    iVar5 = 0;
    iVar4 = 0;
    if (7 < param_1) {
      uVar3 = param_1 & 0x80000007;
      if ((int)uVar3 < 0) {
        uVar3 = (uVar3 - 1 | 0xfffffff8) + 1;
      }
      iVar13 = 0;
      iVar14 = 0;
      iVar15 = 0;
      iVar16 = 0;
      iVar5 = 0;
      iVar10 = 0;
      iVar11 = 0;
      iVar12 = 0;
      iVar4 = 0;
      do {
        piVar1 = (int *)((int)_Memory + iVar4 * 4);
        iVar13 = iVar13 + *piVar1;
        iVar14 = iVar14 + piVar1[1];
        iVar15 = iVar15 + piVar1[2];
        iVar16 = iVar16 + piVar1[3];
        piVar1 = (int *)((int)_Memory + iVar4 * 4 + 0x10);
        iVar4 = iVar4 + 8;
        iVar5 = iVar5 + *piVar1;
        iVar10 = iVar10 + piVar1[1];
        iVar11 = iVar11 + piVar1[2];
        iVar12 = iVar12 + piVar1[3];
      } while (iVar4 < (int)(param_1 - uVar3));
      iVar5 = iVar5 + iVar13 + iVar11 + iVar15 + iVar10 + iVar14 + iVar12 + iVar16;
    }
  }
  iVar11 = 0;
  iVar10 = 0;
  if ((int)param_1 <= iVar4) goto LAB_00401c1f;
  if ((int)(param_1 - iVar4) < 2) {
LAB_00401c17:
    iVar5 = iVar5 + *(int *)((int)_Memory + iVar4 * 4);
  }
  else {
    do {
      iVar11 = iVar11 + *(int *)((int)_Memory + iVar4 * 4);
      iVar10 = iVar10 + *(int *)((int)_Memory + iVar4 * 4 + 4);
      iVar4 = iVar4 + 2;
    } while (iVar4 < (int)(param_1 - 1));
    if (iVar4 < (int)param_1) goto LAB_00401c17;
  }
  iVar5 = iVar5 + iVar10 + iVar11;
LAB_00401c1f:
  free(_Memory);
  return iVar5;
}

