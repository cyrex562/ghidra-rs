
int FUN_140002020(int param_1)

{
  int *piVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  int iVar6;
  void *_Memory;
  longlong *_Memory_00;
  int iVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  
  _Memory = (void *)thunk_FUN_140002900(0x20);
  uVar11 = 0;
  _Memory_00 = (longlong *)thunk_FUN_140002900(0x20);
  iVar9 = 0;
  if (0 < param_1 + 5) {
    do {
      if (uVar11 != 8) {
        *(int *)((longlong)_Memory + (longlong)(int)uVar11 * 4) = iVar9 * 3;
        uVar11 = uVar11 + 1;
      }
      iVar9 = iVar9 + 1;
    } while (iVar9 < param_1 + 5);
  }
  *_Memory_00 = 0;
  _Memory_00[1] = 0x200000000;
  _Memory_00[2] = 0x400000000;
  _Memory_00[3] = 0x600000000;
  if ((int)uVar11 < 1) {
    iVar9 = 0;
  }
  else {
    uVar11 = uVar11 - 1;
    iVar9 = *(int *)((longlong)_Memory + (longlong)(int)uVar11 * 4);
  }
  if ((int)uVar11 < 1) {
    iVar7 = 0;
  }
  else {
    uVar11 = uVar11 - 1;
    iVar7 = *(int *)((longlong)_Memory + (longlong)(int)uVar11 * 4);
  }
  iVar10 = 0;
  iVar6 = 0;
  if ((0 < (int)uVar11) && (7 < uVar11)) {
    uVar8 = uVar11 & 0x80000007;
    if ((int)uVar8 < 0) {
      uVar8 = (uVar8 - 1 | 0xfffffff8) + 1;
    }
    iVar10 = 0;
    iVar12 = 0;
    iVar13 = 0;
    iVar14 = 0;
    iVar15 = 0;
    iVar16 = 0;
    iVar17 = 0;
    iVar18 = 0;
    do {
      piVar1 = (int *)((longlong)_Memory + (longlong)iVar6 * 4);
      iVar10 = *piVar1 + iVar10;
      iVar12 = piVar1[1] + iVar12;
      iVar13 = piVar1[2] + iVar13;
      iVar14 = piVar1[3] + iVar14;
      piVar1 = (int *)((longlong)_Memory + (longlong)iVar6 * 4 + 0x10);
      iVar15 = iVar15 + *piVar1;
      iVar16 = iVar16 + piVar1[1];
      iVar17 = iVar17 + piVar1[2];
      iVar18 = iVar18 + piVar1[3];
      iVar6 = iVar6 + 8;
    } while (iVar6 < (int)(uVar11 - uVar8));
    iVar10 = iVar15 + iVar10 + iVar17 + iVar13 + iVar16 + iVar12 + iVar18 + iVar14;
  }
  for (; iVar6 < (int)uVar11; iVar6 = iVar6 + 1) {
    iVar10 = iVar10 + *(int *)((longlong)_Memory + (longlong)iVar6 * 4);
  }
  lVar2 = *_Memory_00;
  lVar3 = _Memory_00[1];
  lVar4 = _Memory_00[2];
  lVar5 = _Memory_00[3];
  free(_Memory_00);
  free(_Memory);
  return (int)((ulonglong)(lVar4 + lVar2 + lVar5 + lVar3) >> 0x20) + 4 + uVar11 + iVar10 +
         iVar7 + iVar9;
}

