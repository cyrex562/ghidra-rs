
int __cdecl FUN_00401f40(int param_1)

{
  int *piVar1;
  longlong lVar2;
  longlong lVar3;
  void *_Memory;
  longlong *_Memory_00;
  int iVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  undefined1 auVar9 [16];
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_0040358d;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  _Memory = (void *)FUN_00402640(0x20);
  uVar8 = 0;
  local_8 = 0;
  _Memory_00 = (longlong *)FUN_00402640(0x20);
  iVar6 = 0;
  if (0 < param_1 + 5) {
    do {
      if (uVar8 != 8) {
        *(int *)((int)_Memory + uVar8 * 4) = iVar6 * 3;
        uVar8 = uVar8 + 1;
      }
      iVar6 = iVar6 + 1;
    } while (iVar6 < param_1 + 5);
  }
  *(undefined4 *)_Memory_00 = 0;
  *(undefined4 *)((int)_Memory_00 + 4) = 0;
  *(undefined4 *)(_Memory_00 + 1) = 0;
  *(undefined4 *)((int)_Memory_00 + 0xc) = 2;
  *(undefined4 *)(_Memory_00 + 2) = 0;
  *(undefined4 *)((int)_Memory_00 + 0x14) = 4;
  *(undefined4 *)(_Memory_00 + 3) = 0;
  *(undefined4 *)((int)_Memory_00 + 0x1c) = 6;
  if ((int)uVar8 < 1) {
    iVar6 = 0;
  }
  else {
    iVar6 = *(int *)((int)_Memory + uVar8 * 4 + -4);
    uVar8 = uVar8 - 1;
  }
  if ((int)uVar8 < 1) {
    iVar4 = 0;
  }
  else {
    iVar4 = *(int *)((int)_Memory + uVar8 * 4 + -4);
    uVar8 = uVar8 - 1;
  }
  iVar5 = 0;
  param_1 = 0;
  if ((0 < (int)uVar8) && (7 < uVar8)) {
    uVar7 = uVar8 & 0x80000007;
    if ((int)uVar7 < 0) {
      uVar7 = (uVar7 - 1 | 0xfffffff8) + 1;
    }
    iVar14 = 0;
    iVar15 = 0;
    iVar16 = 0;
    iVar17 = 0;
    iVar10 = 0;
    iVar11 = 0;
    iVar12 = 0;
    iVar13 = 0;
    do {
      piVar1 = (int *)((int)_Memory + iVar5 * 4);
      iVar14 = iVar14 + *piVar1;
      iVar15 = iVar15 + piVar1[1];
      iVar16 = iVar16 + piVar1[2];
      iVar17 = iVar17 + piVar1[3];
      piVar1 = (int *)((int)_Memory + iVar5 * 4 + 0x10);
      iVar5 = iVar5 + 8;
      iVar10 = iVar10 + *piVar1;
      iVar11 = iVar11 + piVar1[1];
      iVar12 = iVar12 + piVar1[2];
      iVar13 = iVar13 + piVar1[3];
    } while (iVar5 < (int)(uVar8 - uVar7));
    param_1 = iVar10 + iVar14 + iVar12 + iVar16 + iVar11 + iVar15 + iVar13 + iVar17;
  }
  if (iVar5 < (int)uVar8) {
    do {
      param_1 = param_1 + *(int *)((int)_Memory + iVar5 * 4);
      iVar5 = iVar5 + 1;
    } while (iVar5 < (int)uVar8);
  }
  lVar2 = *_Memory_00;
  lVar3 = _Memory_00[2];
  auVar9._8_4_ = (int)(_Memory_00[3] + _Memory_00[1]);
  auVar9._0_8_ = lVar3 + lVar2;
  auVar9._12_4_ = (int)((ulonglong)(_Memory_00[3] + _Memory_00[1]) >> 0x20);
  free(_Memory_00);
  free(_Memory);
  ExceptionList = local_10;
  return (int)((ulonglong)(lVar3 + lVar2 + auVar9._8_8_) >> 0x20) + 4 + uVar8 + param_1 +
         iVar4 + iVar6;
}

