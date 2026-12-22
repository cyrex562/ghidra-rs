
/* WARNING: Removing unreachable block (ram,0x00477a18) */
/* WARNING: Removing unreachable block (ram,0x004779b0) */
/* WARNING: Removing unreachable block (ram,0x00477ca8) */
/* WARNING: Removing unreachable block (ram,0x00477ce8) */
/* WARNING: Removing unreachable block (ram,0x004778c0) */
/* WARNING: Removing unreachable block (ram,0x00477cc8) */
/* WARNING: Removing unreachable block (ram,0x00477abc) */
/* WARNING: Removing unreachable block (ram,0x00477a4c) */
/* WARNING: Removing unreachable block (ram,0x004779e8) */
/* WARNING: Removing unreachable block (ram,0x004778f0) */

undefined8 * __floateixf(undefined8 local_res7ef,undefined8 *param_2,int *param_3,ulonglong param_4)

{
  int iVar1;
  int iVar2;
  ulonglong uVar3;
  char cVar5;
  ulonglong uVar4;
  int *piVar6;
  ulonglong uVar7;
  longlong lVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined8 local_res78f;
  undefined8 local_res797;
  undefined8 local_res79f;
  undefined2 local_res7a7;
  undefined8 local_res7af;
  undefined2 local_res7b7;
  undefined8 local_res7bf;
  undefined2 local_res7c7;
  undefined8 local_res7cf;
  undefined2 local_res7d7;
  undefined8 local_res7df;
  undefined8 local_res7e7;
  undefined2 local_res7f7;
  
  if (param_4 == 0) {
    uVar7 = 1;
  }
  else {
    cVar5 = '\x10';
    if ((int)((param_4 + 7 & 0x1fff8) >> 3) != 1) {
      cVar5 = '\0';
      __clzdi2();
    }
    uVar9 = 1L << (0x10U - cVar5 & 0x1f) & 0xffffffff0001ffff;
    uVar7 = 0x10;
    if ((uint)uVar9 < 0x10) {
      uVar7 = uVar9;
    }
  }
  uVar7 = (((param_4 & 0xfff8) >> 3) + (ulonglong)((param_4 & 7) != 0) + uVar7) - 1 & -uVar7;
  uVar9 = uVar7 & 0xffff;
  uVar10 = uVar9 >> 2;
  if (uVar10 < 2) {
    if (uVar10 == 0) {
      *(undefined2 *)(param_2 + 1) = 0;
      *param_2 = 0;
      return param_2;
    }
    if (uVar10 == 1) {
      __floatsixf(&local_res79f,(longlong)*param_3);
      *(undefined2 *)(param_2 + 1) = local_res7a7;
      *param_2 = local_res79f;
      return param_2;
    }
  }
  else {
    if (uVar10 == 2) {
      __floatdixf(&local_res7af,*(undefined8 *)param_3);
      *(undefined2 *)(param_2 + 1) = local_res7b7;
      *param_2 = local_res7af;
      return param_2;
    }
    if (uVar10 == 3) {
      __floattixf(&local_res7bf);
      *(undefined2 *)(param_2 + 1) = local_res7c7;
      *param_2 = local_res7bf;
      return param_2;
    }
    if (uVar10 == 4) {
      __floattixf(&local_res7cf);
      *(undefined2 *)(param_2 + 1) = local_res7d7;
      *param_2 = local_res7cf;
      return param_2;
    }
  }
  if ((uVar7 & 0xffff) == 0) {
    lVar8 = 0;
  }
  else {
    iVar1 = *param_3;
    lVar8 = 0;
    piVar6 = param_3;
    uVar3 = uVar10;
    do {
      uVar3 = uVar3 - 1;
      iVar2 = *piVar6;
      uVar4 = 0x20;
      if (iVar2 != iVar1 >> 0x1f) {
        uVar4 = 0;
        __clzdi2();
      }
      lVar8 = lVar8 + (uVar4 & 0xffffffff);
    } while ((iVar2 == iVar1 >> 0x1f) && (piVar6 = piVar6 + 1, uVar3 != 0));
  }
  uVar3 = (uVar9 << 3 | 1) - lVar8;
  uVar4 = uVar3 - 0x43;
  if (uVar3 < uVar4) {
    uVar4 = 0;
  }
  if (uVar4 >> 5 != 0) {
    lVar8 = (uVar4 >> 5) << 2;
    piVar6 = param_3 + uVar10;
    do {
      piVar6 = piVar6 + -1;
      if (*piVar6 != 0) break;
      lVar8 = lVar8 + -4;
    } while (lVar8 != 0);
  }
  if ((uVar7 & 0xffff) == 0) {
    param_3 = (int *)0x1;
  }
  if (5 < ((uint)uVar4 & 7)) {
    __ashlti3(0,*(undefined1 *)((longlong)param_3 + (uVar9 - (uVar4 >> 3)) + -10),
              0x43 - (uVar4 + 3 & 7) & 0xffffffff);
  }
  __floattixf(&local_res78f);
  local_res7df = local_res78f;
  local_res7e7 = local_res797;
  FUN_0044a618(&local_res7ef,&local_res7df,uVar4);
  *(undefined2 *)(param_2 + 1) = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

