
ulonglong FUN_14009ca20(undefined4 *param_1,int *param_2)

{
  int iVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  int *piVar4;
  longlong lVar5;
  
  if ((param_2 == (int *)0x0) || (iVar1 = *param_2, iVar1 < 1)) {
    return 0;
  }
  piVar4 = param_2 + 2;
  uVar3 = 0;
  lVar5 = 0;
  do {
    if (*(char **)piVar4 != (char *)0x0) {
      uVar2 = FUN_1400a2d90(param_1,*(char **)piVar4);
      uVar3 = uVar3 | uVar2;
      iVar1 = *param_2;
    }
    lVar5 = lVar5 + 1;
    piVar4 = piVar4 + 8;
  } while (lVar5 < iVar1);
  return uVar3;
}

