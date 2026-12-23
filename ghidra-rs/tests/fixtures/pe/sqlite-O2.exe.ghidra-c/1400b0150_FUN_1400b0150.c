
int * FUN_1400b0150(longlong param_1,int *param_2,char *param_3)

{
  int *piVar1;
  int iVar2;
  int *piVar3;
  longlong lVar4;
  ulonglong uVar5;
  
  iVar2 = param_2[1];
  param_2[1] = iVar2 * 2;
  uVar5 = (longlong)iVar2 << 6 | 8;
  if (param_2 < *(int **)(param_1 + 0x1f0)) {
    if (param_2 < *(int **)(param_1 + 0x1e0)) {
      if ((param_2 < *(int **)(param_1 + 0x1e8)) || (*(ushort *)(param_1 + 0x1a6) < uVar5))
      goto LAB_1400b01ae;
    }
    else if (0x80 < uVar5) goto LAB_1400b01ae;
    piVar3 = param_2;
  }
  else {
LAB_1400b01ae:
    piVar3 = (int *)FUN_14001d080(param_1,(undefined8 *)param_2,uVar5);
    if (piVar3 == (int *)0x0) {
      FUN_140055d40(param_1,param_2);
      if (param_3 != (char *)0x0) {
        FUN_14004fd70(param_1,param_3);
      }
      return (int *)0x0;
    }
  }
  lVar4 = (longlong)*piVar3;
  *piVar3 = *piVar3 + 1;
  piVar1 = piVar3 + lVar4 * 8 + 4;
  piVar1[0] = 0;
  piVar1[1] = 0;
  piVar1[2] = 0;
  piVar1[3] = 0;
  (piVar3 + lVar4 * 8 + 8)[0] = 0;
  (piVar3 + lVar4 * 8 + 8)[1] = 0;
  *(char **)(piVar3 + lVar4 * 8 + 2) = param_3;
  return piVar3;
}

