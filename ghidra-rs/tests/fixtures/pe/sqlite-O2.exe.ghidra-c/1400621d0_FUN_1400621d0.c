
int * FUN_1400621d0(longlong *param_1,int *param_2,char *param_3)

{
  int iVar1;
  longlong lVar2;
  int *piVar3;
  
  if (param_2 == (int *)0x0) {
    piVar3 = (int *)FUN_1400b0080(*param_1,param_3);
    return piVar3;
  }
  iVar1 = *param_2;
  lVar2 = (longlong)iVar1;
  if (iVar1 < param_2[1]) {
    *param_2 = iVar1 + 1;
    piVar3 = param_2 + lVar2 * 8 + 4;
    piVar3[0] = 0;
    piVar3[1] = 0;
    piVar3[2] = 0;
    piVar3[3] = 0;
    (param_2 + lVar2 * 8 + 8)[0] = 0;
    (param_2 + lVar2 * 8 + 8)[1] = 0;
    *(char **)(param_2 + lVar2 * 8 + 2) = param_3;
    return param_2;
  }
  piVar3 = FUN_1400b0150(*param_1,param_2,param_3);
  return piVar3;
}

