
int * sqlite3ExprListAppend(undefined8 *param_1,int *param_2,undefined8 param_3)

{
  int iVar1;
  int *piVar2;
  
  if (param_2 == (int *)0x0) {
    piVar2 = (int *)sqlite3ExprListAppendNew(*param_1,param_3);
    return piVar2;
  }
  iVar1 = *param_2;
  if (iVar1 < param_2[1]) {
    *param_2 = iVar1 + 1;
    (param_2 + (long)iVar1 * 6 + 4)[0] = 0;
    (param_2 + (long)iVar1 * 6 + 4)[1] = 0;
    (param_2 + (long)iVar1 * 6 + 6)[0] = 0;
    (param_2 + (long)iVar1 * 6 + 6)[1] = 0;
    *(undefined8 *)(param_2 + (long)iVar1 * 6 + 2) = param_3;
    return param_2;
  }
  piVar2 = (int *)sqlite3ExprListAppendGrow(*param_1);
  return piVar2;
}

