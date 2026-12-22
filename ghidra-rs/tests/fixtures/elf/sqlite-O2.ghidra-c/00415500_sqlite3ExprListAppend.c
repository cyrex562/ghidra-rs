
int * sqlite3ExprListAppend(undefined8 *param_1,int *param_2,undefined8 param_3)

{
  int iVar1;
  long lVar2;
  int *piVar3;
  
  if (param_2 == (int *)0x0) {
    piVar3 = (int *)sqlite3ExprListAppendNew(*param_1,param_3);
    return piVar3;
  }
  iVar1 = *param_2;
  lVar2 = (long)iVar1;
  if (iVar1 < param_2[1]) {
    *param_2 = iVar1 + 1;
    *(undefined1 (*) [16])(param_2 + lVar2 * 6 + 2) = (undefined1  [16])0x0;
    (param_2 + lVar2 * 6 + 6)[0] = 0;
    (param_2 + lVar2 * 6 + 6)[1] = 0;
    *(undefined8 *)(param_2 + lVar2 * 6 + 2) = param_3;
    return param_2;
  }
  piVar3 = (int *)sqlite3ExprListAppendGrow(*param_1);
  return piVar3;
}

