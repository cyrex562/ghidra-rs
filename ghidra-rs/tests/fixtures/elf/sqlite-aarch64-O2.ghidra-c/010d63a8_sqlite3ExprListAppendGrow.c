
int * sqlite3ExprListAppendGrow(long param_1,int *param_2,long param_3)

{
  int iVar1;
  ulong uVar2;
  int *piVar3;
  
  iVar1 = param_2[1];
  piVar3 = *(int **)(param_1 + 0x1e8);
  param_2[1] = iVar1 * 2;
  uVar2 = (long)iVar1 * 0x30 | 8;
  if (param_2 < piVar3) {
    if (param_2 < *(int **)(param_1 + 0x1d8)) {
      if ((param_2 < *(int **)(param_1 + 0x1e0)) || (*(ushort *)(param_1 + 0x19e) < uVar2))
      goto LAB_010d641c;
    }
    else if (0x80 < uVar2) goto LAB_010d641c;
    piVar3 = param_2;
  }
  else {
LAB_010d641c:
    piVar3 = (int *)dbReallocFinish(param_1,param_2);
    if (piVar3 == (int *)0x0) {
      exprListDeleteNN(param_1,param_2);
      if (param_3 != 0) {
        sqlite3ExprDeleteNN(param_1,param_3);
      }
      return (int *)0x0;
    }
  }
  iVar1 = *piVar3;
  *piVar3 = iVar1 + 1;
  (piVar3 + (long)iVar1 * 6 + 4)[0] = 0;
  (piVar3 + (long)iVar1 * 6 + 4)[1] = 0;
  (piVar3 + (long)iVar1 * 6 + 6)[0] = 0;
  (piVar3 + (long)iVar1 * 6 + 6)[1] = 0;
  *(long *)(piVar3 + (long)iVar1 * 6 + 2) = param_3;
  return piVar3;
}

