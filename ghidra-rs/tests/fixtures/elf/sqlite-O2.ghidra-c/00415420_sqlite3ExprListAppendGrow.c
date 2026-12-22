
int * sqlite3ExprListAppendGrow(long param_1,int *param_2,long param_3)

{
  ulong uVar1;
  int iVar2;
  int *piVar3;
  long lVar4;
  
  iVar2 = param_2[1];
  param_2[1] = iVar2 * 2;
  uVar1 = (long)(iVar2 * 2 + -1) * 0x18 + 0x20;
  if (param_2 < *(int **)(param_1 + 0x1e8)) {
    if (param_2 < *(int **)(param_1 + 0x1d8)) {
      if ((param_2 < *(int **)(param_1 + 0x1e0)) || (*(ushort *)(param_1 + 0x19e) < uVar1))
      goto LAB_00415460;
    }
    else if (0x80 < uVar1) goto LAB_00415460;
    piVar3 = param_2;
  }
  else {
LAB_00415460:
    piVar3 = (int *)dbReallocFinish(param_1);
    if (piVar3 == (int *)0x0) {
      exprListDeleteNN(param_1,param_2);
      if (param_3 == 0) {
        return (int *)0x0;
      }
      sqlite3ExprDeleteNN(param_1,param_3);
      return (int *)0x0;
    }
  }
  lVar4 = (long)*piVar3;
  *piVar3 = *piVar3 + 1;
  *(undefined1 (*) [16])(piVar3 + lVar4 * 6 + 2) = (undefined1  [16])0x0;
  (piVar3 + lVar4 * 6 + 6)[0] = 0;
  (piVar3 + lVar4 * 6 + 6)[1] = 0;
  *(long *)(piVar3 + lVar4 * 6 + 2) = param_3;
  return piVar3;
}

