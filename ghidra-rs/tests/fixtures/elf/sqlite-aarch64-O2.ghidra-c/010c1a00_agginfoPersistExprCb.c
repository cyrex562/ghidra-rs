
undefined8 agginfoPersistExprCb(undefined8 *param_1,char *param_2)

{
  long lVar1;
  undefined8 uVar2;
  int *piVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  
  if ((param_2[5] & 0x60U) != 0) {
    return 0;
  }
  lVar5 = *(long *)(param_2 + 0x38);
  if (lVar5 == 0) {
    return 0;
  }
  param_1 = (undefined8 *)*param_1;
  lVar6 = (long)*(short *)(param_2 + 0x32);
  if (*param_2 == -0x58) {
    if (*(char **)(*(long *)(lVar5 + 0x20) + lVar6 * 0x20 + 8) != param_2) {
      return 0;
    }
    lVar1 = exprDup(*param_1,param_2,0,0);
    if (lVar1 == 0) {
      return 0;
    }
    piVar3 = (int *)param_1[0xb];
    *(long *)(*(long *)(lVar5 + 0x20) + lVar6 * 0x20 + 8) = lVar1;
    if (piVar3 == (int *)0x0) {
      uVar2 = sqlite3ExprListAppendNew(*param_1,lVar1);
      param_1[0xb] = uVar2;
      return 0;
    }
    iVar4 = *piVar3;
    if (piVar3[1] <= iVar4) {
      uVar2 = sqlite3ExprListAppendGrow(*param_1);
      param_1[0xb] = uVar2;
      return 0;
    }
  }
  else {
    if (*(char **)(*(long *)(lVar5 + 0x30) + lVar6 * 0x20) != param_2) {
      return 0;
    }
    lVar1 = exprDup(*param_1,param_2,0,0);
    if (lVar1 == 0) {
      return 0;
    }
    piVar3 = (int *)param_1[0xb];
    *(long *)(*(long *)(lVar5 + 0x30) + lVar6 * 0x20) = lVar1;
    if (piVar3 == (int *)0x0) {
      piVar3 = (int *)sqlite3ExprListAppendNew(*param_1,lVar1);
      goto LAB_010c1b34;
    }
    iVar4 = *piVar3;
    if (piVar3[1] <= iVar4) {
      piVar3 = (int *)sqlite3ExprListAppendGrow(*param_1);
      goto LAB_010c1b34;
    }
  }
  *piVar3 = iVar4 + 1;
  (piVar3 + (long)iVar4 * 6 + 4)[0] = 0;
  (piVar3 + (long)iVar4 * 6 + 4)[1] = 0;
  (piVar3 + (long)iVar4 * 6 + 6)[0] = 0;
  (piVar3 + (long)iVar4 * 6 + 6)[1] = 0;
  *(long *)(piVar3 + (long)iVar4 * 6 + 2) = lVar1;
LAB_010c1b34:
  param_1[0xb] = piVar3;
  return 0;
}

