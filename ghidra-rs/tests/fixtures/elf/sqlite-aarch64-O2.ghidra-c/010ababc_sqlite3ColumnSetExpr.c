
void sqlite3ColumnSetExpr(undefined8 *param_1,long param_2,long param_3,undefined8 param_4)

{
  int iVar1;
  ushort uVar2;
  undefined8 uVar3;
  int *piVar4;
  int iVar5;
  
  uVar2 = *(ushort *)(param_3 + 0xc);
  piVar4 = *(int **)(param_2 + 0x50);
  if ((uVar2 == 0) || (piVar4 == (int *)0x0)) {
    if (piVar4 == (int *)0x0) {
      uVar3 = *param_1;
      *(undefined2 *)(param_3 + 0xc) = 1;
      uVar3 = sqlite3ExprListAppendNew(uVar3,param_4);
      goto LAB_010abb84;
    }
    iVar5 = *piVar4;
  }
  else {
    iVar5 = *piVar4;
    if ((int)(uint)uVar2 <= iVar5) {
      if (*(long *)(piVar4 + (ulong)uVar2 * 6 + -4) != 0) {
        sqlite3ExprDeleteNN(*param_1);
        uVar2 = *(ushort *)(param_3 + 0xc);
      }
      *(undefined8 *)(piVar4 + (ulong)uVar2 * 6 + -4) = param_4;
      return;
    }
  }
  iVar1 = piVar4[1];
  *(short *)(param_3 + 0xc) = (short)(iVar5 + 1);
  if (iVar5 < iVar1) {
    *piVar4 = iVar5 + 1;
    (piVar4 + (long)iVar5 * 6 + 4)[0] = 0;
    (piVar4 + (long)iVar5 * 6 + 4)[1] = 0;
    (piVar4 + (long)iVar5 * 6 + 6)[0] = 0;
    (piVar4 + (long)iVar5 * 6 + 6)[1] = 0;
    *(undefined8 *)(piVar4 + (long)iVar5 * 6 + 2) = param_4;
    *(int **)(param_2 + 0x50) = piVar4;
    return;
  }
  uVar3 = sqlite3ExprListAppendGrow(*param_1,piVar4,param_4);
LAB_010abb84:
  *(undefined8 *)(param_2 + 0x50) = uVar3;
  return;
}

