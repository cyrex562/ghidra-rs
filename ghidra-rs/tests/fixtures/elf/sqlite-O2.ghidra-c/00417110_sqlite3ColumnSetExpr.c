
void sqlite3ColumnSetExpr(undefined8 *param_1,long param_2,long param_3,undefined8 param_4)

{
  ushort uVar1;
  int iVar2;
  undefined8 uVar3;
  int *piVar4;
  long lVar5;
  
  uVar1 = *(ushort *)(param_3 + 0xc);
  piVar4 = *(int **)(param_2 + 0x50);
  if (uVar1 == 0) {
    if (piVar4 == (int *)0x0) goto LAB_004171d0;
    iVar2 = *piVar4;
  }
  else {
    if (piVar4 == (int *)0x0) {
LAB_004171d0:
      uVar3 = *param_1;
      *(undefined2 *)(param_3 + 0xc) = 1;
      piVar4 = (int *)sqlite3ExprListAppendNew(uVar3,param_4);
      goto LAB_004171c5;
    }
    iVar2 = *piVar4;
    if ((int)(uint)uVar1 <= iVar2) {
      lVar5 = (long)(int)(uVar1 - 1);
      if (*(long *)(piVar4 + lVar5 * 6 + 2) != 0) {
        sqlite3ExprDeleteNN(*param_1);
        lVar5 = (long)(int)(*(ushort *)(param_3 + 0xc) - 1);
      }
      *(undefined8 *)(piVar4 + lVar5 * 6 + 2) = param_4;
      return;
    }
  }
  lVar5 = (long)iVar2;
  *(short *)(param_3 + 0xc) = (short)iVar2 + 1;
  if (iVar2 < piVar4[1]) {
    *piVar4 = iVar2 + 1;
    *(undefined1 (*) [16])(piVar4 + lVar5 * 6 + 2) = (undefined1  [16])0x0;
    (piVar4 + lVar5 * 6 + 6)[0] = 0;
    (piVar4 + lVar5 * 6 + 6)[1] = 0;
    *(undefined8 *)(piVar4 + lVar5 * 6 + 2) = param_4;
  }
  else {
    piVar4 = (int *)sqlite3ExprListAppendGrow(*param_1,piVar4,param_4);
  }
LAB_004171c5:
  *(int **)(param_2 + 0x50) = piVar4;
  return;
}

