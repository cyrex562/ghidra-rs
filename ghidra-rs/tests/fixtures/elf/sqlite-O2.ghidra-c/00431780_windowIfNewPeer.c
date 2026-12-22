
void windowIfNewPeer(long *param_1,int *param_2,undefined4 param_3,undefined4 param_4,
                    undefined4 param_5)

{
  long lVar1;
  int *piVar2;
  long *plVar3;
  int iVar4;
  undefined8 uVar5;
  int iVar6;
  
  plVar3 = (long *)param_1[2];
  if (plVar3 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar3 = (long *)sqlite3VdbeCreate();
  }
  if (param_2 == (int *)0x0) {
    iVar6 = 0;
    param_3 = 0;
    uVar5 = 0xb;
  }
  else {
    iVar6 = *param_2;
    piVar2 = (int *)sqlite3KeyInfoFromExprList(param_1,param_2,0,0);
    sqlite3VdbeAddOp3(plVar3,0x58,param_4,param_3,iVar6);
    if (*(char *)(*plVar3 + 99) == '\0') {
      iVar4 = (int)plVar3[0x13];
      lVar1 = plVar3[0x12] + ((long)iVar4 * 3 + -3) * 8;
      *(undefined1 *)(lVar1 + 1) = 0xf7;
      *(int **)(lVar1 + 0x10) = piVar2;
    }
    else {
      if (((*(long *)(*plVar3 + 0x2f8) == 0) && (piVar2 != (int *)0x0)) &&
         (iVar4 = *piVar2, *piVar2 = iVar4 + -1, iVar4 + -1 == 0)) {
        sqlite3DbFreeNN(*(undefined8 *)(piVar2 + 4),piVar2);
      }
      iVar4 = (int)plVar3[0x13];
    }
    sqlite3VdbeAddOp3(plVar3,0x10,iVar4 + 1,param_5,iVar4 + 1);
    iVar6 = iVar6 + -1;
    uVar5 = 0x4e;
    param_5 = param_4;
  }
  sqlite3VdbeAddOp3(plVar3,uVar5,param_3,param_5,iVar6);
  return;
}

