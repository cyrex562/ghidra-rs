
void analyzeDatabase(long *param_1,int param_2)

{
  int iVar1;
  undefined4 uVar2;
  long lVar3;
  long *plVar4;
  
  lVar3 = *(long *)((long)param_2 * 0x20 + *(long *)(*param_1 + 0x20) + 0x18);
  sqlite3BeginWriteOperation(param_1,0,param_2);
  iVar1 = *(int *)((long)param_1 + 0x34);
  *(int *)((long)param_1 + 0x34) = iVar1 + 3;
  openStatTable(param_1,param_2,iVar1,0,0);
  plVar4 = *(long **)(lVar3 + 0x10);
  if (plVar4 != (long *)0x0) {
    lVar3 = param_1[7];
    uVar2 = *(undefined4 *)((long)param_1 + 0x34);
    do {
      analyzeOneTable(param_1,plVar4[2],0,iVar1,(int)lVar3 + 1,uVar2);
      plVar4 = (long *)*plVar4;
    } while (plVar4 != (long *)0x0);
  }
  lVar3 = param_1[2];
  if (lVar3 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar3 = sqlite3VdbeCreate(param_1);
    if (lVar3 == 0) {
      return;
    }
  }
  sqlite3VdbeAddOp3(lVar3,0x94,param_2,0,0);
  return;
}

