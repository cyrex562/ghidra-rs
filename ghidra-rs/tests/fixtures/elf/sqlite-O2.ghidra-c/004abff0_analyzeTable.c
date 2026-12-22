
void analyzeTable(long *param_1,undefined8 *param_2,undefined8 *param_3)

{
  int iVar1;
  long lVar2;
  long *plVar3;
  long lVar4;
  int iVar5;
  
  lVar4 = param_2[0xc];
  if (lVar4 == 0) {
    iVar5 = -0x8000;
  }
  else if (lVar4 == *(long *)(*(long *)(*param_1 + 0x20) + 0x18)) {
    iVar5 = 0;
  }
  else {
    iVar5 = 0;
    plVar3 = (long *)(*(long *)(*param_1 + 0x20) + 0x38);
    do {
      iVar5 = iVar5 + 1;
      lVar2 = *plVar3;
      plVar3 = plVar3 + 4;
    } while (lVar4 != lVar2);
  }
  sqlite3BeginWriteOperation(param_1,0,iVar5);
  iVar1 = *(int *)((long)param_1 + 0x34);
  *(int *)((long)param_1 + 0x34) = iVar1 + 3;
  if (param_3 == (undefined8 *)0x0) {
    openStatTable(param_1,iVar5,iVar1,*param_2,&DAT_004b82fe);
  }
  else {
    openStatTable(param_1,iVar5,iVar1,*param_3,&DAT_004b82de);
  }
  analyzeOneTable(param_1,param_2,param_3,iVar1,(int)param_1[7] + 1,
                  *(undefined4 *)((long)param_1 + 0x34));
  lVar4 = param_1[2];
  if (lVar4 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar4 = sqlite3VdbeCreate(param_1);
    if (lVar4 == 0) {
      return;
    }
  }
  sqlite3VdbeAddOp3(lVar4,0x94,iVar5,0,0);
  return;
}

