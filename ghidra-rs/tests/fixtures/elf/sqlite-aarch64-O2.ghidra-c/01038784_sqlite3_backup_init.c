
long * sqlite3_backup_init(long param_1,undefined8 param_2,long param_3,undefined8 param_4)

{
  int iVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  
  if (param_3 == param_1) {
    sqlite3ErrorWithMsg(param_1,1,"source and destination must be distinct");
  }
  else {
    plVar2 = (long *)sqlite3Malloc(0x48);
    if (plVar2 == (long *)0x0) {
      *(undefined4 *)(param_1 + 0x50) = 7;
      sqlite3ErrorFinish(param_1,7);
    }
    else {
      plVar2[8] = 0;
      plVar2[1] = 0;
      *plVar2 = 0;
      plVar2[3] = 0;
      plVar2[2] = 0;
      plVar2[5] = 0;
      plVar2[4] = 0;
      plVar2[7] = 0;
      plVar2[6] = 0;
      lVar3 = findBtree(param_1,param_3,param_4);
      plVar2[5] = lVar3;
      lVar3 = findBtree(param_1,param_1,param_2);
      lVar4 = plVar2[5];
      *plVar2 = param_1;
      plVar2[1] = lVar3;
      plVar2[4] = param_3;
      *(undefined4 *)(plVar2 + 3) = 1;
      *(undefined4 *)((long)plVar2 + 0x3c) = 0;
      if ((lVar4 != 0) && (lVar3 != 0)) {
        if (*(char *)(lVar3 + 0x10) == '\0') {
          *(int *)(lVar4 + 0x18) = *(int *)(lVar4 + 0x18) + 1;
          return plVar2;
        }
        sqlite3ErrorWithMsg(param_1,1,"destination database is in use");
      }
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(plVar2);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(plVar2);
    }
  }
  return (long *)0x0;
}

