
int sqlite3_backup_finish(long *param_1)

{
  long lVar1;
  long *plVar2;
  int iVar3;
  long *plVar4;
  long *plVar5;
  long lVar6;
  int iVar7;
  
  if (param_1 == (long *)0x0) {
    iVar7 = 0;
  }
  else {
    lVar1 = param_1[4];
    plVar2 = (long *)param_1[5];
    lVar6 = *param_1;
    plVar4 = (long *)plVar2[1];
    plVar4[1] = *plVar2;
    if (lVar6 != 0) {
      *(int *)(plVar2 + 3) = (int)plVar2[3] + -1;
    }
    if (*(int *)((long)param_1 + 0x3c) != 0) {
      plVar2 = (long *)(*plVar4 + 0x70);
      do {
        plVar4 = plVar2;
        plVar5 = (long *)*plVar4;
        plVar2 = plVar5 + 8;
      } while (plVar5 != param_1);
      *plVar4 = param_1[8];
    }
    sqlite3BtreeRollback(param_1[1],0,0);
    lVar6 = *param_1;
    iVar7 = 0;
    if ((int)param_1[6] != 0x65) {
      iVar7 = (int)param_1[6];
    }
    if (lVar6 != 0) {
      *(int *)(lVar6 + 0x50) = iVar7;
      if ((iVar7 != 0) || (*(long *)(lVar6 + 0x188) != 0)) {
        sqlite3ErrorFinish(lVar6,iVar7);
        lVar6 = *param_1;
      }
      sqlite3LeaveMutexAndCloseZombie(lVar6);
      if (*param_1 != 0) {
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(param_1);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(param_1);
      }
    }
    sqlite3LeaveMutexAndCloseZombie(lVar1);
  }
  return iVar7;
}

