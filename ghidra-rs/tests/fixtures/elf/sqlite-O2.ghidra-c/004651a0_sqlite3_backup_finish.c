
int sqlite3_backup_finish(long *param_1)

{
  long *plVar1;
  long lVar2;
  long *plVar3;
  long lVar4;
  int iVar5;
  
  if (param_1 == (long *)0x0) {
    return 0;
  }
  plVar1 = (long *)param_1[5];
  lVar2 = param_1[4];
  plVar3 = (long *)plVar1[1];
  plVar3[1] = *plVar1;
  if (*param_1 != 0) {
    *(int *)(plVar1 + 3) = (int)plVar1[3] + -1;
  }
  if (*(int *)((long)param_1 + 0x3c) != 0) {
    lVar4 = *plVar3;
    plVar1 = *(long **)(lVar4 + 0x70);
    if (param_1 == plVar1) {
      plVar3 = (long *)(lVar4 + 0x70);
    }
    else {
      do {
        plVar3 = plVar1;
        plVar1 = (long *)plVar3[8];
      } while (param_1 != plVar1);
      plVar3 = plVar3 + 8;
    }
    *plVar3 = param_1[8];
  }
  sqlite3BtreeRollback_isra_0(param_1[1],0,0);
  iVar5 = (int)param_1[6];
  lVar4 = *param_1;
  if (iVar5 == 0x65) {
    iVar5 = 0;
    if (lVar4 == 0) goto LAB_00465250;
    *(undefined4 *)(lVar4 + 0x50) = 0;
LAB_0046526f:
    iVar5 = 0;
    if (*(long *)(lVar4 + 0x188) != 0) goto LAB_00465232;
  }
  else {
    if (lVar4 == 0) goto LAB_00465250;
    *(int *)(lVar4 + 0x50) = iVar5;
    if (iVar5 == 0) goto LAB_0046526f;
LAB_00465232:
    sqlite3ErrorFinish(lVar4,iVar5);
    lVar4 = *param_1;
  }
  sqlite3LeaveMutexAndCloseZombie(lVar4);
  if (*param_1 != 0) {
    sqlite3_free(param_1);
  }
LAB_00465250:
  sqlite3LeaveMutexAndCloseZombie(lVar2);
  return iVar5;
}

