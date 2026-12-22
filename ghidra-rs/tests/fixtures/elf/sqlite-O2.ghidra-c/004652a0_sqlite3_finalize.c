
undefined4 sqlite3_finalize(long *param_1)

{
  long lVar1;
  int iVar2;
  undefined4 uVar3;
  
  if (param_1 == (long *)0x0) {
    return 0;
  }
  lVar1 = *param_1;
  if (lVar1 == 0) {
    sqlite3_log(0x15,"API called with finalized prepared statement");
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x14a39,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0x15;
  }
  if (param_1[0x18] < 1) {
    iVar2 = *(int *)((long)param_1 + 0x24);
    if (iVar2 == 0x2df20da3) goto LAB_00465330;
LAB_004652d6:
    if (iVar2 == 0x319c2973) goto LAB_00465330;
    sqlite3VdbeDelete();
    if (*(char *)(lVar1 + 99) != '\0') {
      iVar2 = 0;
      goto LAB_00465354;
    }
  }
  else {
    invokeProfileCallback(lVar1,param_1);
    iVar2 = *(int *)((long)param_1 + 0x24);
    if (iVar2 != 0x2df20da3) goto LAB_004652d6;
LAB_00465330:
    iVar2 = sqlite3VdbeReset(param_1);
    sqlite3VdbeDelete(param_1);
    if ((*(char *)(lVar1 + 99) != '\0') || (iVar2 != 0)) {
LAB_00465354:
      uVar3 = apiHandleError(lVar1,iVar2);
      goto LAB_004652ea;
    }
  }
  uVar3 = 0;
LAB_004652ea:
  sqlite3LeaveMutexAndCloseZombie(lVar1);
  return uVar3;
}

