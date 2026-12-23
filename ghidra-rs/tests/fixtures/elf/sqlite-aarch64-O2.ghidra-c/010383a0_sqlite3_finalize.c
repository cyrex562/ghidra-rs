
undefined4 sqlite3_finalize(long *param_1)

{
  int iVar1;
  undefined4 uVar2;
  long lVar3;
  
  uVar2 = 0;
  if (param_1 != (long *)0x0) {
    lVar3 = *param_1;
    if (lVar3 == 0) {
      uVar2 = 0x15;
      sqlite3_log(0x15,"API called with finalized prepared statement");
      sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x14a39,&DAT_01004379);
    }
    else {
      if (0 < param_1[0x18]) {
        invokeProfileCallback(lVar3,param_1);
      }
      if ((*(int *)((long)param_1 + 0x24) == 0x319c2973) ||
         (*(int *)((long)param_1 + 0x24) == 0x2df20da3)) {
        iVar1 = sqlite3VdbeReset(param_1);
      }
      else {
        iVar1 = 0;
      }
      sqlite3VdbeDelete(param_1);
      if ((iVar1 == 0) && (*(char *)(lVar3 + 99) == '\0')) {
        uVar2 = 0;
      }
      else {
        uVar2 = apiHandleError(lVar3,iVar1);
      }
      sqlite3LeaveMutexAndCloseZombie(lVar3);
    }
  }
  return uVar2;
}

