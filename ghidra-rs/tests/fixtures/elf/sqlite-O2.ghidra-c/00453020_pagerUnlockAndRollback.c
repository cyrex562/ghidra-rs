
void pagerUnlockAndRollback(long param_1)

{
  char cVar1;
  
  cVar1 = *(char *)(param_1 + 0x15);
  if ((cVar1 == '\x06') || (cVar1 == '\0')) {
    pager_unlock();
    return;
  }
  if (cVar1 == '\x01') {
    if (*(char *)(param_1 + 8) == '\0') {
      pager_end_transaction(param_1,0,0);
    }
  }
  else {
    if (sqlite3Hooks != (code *)0x0) {
      (*sqlite3Hooks)();
    }
    sqlite3PagerRollback();
    if (DAT_004db888 != (code *)0x0) {
      (*DAT_004db888)(param_1);
    }
  }
  pager_unlock(param_1);
  return;
}

