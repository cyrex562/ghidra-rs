
void releasePageOne(long param_1)

{
  char cVar1;
  long lVar2;
  
  lVar2 = *(long *)(*(long *)(param_1 + 0x70) + 0x28);
  sqlite3PcacheRelease();
  if (*(int *)(*(long *)(lVar2 + 0x118) + 0x18) != 0) {
    return;
  }
  cVar1 = *(char *)(lVar2 + 0x15);
  if (cVar1 != '\0') {
    if (cVar1 == '\x01') {
      if (*(char *)(lVar2 + 8) == '\0') {
        pager_end_transaction(lVar2,0,0);
      }
    }
    else if (cVar1 != '\x06') {
      if (sqlite3Hooks_0 != (code *)0x0) {
        (*sqlite3Hooks_0)();
      }
      sqlite3PagerRollback(lVar2);
      if (sqlite3Hooks_1 != (code *)0x0) {
        (*sqlite3Hooks_1)();
      }
    }
  }
  pager_unlock(lVar2);
  return;
}

