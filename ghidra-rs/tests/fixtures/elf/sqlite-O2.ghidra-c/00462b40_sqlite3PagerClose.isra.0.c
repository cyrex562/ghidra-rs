
void sqlite3PagerClose_isra_0(long param_1,long param_2)

{
  undefined8 uVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  uint uVar5;
  int iVar6;
  undefined8 uVar7;
  
  uVar1 = *(undefined8 *)(param_1 + 0x110);
  if (sqlite3Hooks != (code *)0x0) {
    (*sqlite3Hooks)();
  }
  lVar3 = *(long *)(param_1 + 0xa8);
  while (lVar3 != 0) {
    lVar2 = *(long *)(lVar3 + 0x20);
    sqlite3_free(lVar3);
    lVar3 = lVar2;
  }
  *(undefined1 *)(param_1 + 8) = 0;
  if (((param_2 == 0) || ((*(byte *)(param_2 + 0x31) & 8) != 0)) ||
     (iVar6 = databaseIsUnmoved(param_1), iVar6 != 0)) {
    uVar7 = 0;
  }
  else {
    uVar7 = uVar1;
  }
  sqlite3WalClose(*(undefined8 *)(param_1 + 0x120),param_2,*(undefined1 *)(param_1 + 0xf),
                  *(undefined4 *)(param_1 + 0xc0),uVar7);
  lVar3 = *(long *)(param_1 + 0x70);
  *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
  *(undefined8 *)(param_1 + 0x120) = 0;
  for (; lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x40)) {
    *(undefined4 *)(lVar3 + 0x18) = 1;
  }
  sqlite3PcacheTruncate(*(undefined8 *)(param_1 + 0x118),0);
  if (*(char *)(param_1 + 0x13) == '\0') {
    if ((**(long **)(param_1 + 0x50) != 0) &&
       ((uVar5 = pagerSyncHotJournal(param_1), (char)uVar5 == '\r' || ((uVar5 & 0xff) == 10)))) {
      *(uint *)(param_1 + 0x30) = uVar5;
      *(undefined1 *)(param_1 + 0x15) = 6;
      *(code **)(param_1 + 0x108) = getPageError;
    }
    pagerUnlockAndRollback(param_1);
  }
  else {
    pager_unlock(param_1);
  }
  if (DAT_004db888 != (code *)0x0) {
    (*DAT_004db888)();
  }
  plVar4 = *(long **)(param_1 + 0x50);
  if (*plVar4 != 0) {
    (**(code **)(*plVar4 + 8))(plVar4);
    *plVar4 = 0;
  }
  plVar4 = *(long **)(param_1 + 0x48);
  if (*plVar4 != 0) {
    (**(code **)(*plVar4 + 8))(plVar4);
    *plVar4 = 0;
  }
  pcache1Free(uVar1);
  (*DAT_004d9260)(*(undefined8 *)(*(long *)(param_1 + 0x118) + 0x40));
  sqlite3_free(param_1);
  return;
}

