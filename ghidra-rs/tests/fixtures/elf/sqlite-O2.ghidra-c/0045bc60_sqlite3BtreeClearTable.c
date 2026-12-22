
void sqlite3BtreeClearTable(undefined8 *param_1,ulong param_2,undefined8 param_3)

{
  long lVar1;
  undefined1 *puVar2;
  int iVar3;
  long lVar4;
  
  lVar1 = param_1[1];
  lVar4 = *(long *)(lVar1 + 0x10);
  *(undefined8 *)(lVar1 + 8) = *param_1;
  if (lVar4 != 0) {
    if ((int)param_2 == 0) {
LAB_0045bcb8:
      iVar3 = saveCursorsOnList(lVar4,param_2,0);
      param_2 = param_2 & 0xffffffff;
      if (iVar3 != 0) {
        return;
      }
    }
    else {
      do {
        if ((int)param_2 == *(int *)(lVar4 + 0x50)) goto LAB_0045bcb8;
        lVar4 = *(long *)(lVar4 + 0x28);
      } while (lVar4 != 0);
    }
  }
  if (*(char *)((long)param_1 + 0x13) != '\0') {
    *(undefined1 *)((long)param_1 + 0x13) = 0;
    for (puVar2 = *(undefined1 **)(param_1[1] + 0x10); puVar2 != (undefined1 *)0x0;
        puVar2 = *(undefined1 **)(puVar2 + 0x28)) {
      if (((puVar2[1] & 0x10) != 0) &&
         (*(undefined1 *)((long)param_1 + 0x13) = 1, (int)param_2 == *(int *)(puVar2 + 0x50))) {
        *puVar2 = 1;
      }
    }
  }
  clearDatabasePage(lVar1,param_2,0,param_3);
  return;
}

