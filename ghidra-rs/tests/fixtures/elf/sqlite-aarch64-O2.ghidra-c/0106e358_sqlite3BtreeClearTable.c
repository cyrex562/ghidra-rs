
void sqlite3BtreeClearTable(undefined8 *param_1,ulong param_2,undefined8 param_3)

{
  long lVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  undefined1 *puVar5;
  
  lVar1 = param_1[1];
  lVar3 = *(long *)(lVar1 + 0x10);
  *(undefined8 *)(lVar1 + 8) = *param_1;
  if (lVar3 != 0) {
    lVar4 = lVar3;
    do {
      if ((int)param_2 == 0) {
LAB_0106e3a4:
        iVar2 = saveCursorsOnList(lVar3,param_2,0);
        param_2 = param_2 & 0xffffffff;
        if (iVar2 != 0) {
          return;
        }
        break;
      }
      if (*(int *)(lVar4 + 0x50) == (int)param_2) {
        lVar3 = lVar4;
        goto LAB_0106e3a4;
      }
      lVar4 = *(long *)(lVar4 + 0x28);
    } while (lVar4 != 0);
  }
  if (*(char *)((long)param_1 + 0x13) != '\0') {
    *(undefined1 *)((long)param_1 + 0x13) = 0;
    for (puVar5 = *(undefined1 **)(param_1[1] + 0x10); puVar5 != (undefined1 *)0x0;
        puVar5 = *(undefined1 **)(puVar5 + 0x28)) {
      if ((((byte)puVar5[1] >> 4 & 1) != 0) &&
         (iVar2 = *(int *)(puVar5 + 0x50), *(undefined1 *)((long)param_1 + 0x13) = 1,
         iVar2 == (int)param_2)) {
        *puVar5 = 1;
      }
    }
  }
  clearDatabasePage(lVar1,param_2,0,param_3);
  return;
}

