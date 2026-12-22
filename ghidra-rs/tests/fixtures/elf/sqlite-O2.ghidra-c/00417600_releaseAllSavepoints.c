
void releaseAllSavepoints(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  long *plVar3;
  undefined1 *puVar4;
  undefined8 *puVar5;
  long lVar6;
  
  lVar6 = 0;
  if (0 < *(int *)(param_1 + 0x80)) {
    do {
      lVar1 = *(long *)(lVar6 * 0x38 + *(long *)(param_1 + 0x78) + 0x10);
      if (lVar1 != 0) {
        if (*(int *)(lVar1 + 8) != 0) {
          puVar5 = (undefined8 *)(lVar1 + 0x10);
          do {
            uVar2 = *puVar5;
            puVar5 = puVar5 + 1;
            sqlite3BitvecDestroy(uVar2);
          } while ((undefined8 *)(lVar1 + 0x200) != puVar5);
        }
        sqlite3_free(lVar1);
      }
      lVar6 = lVar6 + 1;
    } while ((int)lVar6 < *(int *)(param_1 + 0x80));
  }
  plVar3 = *(long **)(param_1 + 0x58);
  puVar4 = (undefined1 *)*plVar3;
  if (*(char *)(param_1 + 8) == '\0') {
    if (puVar4 == (undefined1 *)0x0) goto LAB_00417696;
  }
  else if (puVar4 != MemJournalMethods) goto LAB_00417696;
  (**(code **)(puVar4 + 8))(plVar3);
  *plVar3 = 0;
LAB_00417696:
  sqlite3_free(*(undefined8 *)(param_1 + 0x78));
  *(undefined8 *)(param_1 + 0x78) = 0;
  *(undefined4 *)(param_1 + 0x80) = 0;
  *(undefined4 *)(param_1 + 0x3c) = 0;
  return;
}

