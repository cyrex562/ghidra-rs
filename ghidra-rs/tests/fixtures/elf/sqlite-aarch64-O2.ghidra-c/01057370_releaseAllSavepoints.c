
void releaseAllSavepoints(long param_1)

{
  int iVar1;
  undefined *puVar2;
  long lVar3;
  undefined8 *puVar4;
  long lVar5;
  
  if (0 < *(int *)(param_1 + 0x80)) {
    lVar3 = 0;
    lVar5 = 0x10;
    do {
      sqlite3BitvecDestroy(*(undefined8 *)(*(long *)(param_1 + 0x78) + lVar5));
      lVar3 = lVar3 + 1;
      lVar5 = lVar5 + 0x38;
    } while (lVar3 < *(int *)(param_1 + 0x80));
  }
  puVar4 = *(undefined8 **)(param_1 + 0x58);
  puVar2 = (undefined *)*puVar4;
  if (*(char *)(param_1 + 8) == '\0') {
    if (puVar2 == (undefined *)0x0) goto LAB_010573f4;
  }
  else {
    if (puVar2 != &MemJournalMethods) goto LAB_010573f4;
    puVar2 = &MemJournalMethods;
  }
  (**(code **)(puVar2 + 8))(puVar4);
  *puVar4 = 0;
LAB_010573f4:
  lVar3 = *(long *)(param_1 + 0x78);
  if (lVar3 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar3);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar3);
  }
  *(undefined8 *)(param_1 + 0x78) = 0;
  *(undefined4 *)(param_1 + 0x80) = 0;
  *(undefined4 *)(param_1 + 0x3c) = 0;
  return;
}

