
void sqlite3VdbeSorterReset(undefined8 param_1,long param_2)

{
  int *piVar1;
  long *plVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  int iVar8;
  byte bVar9;
  
  bVar9 = 0;
  piVar1 = *(int **)(param_2 + 0x18);
  if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
    lVar4 = 0;
    do {
      lVar5 = lVar4 + 1;
      vdbePmaReaderClear(lVar4 * 0x50 + *(long *)(piVar1 + 6));
      lVar4 = lVar5;
    } while ((int)lVar5 < *piVar1);
  }
  sqlite3_free(piVar1);
  *(undefined8 *)(param_2 + 0x18) = 0;
  if (*(char *)(param_2 + 0x5b) != '\0') {
    iVar8 = 0;
    puVar6 = (undefined8 *)(param_2 + 0x60);
    do {
      if (puVar6[3] != 0) {
        sqlite3DbFreeNN(param_1);
      }
      lVar4 = puVar6[4];
      while (lVar4 != 0) {
        lVar5 = *(long *)(lVar4 + 8);
        sqlite3_free(lVar4);
        lVar4 = lVar5;
      }
      plVar2 = (long *)puVar6[9];
      if (plVar2 != (long *)0x0) {
        if (*plVar2 != 0) {
          (**(code **)(*plVar2 + 8))(plVar2);
          *plVar2 = 0;
        }
        sqlite3_free(plVar2);
      }
      plVar2 = (long *)puVar6[0xb];
      if (plVar2 != (long *)0x0) {
        if (*plVar2 != 0) {
          (**(code **)(*plVar2 + 8))(plVar2);
          *plVar2 = 0;
        }
        sqlite3_free(plVar2);
      }
      iVar8 = iVar8 + 1;
      *puVar6 = 0;
      puVar6[0xc] = 0;
      puVar7 = (undefined8 *)((ulong)(puVar6 + 1) & 0xfffffffffffffff8);
      for (uVar3 = (ulong)(((int)puVar6 -
                           (int)(undefined8 *)((ulong)(puVar6 + 1) & 0xfffffffffffffff8)) + 0x68U >>
                          3); uVar3 != 0; uVar3 = uVar3 - 1) {
        *puVar7 = 0;
        puVar7 = puVar7 + (ulong)bVar9 * -2 + 1;
      }
      puVar6[2] = param_2;
      puVar6 = puVar6 + 0xd;
    } while (iVar8 < (int)(uint)*(byte *)(param_2 + 0x5b));
  }
  if (*(long *)(param_2 + 0x40) == 0) {
    lVar4 = *(long *)(param_2 + 0x38);
    while (lVar4 != 0) {
      lVar5 = *(long *)(lVar4 + 8);
      sqlite3_free(lVar4);
      lVar4 = lVar5;
    }
  }
  *(undefined1 *)(param_2 + 0x58) = 0;
  *(undefined8 *)(param_2 + 0x38) = 0;
  *(undefined4 *)(param_2 + 0x48) = 0;
  *(undefined4 *)(param_2 + 0x50) = 0;
  *(undefined4 *)(param_2 + 8) = 0;
  if (*(long *)(param_2 + 0x30) != 0) {
    sqlite3DbFreeNN(param_1);
  }
  *(undefined8 *)(param_2 + 0x30) = 0;
  return;
}

