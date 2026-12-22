
void sqlite3SchemaClear(long param_1)

{
  int *piVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  long *plVar6;
  long *plVar7;
  long *plVar8;
  
  *(undefined8 *)(param_1 + 0x38) = 0;
  puVar2 = *(undefined8 **)(param_1 + 0x28);
  plVar7 = *(long **)(param_1 + 0x40);
  uVar3 = *(undefined8 *)(param_1 + 0x48);
  *(undefined8 *)(param_1 + 0x28) = 0;
  plVar6 = *(long **)(param_1 + 0x10);
  uVar4 = *(undefined8 *)(param_1 + 0x18);
  *(undefined1 (*) [16])(param_1 + 0x40) = (undefined1  [16])0x0;
  sqlite3_free(*(undefined8 *)(param_1 + 0x30));
  *(undefined8 *)(param_1 + 0x30) = 0;
  *(undefined4 *)(param_1 + 0x20) = 0;
  while (puVar2 != (undefined8 *)0x0) {
    puVar5 = (undefined8 *)*puVar2;
    sqlite3_free(puVar2);
    puVar2 = puVar5;
  }
  *(undefined4 *)(param_1 + 0x24) = 0;
  if (plVar7 == (long *)0x0) {
    sqlite3_free(uVar3);
  }
  else {
    plVar8 = plVar7;
    do {
      if ((plVar8[2] != 0) && (*(char *)(plVar8[2] + 0x12) == '\0')) {
        sqlite3DeleteTrigger_part_0(0);
      }
      plVar8 = (long *)*plVar8;
    } while (plVar8 != (long *)0x0);
    sqlite3_free(uVar3);
    do {
      plVar8 = (long *)*plVar7;
      sqlite3_free(plVar7);
      plVar7 = plVar8;
    } while (plVar8 != (long *)0x0);
  }
  *(undefined8 *)(param_1 + 8) = 0;
  *(undefined1 (*) [16])(param_1 + 0x10) = (undefined1  [16])0x0;
  if (plVar6 == (long *)0x0) {
    sqlite3_free(uVar4);
  }
  else {
    plVar7 = plVar6;
    do {
      if (plVar7[2] != 0) {
        piVar1 = (int *)(plVar7[2] + 0x2c);
        *piVar1 = *piVar1 + -1;
        if (*piVar1 == 0) {
          deleteTable(0);
        }
      }
      plVar7 = (long *)*plVar7;
    } while (plVar7 != (long *)0x0);
    sqlite3_free(uVar4);
    do {
      plVar7 = (long *)*plVar6;
      sqlite3_free(plVar6);
      plVar6 = plVar7;
    } while (plVar7 != (long *)0x0);
  }
  puVar2 = *(undefined8 **)(param_1 + 0x58);
  *(undefined8 *)(param_1 + 0x58) = 0;
  sqlite3_free(*(undefined8 *)(param_1 + 0x60));
  *(undefined8 *)(param_1 + 0x60) = 0;
  *(undefined4 *)(param_1 + 0x50) = 0;
  while (puVar2 != (undefined8 *)0x0) {
    puVar5 = (undefined8 *)*puVar2;
    sqlite3_free(puVar2);
    puVar2 = puVar5;
  }
  *(undefined4 *)(param_1 + 0x54) = 0;
  *(undefined8 *)(param_1 + 0x68) = 0;
  if ((*(ushort *)(param_1 + 0x72) & 1) != 0) {
    *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + 1;
  }
  *(ushort *)(param_1 + 0x72) = *(ushort *)(param_1 + 0x72) & 0xfff6;
  return;
}

