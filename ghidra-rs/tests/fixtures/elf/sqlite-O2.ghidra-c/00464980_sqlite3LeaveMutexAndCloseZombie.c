
void sqlite3LeaveMutexAndCloseZombie(long param_1)

{
  int *piVar1;
  undefined8 *puVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  undefined8 *puVar6;
  long *plVar7;
  
  if ((*(char *)(param_1 + 0x6d) != -0x59) || (*(long *)(param_1 + 8) != 0)) {
    return;
  }
  if (0 < *(int *)(param_1 + 0x28)) {
    lVar3 = *(long *)(param_1 + 0x20);
    lVar4 = (long)*(int *)(param_1 + 0x28) * 0x20 + lVar3;
    do {
      if ((*(long *)(lVar3 + 8) != 0) && (*(int *)(*(long *)(lVar3 + 8) + 0x18) != 0)) {
        return;
      }
      lVar3 = lVar3 + 0x20;
    } while (lVar3 != lVar4);
  }
  sqlite3RollbackAll(param_1,0);
  lVar4 = *(long *)(param_1 + 0x2d0);
  while (lVar4 != 0) {
    *(undefined8 *)(param_1 + 0x2d0) = *(undefined8 *)(lVar4 + 0x18);
    sqlite3DbFreeNN(param_1);
    lVar4 = *(long *)(param_1 + 0x2d0);
  }
  *(undefined1 *)(param_1 + 0x69) = 0;
  *(undefined8 *)(param_1 + 0x2e0) = 0;
  if (*(int *)(param_1 + 0x28) < 1) {
    lVar4 = *(long *)(param_1 + 0x20);
  }
  else {
    lVar4 = *(long *)(param_1 + 0x20);
    lVar3 = 0;
    do {
      lVar5 = lVar3 * 0x20 + lVar4;
      if (*(long *)(lVar5 + 8) != 0) {
        sqlite3BtreeClose_isra_0();
        *(undefined8 *)(lVar5 + 8) = 0;
        if (lVar3 != 1) {
          *(undefined8 *)(lVar5 + 0x18) = 0;
        }
        lVar4 = *(long *)(param_1 + 0x20);
      }
      lVar3 = lVar3 + 1;
    } while ((int)lVar3 < *(int *)(param_1 + 0x28));
  }
  if (*(long *)(lVar4 + 0x38) != 0) {
    sqlite3SchemaClear();
  }
  lVar4 = *(long *)(param_1 + 0x240);
  if (lVar4 != 0) {
    lVar3 = *(long *)(param_1 + 8);
    *(undefined8 *)(param_1 + 0x240) = 0;
    for (; lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x10)) {
      *(byte *)(lVar3 + 0xce) = *(byte *)(lVar3 + 0xce) & 0xfc | 1;
    }
    do {
      lVar3 = *(long *)(lVar4 + 0x28);
      sqlite3VtabUnlock(lVar4);
      lVar4 = lVar3;
    } while (lVar3 != 0);
  }
  sqlite3CollapseDatabaseArray(param_1);
  plVar7 = *(long **)(param_1 + 0x250);
  if (plVar7 == (long *)0x0) {
    sqlite3_free(*(undefined8 *)(param_1 + 600));
    *(undefined8 *)(param_1 + 600) = 0;
    *(undefined4 *)(param_1 + 0x248) = 0;
  }
  else {
    do {
      lVar4 = plVar7[2];
      while( true ) {
        piVar1 = *(int **)(lVar4 + 0x40);
        if ((piVar1 != (int *)0x0) && (*piVar1 = *piVar1 + -1, *piVar1 == 0)) {
          (**(code **)(piVar1 + 2))(*(undefined8 *)(piVar1 + 4));
          sqlite3DbFreeNN(param_1,piVar1);
        }
        lVar3 = *(long *)(lVar4 + 0x10);
        sqlite3DbFreeNN(param_1,lVar4);
        if (lVar3 == 0) break;
        lVar4 = lVar3;
      }
      plVar7 = (long *)*plVar7;
    } while (plVar7 != (long *)0x0);
    puVar6 = *(undefined8 **)(param_1 + 0x250);
    *(undefined8 *)(param_1 + 0x250) = 0;
    sqlite3_free(*(undefined8 *)(param_1 + 600));
    *(undefined8 *)(param_1 + 600) = 0;
    *(undefined4 *)(param_1 + 0x248) = 0;
    while (puVar6 != (undefined8 *)0x0) {
      puVar2 = (undefined8 *)*puVar6;
      sqlite3_free(puVar6);
      puVar6 = puVar2;
    }
  }
  plVar7 = *(long **)(param_1 + 0x268);
  *(undefined4 *)(param_1 + 0x24c) = 0;
  if (plVar7 == (long *)0x0) {
    sqlite3_free(*(undefined8 *)(param_1 + 0x270));
    *(undefined8 *)(param_1 + 0x270) = 0;
    *(undefined4 *)(param_1 + 0x260) = 0;
  }
  else {
    do {
      lVar4 = plVar7[2];
      puVar6 = (undefined8 *)(lVar4 + 0x10);
      do {
        if ((code *)puVar6[2] != (code *)0x0) {
          (*(code *)puVar6[2])(*puVar6);
        }
        puVar6 = puVar6 + 5;
      } while (puVar6 != (undefined8 *)(lVar4 + 0x88));
      if (lVar4 != 0) {
        sqlite3DbFreeNN(param_1,lVar4);
      }
      plVar7 = (long *)*plVar7;
    } while (plVar7 != (long *)0x0);
    puVar6 = *(undefined8 **)(param_1 + 0x268);
    *(undefined8 *)(param_1 + 0x268) = 0;
    sqlite3_free(*(undefined8 *)(param_1 + 0x270));
    *(undefined8 *)(param_1 + 0x270) = 0;
    *(undefined4 *)(param_1 + 0x260) = 0;
    while (puVar6 != (undefined8 *)0x0) {
      puVar2 = (undefined8 *)*puVar6;
      sqlite3_free(puVar6);
      puVar6 = puVar2;
    }
  }
  plVar7 = *(long **)(param_1 + 0x220);
  *(undefined4 *)(param_1 + 0x264) = 0;
  if (plVar7 == (long *)0x0) {
    sqlite3_free(*(undefined8 *)(param_1 + 0x228));
    *(undefined8 *)(param_1 + 0x228) = 0;
    *(undefined4 *)(param_1 + 0x218) = 0;
  }
  else {
    do {
      lVar4 = plVar7[2];
      lVar3 = *(long *)(lVar4 + 0x28);
      if (lVar3 != 0) {
        *(uint *)(lVar3 + 0x30) = *(uint *)(lVar3 + 0x30) | 0x4000;
        if (*(long *)(param_1 + 0x2f8) == 0) {
          piVar1 = (int *)(lVar3 + 0x2c);
          *piVar1 = *piVar1 + -1;
          if (*piVar1 == 0) goto LAB_00464c80;
        }
        else {
LAB_00464c80:
          deleteTable(param_1);
        }
        *(undefined8 *)(lVar4 + 0x28) = 0;
      }
      piVar1 = (int *)(lVar4 + 0x10);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 == 0) {
        if (*(code **)(lVar4 + 0x20) != (code *)0x0) {
          (**(code **)(lVar4 + 0x20))(*(undefined8 *)(lVar4 + 0x18));
        }
        sqlite3DbFreeNN(param_1,lVar4);
      }
      plVar7 = (long *)*plVar7;
    } while (plVar7 != (long *)0x0);
    puVar6 = *(undefined8 **)(param_1 + 0x220);
    *(undefined8 *)(param_1 + 0x220) = 0;
    sqlite3_free(*(undefined8 *)(param_1 + 0x228));
    *(undefined8 *)(param_1 + 0x228) = 0;
    *(undefined4 *)(param_1 + 0x218) = 0;
    while (puVar6 != (undefined8 *)0x0) {
      puVar2 = (undefined8 *)*puVar6;
      sqlite3_free(puVar6);
      puVar6 = puVar2;
    }
  }
  *(undefined4 *)(param_1 + 0x21c) = 0;
  *(undefined4 *)(param_1 + 0x50) = 0;
  if (*(long *)(param_1 + 0x188) != 0) {
    sqlite3ErrorFinish(param_1,0);
    lVar4 = *(long *)(param_1 + 0x188);
    if (lVar4 != 0) {
      if (((*(byte *)(lVar4 + 9) & 0x24) != 0) || (*(int *)(lVar4 + 0x20) != 0)) {
        vdbeMemClear(lVar4);
      }
      sqlite3DbFreeNN(*(undefined8 *)(lVar4 + 0x28),lVar4);
    }
  }
  *(undefined1 *)(param_1 + 0x6d) = 0xd5;
  if (*(long *)(*(long *)(param_1 + 0x20) + 0x38) != 0) {
    sqlite3DbFreeNN(param_1);
  }
  if (*(code **)(param_1 + 0x148) != (code *)0x0) {
    (**(code **)(param_1 + 0x148))(*(undefined8 *)(param_1 + 0x140));
  }
  *(undefined1 *)(param_1 + 0x6d) = 0xce;
  if (*(char *)(param_1 + 0x1a0) != '\0') {
    sqlite3_free(*(undefined8 *)(param_1 + 0x1e0));
  }
  sqlite3_free(param_1);
  return;
}

