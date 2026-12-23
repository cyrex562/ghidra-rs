
void sqlite3SchemaClear(long param_1)

{
  long *plVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  long *plVar5;
  long *plVar6;
  long lVar7;
  
  plVar5 = *(long **)(param_1 + 0x40);
  lVar4 = *(long *)(param_1 + 0x48);
  plVar6 = *(long **)(param_1 + 0x28);
  lVar7 = *(long *)(param_1 + 0x30);
  plVar1 = *(long **)(param_1 + 0x10);
  lVar2 = *(long *)(param_1 + 0x18);
  *(undefined8 *)(param_1 + 0x38) = 0;
  *(undefined8 *)(param_1 + 0x40) = 0;
  *(undefined8 *)(param_1 + 0x48) = 0;
  *(undefined8 *)(param_1 + 0x28) = 0;
  if (lVar7 != 0) {
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(lVar7);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar7);
  }
  *(undefined8 *)(param_1 + 0x30) = 0;
  *(undefined4 *)(param_1 + 0x20) = 0;
  while (plVar6 != (long *)0x0) {
    lVar7 = *plVar6;
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(plVar6);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar6);
    plVar6 = (long *)lVar7;
  }
  *(undefined4 *)(param_1 + 0x24) = 0;
  if (plVar5 != (long *)0x0) {
    plVar6 = plVar5;
    do {
      sqlite3DeleteTrigger(0,plVar6[2]);
      plVar6 = (long *)*plVar6;
    } while (plVar6 != (long *)0x0);
  }
  if (lVar4 != 0) {
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(lVar4);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar4);
  }
  while (plVar5 != (long *)0x0) {
    lVar4 = *plVar5;
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(plVar5);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar5);
    plVar5 = (long *)lVar4;
  }
  *(undefined8 *)(param_1 + 8) = 0;
  *(undefined8 *)(param_1 + 0x10) = 0;
  *(undefined8 *)(param_1 + 0x18) = 0;
  if (plVar1 != (long *)0x0) {
    plVar5 = plVar1;
    do {
      lVar4 = plVar5[2];
      if ((lVar4 != 0) &&
         (iVar3 = *(int *)(lVar4 + 0x2c) + -1, *(int *)(lVar4 + 0x2c) = iVar3, iVar3 == 0)) {
        deleteTable(0);
      }
      plVar5 = (long *)*plVar5;
    } while (plVar5 != (long *)0x0);
  }
  if (lVar2 != 0) {
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(lVar2);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar2);
  }
  while (plVar1 != (long *)0x0) {
    lVar4 = *plVar1;
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(plVar1);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar1);
    plVar1 = (long *)lVar4;
  }
  plVar5 = *(long **)(param_1 + 0x58);
  lVar4 = *(long *)(param_1 + 0x60);
  *(undefined8 *)(param_1 + 0x58) = 0;
  if (lVar4 != 0) {
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(lVar4);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar4);
  }
  *(undefined8 *)(param_1 + 0x60) = 0;
  *(undefined4 *)(param_1 + 0x50) = 0;
  while (plVar5 != (long *)0x0) {
    lVar4 = *plVar5;
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(plVar5);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar5);
    plVar5 = (long *)lVar4;
  }
  *(undefined4 *)(param_1 + 0x54) = 0;
  *(undefined8 *)(param_1 + 0x68) = 0;
  if ((*(ushort *)(param_1 + 0x72) & 1) != 0) {
    *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + 1;
  }
  *(ushort *)(param_1 + 0x72) = *(ushort *)(param_1 + 0x72) & 0xfff6;
  return;
}

