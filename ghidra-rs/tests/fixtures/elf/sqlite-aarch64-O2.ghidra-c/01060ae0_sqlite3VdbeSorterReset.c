
void sqlite3VdbeSorterReset(long param_1,long param_2)

{
  byte bVar1;
  long lVar2;
  int iVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  long *plVar6;
  ulong uVar7;
  undefined8 *puVar8;
  long lVar9;
  
  vdbeMergeEngineFree(*(undefined8 *)(param_2 + 0x18));
  *(undefined8 *)(param_2 + 0x18) = 0;
  if (*(char *)(param_2 + 0x5b) != '\0') {
    uVar7 = 0;
    do {
      puVar8 = (undefined8 *)(param_2 + 0x60 + uVar7 * 0x68);
      puVar5 = (undefined8 *)puVar8[3];
      if (puVar5 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_01060bc0:
          if (sqlite3Config != 0) {
            iVar3 = (*DAT_01118580)(puVar5);
            sqlite3Stat = sqlite3Stat - iVar3;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar5);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_01060bc0;
          if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01060bc0;
            uVar4 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar5;
            *puVar5 = uVar4;
          }
          else {
            uVar4 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar5;
            *puVar5 = uVar4;
          }
        }
        else {
          measureAllocationSize(param_1,puVar5);
        }
      }
      lVar2 = puVar8[4];
      while (lVar2 != 0) {
        lVar9 = *(long *)(lVar2 + 8);
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(lVar2);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar2);
        lVar2 = lVar9;
      }
      plVar6 = (long *)puVar8[9];
      if (plVar6 != (long *)0x0) {
        if (*plVar6 != 0) {
          (**(code **)(*plVar6 + 8))(plVar6);
          *plVar6 = 0;
        }
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(plVar6);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(plVar6);
      }
      plVar6 = (long *)puVar8[0xb];
      if (plVar6 != (long *)0x0) {
        if (*plVar6 != 0) {
          (**(code **)(*plVar6 + 8))(plVar6);
          *plVar6 = 0;
        }
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(plVar6);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(plVar6);
      }
      bVar1 = *(byte *)(param_2 + 0x5b);
      uVar7 = uVar7 + 1;
      puVar8[0xc] = 0;
      puVar8[1] = 0;
      *puVar8 = 0;
      puVar8[3] = 0;
      puVar8[2] = 0;
      puVar8[5] = 0;
      puVar8[4] = 0;
      puVar8[7] = 0;
      puVar8[6] = 0;
      puVar8[9] = 0;
      puVar8[8] = 0;
      puVar8[0xb] = 0;
      puVar8[10] = 0;
      puVar8[2] = param_2;
    } while (uVar7 < bVar1);
  }
  if (*(long *)(param_2 + 0x40) == 0) {
    lVar2 = *(long *)(param_2 + 0x38);
    while (lVar2 != 0) {
      lVar9 = *(long *)(lVar2 + 8);
      if (sqlite3Config != 0) {
        iVar3 = (*DAT_01118580)(lVar2);
        sqlite3Stat = sqlite3Stat - iVar3;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar2);
      lVar2 = lVar9;
    }
  }
  puVar5 = *(undefined8 **)(param_2 + 0x30);
  *(undefined8 *)(param_2 + 0x38) = 0;
  *(undefined4 *)(param_2 + 0x48) = 0;
  *(undefined1 *)(param_2 + 0x58) = 0;
  *(undefined4 *)(param_2 + 0x50) = 0;
  *(undefined4 *)(param_2 + 8) = 0;
  if (puVar5 == (undefined8 *)0x0) goto LAB_01060e28;
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar5);
      goto LAB_01060e28;
    }
    if (puVar5 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= puVar5) {
        uVar4 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar5;
        *puVar5 = uVar4;
        goto LAB_01060e28;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar5) {
        uVar4 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar5;
        *puVar5 = uVar4;
        goto LAB_01060e28;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar3 = (*DAT_01118580)(puVar5);
    sqlite3Stat = sqlite3Stat - iVar3;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar5);
LAB_01060e28:
  *(undefined8 *)(param_2 + 0x30) = 0;
  return;
}

