
void sqlite3VdbeFreeCursor(long *param_1,char *param_2)

{
  char cVar1;
  int iVar2;
  code *UNRECOVERED_JUMPTABLE;
  long *plVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  
  if (param_2 == (char *)0x0) {
    return;
  }
  cVar1 = *param_2;
  if (cVar1 == '\0') {
    lVar7 = *(long *)(param_2 + 0x30);
    puVar6 = *(undefined8 **)(lVar7 + 8);
    if (puVar6 == (undefined8 *)0x0) {
      return;
    }
    lVar9 = *(long *)(lVar7 + 0x20);
    lVar8 = *(long *)(lVar9 + 0x10);
    *(undefined8 *)(puVar6[1] + 8) = *puVar6;
    if (lVar8 == lVar7) {
      *(undefined8 *)(lVar9 + 0x10) = *(undefined8 *)(lVar7 + 0x28);
    }
    else {
      do {
        lVar4 = *(long *)(lVar8 + 0x28);
        if (lVar4 == lVar7) {
          *(undefined8 *)(lVar8 + 0x28) = *(undefined8 *)(lVar7 + 0x28);
          break;
        }
        lVar8 = lVar4;
      } while (lVar4 != 0);
    }
    btreeReleaseAllCursorPages(lVar7);
    if ((*(char *)(lVar9 + 0x24) == '\0') && (*(long *)(lVar9 + 0x18) != 0)) {
      *(undefined8 *)(lVar9 + 0x18) = 0;
      releasePageOne();
    }
    lVar8 = *(long *)(lVar7 + 0x10);
    if (lVar8 != 0) {
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(lVar8);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar8);
    }
    lVar8 = *(long *)(lVar7 + 0x18);
    if (lVar8 != 0) {
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(lVar8);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar8);
    }
    if (((*(byte *)(lVar9 + 0x20) >> 2 & 1) != 0) && (*(long *)(lVar9 + 0x10) == 0)) {
      sqlite3BtreeClose(puVar6);
    }
    *(undefined8 *)(lVar7 + 8) = 0;
    return;
  }
  if (cVar1 == '\x02') {
    plVar3 = (long *)**(long **)(param_2 + 0x30);
    UNRECOVERED_JUMPTABLE = *(code **)(*plVar3 + 0x38);
    *(int *)(plVar3 + 1) = (int)plVar3[1] + -1;
                    /* WARNING: Could not recover jumptable at 0x01060900. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*UNRECOVERED_JUMPTABLE)();
    return;
  }
  if (cVar1 != '\x01') {
    return;
  }
  puVar6 = *(undefined8 **)(param_2 + 0x30);
  if (puVar6 == (undefined8 *)0x0) {
    return;
  }
  lVar7 = *param_1;
  sqlite3VdbeSorterReset(lVar7,puVar6);
  lVar8 = puVar6[8];
  if (lVar8 != 0) {
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(lVar8);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar8);
  }
  if (lVar7 != 0) {
    if (*(long *)(lVar7 + 0x2f8) != 0) {
      measureAllocationSize(lVar7,puVar6);
      goto LAB_01060aa8;
    }
    if (puVar6 < *(undefined8 **)(lVar7 + 0x1e8)) {
      if (*(undefined8 **)(lVar7 + 0x1d8) <= puVar6) {
        uVar5 = *(undefined8 *)(lVar7 + 0x1d0);
        *(undefined8 **)(lVar7 + 0x1d0) = puVar6;
LAB_01060ad4:
        *puVar6 = uVar5;
        param_2[0x30] = '\0';
        param_2[0x31] = '\0';
        param_2[0x32] = '\0';
        param_2[0x33] = '\0';
        param_2[0x34] = '\0';
        param_2[0x35] = '\0';
        param_2[0x36] = '\0';
        param_2[0x37] = '\0';
        return;
      }
      if (*(undefined8 **)(lVar7 + 0x1e0) <= puVar6) {
        uVar5 = *(undefined8 *)(lVar7 + 0x1c0);
        *(undefined8 **)(lVar7 + 0x1c0) = puVar6;
        goto LAB_01060ad4;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(puVar6);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar6);
LAB_01060aa8:
  param_2[0x30] = '\0';
  param_2[0x31] = '\0';
  param_2[0x32] = '\0';
  param_2[0x33] = '\0';
  param_2[0x34] = '\0';
  param_2[0x35] = '\0';
  param_2[0x36] = '\0';
  param_2[0x37] = '\0';
  return;
}

