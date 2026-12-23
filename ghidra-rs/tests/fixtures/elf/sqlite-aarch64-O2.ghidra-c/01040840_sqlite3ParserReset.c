
void sqlite3ParserReset(long *param_1)

{
  int iVar1;
  undefined2 uVar2;
  long lVar3;
  undefined8 uVar4;
  code *pcVar5;
  long lVar6;
  long *plVar7;
  undefined8 *puVar8;
  
  lVar6 = *param_1;
  plVar7 = (long *)param_1[0x30];
  while (plVar7 != (long *)0x0) {
    lVar3 = plVar7[1];
    pcVar5 = (code *)plVar7[2];
    param_1[0x30] = *plVar7;
    (*pcVar5)(lVar6,lVar3);
    if (lVar6 == 0) {
LAB_010408d8:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(plVar7);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(plVar7);
    }
    else if (*(long *)(lVar6 + 0x2f8) == 0) {
      if (*(long **)(lVar6 + 0x1e8) <= plVar7) goto LAB_010408d8;
      if (plVar7 < *(long **)(lVar6 + 0x1d8)) {
        if (plVar7 < *(long **)(lVar6 + 0x1e0)) goto LAB_010408d8;
        lVar3 = *(long *)(lVar6 + 0x1c0);
        *(long **)(lVar6 + 0x1c0) = plVar7;
        *plVar7 = lVar3;
      }
      else {
        lVar3 = *(long *)(lVar6 + 0x1d0);
        *(long **)(lVar6 + 0x1d0) = plVar7;
        *plVar7 = lVar3;
      }
    }
    else {
      measureAllocationSize(lVar6,plVar7);
    }
    plVar7 = (long *)param_1[0x30];
  }
  puVar8 = (undefined8 *)param_1[10];
  if (puVar8 == (undefined8 *)0x0) goto LAB_010409c8;
  if (lVar6 != 0) {
    if (*(long *)(lVar6 + 0x2f8) != 0) {
      measureAllocationSize(lVar6,puVar8);
      goto LAB_010409c8;
    }
    if (puVar8 < *(undefined8 **)(lVar6 + 0x1e8)) {
      if (*(undefined8 **)(lVar6 + 0x1d8) <= puVar8) {
        uVar4 = *(undefined8 *)(lVar6 + 0x1d0);
        *(undefined8 **)(lVar6 + 0x1d0) = puVar8;
        *puVar8 = uVar4;
        goto LAB_010409c8;
      }
      if (*(undefined8 **)(lVar6 + 0x1e0) <= puVar8) {
        uVar4 = *(undefined8 *)(lVar6 + 0x1c0);
        *(undefined8 **)(lVar6 + 0x1c0) = puVar8;
        *puVar8 = uVar4;
        goto LAB_010409c8;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar8);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar8);
LAB_010409c8:
  if (param_1[0xb] != 0) {
    exprListDeleteNN(lVar6);
  }
  if (lVar6 != 0) {
    iVar1 = *(int *)(lVar6 + 0x198) - (uint)*(byte *)((long)param_1 + 0x24);
    *(int *)(lVar6 + 0x198) = iVar1;
    if (iVar1 == 0) {
      uVar2 = *(undefined2 *)(lVar6 + 0x19e);
    }
    else {
      uVar2 = 0;
    }
    *(undefined2 *)(lVar6 + 0x19c) = uVar2;
  }
  *(undefined1 *)((long)param_1 + 0x24) = 0;
  return;
}

