
void FUN_1400437e0(longlong param_1)

{
  int *piVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 *puVar5;
  ulonglong *puVar6;
  undefined8 *puVar7;
  int iVar8;
  longlong *plVar9;
  longlong *plVar10;
  
  plVar2 = *(longlong **)(param_1 + 0x10);
  lVar3 = *(longlong *)(param_1 + 0x18);
  plVar10 = *(longlong **)(param_1 + 0x40);
  lVar4 = *(longlong *)(param_1 + 0x48);
  *(undefined8 *)(param_1 + 0x38) = 0;
  *(undefined8 *)(param_1 + 0x40) = 0;
  *(undefined8 *)(param_1 + 0x48) = 0;
  puVar5 = *(undefined8 **)(param_1 + 0x28);
  *(undefined8 *)(param_1 + 0x28) = 0;
  if (*(longlong *)(param_1 + 0x30) != 0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(*(longlong *)(param_1 + 0x30));
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
  }
  *(undefined8 *)(param_1 + 0x30) = 0;
  *(undefined4 *)(param_1 + 0x20) = 0;
  while (puVar5 != (undefined8 *)0x0) {
    puVar7 = (undefined8 *)*puVar5;
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(puVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
    puVar5 = puVar7;
  }
  *(undefined4 *)(param_1 + 0x24) = 0;
  if (plVar10 != (longlong *)0x0) {
    plVar9 = plVar10;
    do {
      FUN_140001980(0,(ulonglong *)plVar9[2]);
      plVar9 = (longlong *)*plVar9;
    } while (plVar9 != (longlong *)0x0);
  }
  if (lVar4 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(lVar4);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
  }
  while (plVar10 != (longlong *)0x0) {
    plVar9 = (longlong *)*plVar10;
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(plVar10);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
    plVar10 = plVar9;
  }
  *(undefined8 *)(param_1 + 8) = 0;
  *(undefined8 *)(param_1 + 0x10) = 0;
  *(undefined8 *)(param_1 + 0x18) = 0;
  if (plVar2 != (longlong *)0x0) {
    plVar10 = plVar2;
    do {
      puVar6 = (ulonglong *)plVar10[2];
      if (puVar6 != (ulonglong *)0x0) {
        piVar1 = (int *)((longlong)puVar6 + 0x2c);
        *piVar1 = *piVar1 + -1;
        if (*piVar1 == 0) {
          FUN_140054e50(0,puVar6);
        }
      }
      plVar10 = (longlong *)*plVar10;
    } while (plVar10 != (longlong *)0x0);
  }
  if (lVar3 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(lVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar3);
  }
  while (plVar2 != (longlong *)0x0) {
    plVar10 = (longlong *)*plVar2;
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(plVar2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(plVar2);
    plVar2 = plVar10;
  }
  puVar5 = *(undefined8 **)(param_1 + 0x58);
  lVar3 = *(longlong *)(param_1 + 0x60);
  *(undefined8 *)(param_1 + 0x58) = 0;
  if (lVar3 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(lVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar3);
  }
  *(undefined8 *)(param_1 + 0x60) = 0;
  *(undefined4 *)(param_1 + 0x50) = 0;
  while (puVar5 != (undefined8 *)0x0) {
    puVar7 = (undefined8 *)*puVar5;
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(puVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar5);
    puVar5 = puVar7;
  }
  *(undefined4 *)(param_1 + 0x54) = 0;
  *(undefined8 *)(param_1 + 0x68) = 0;
  if ((*(ushort *)(param_1 + 0x72) & 1) != 0) {
    *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + 1;
  }
  *(ushort *)(param_1 + 0x72) = *(ushort *)(param_1 + 0x72) & 0xfff6;
  return;
}

