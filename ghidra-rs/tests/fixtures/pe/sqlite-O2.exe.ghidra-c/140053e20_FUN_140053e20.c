
longlong *
FUN_140053e20(longlong param_1,byte *param_2,longlong param_3,longlong param_4,longlong param_5)

{
  int *piVar1;
  ulonglong *puVar2;
  uint uVar3;
  int iVar4;
  longlong *plVar5;
  longlong *plVar6;
  byte *pbVar7;
  
  plVar5 = (longlong *)0x0;
  uVar3 = 0;
  pbVar7 = param_2;
  if (param_3 != 0) {
    if (param_2 != (byte *)0x0) {
      uVar3 = FUN_1400d1d60((longlong)param_2);
      uVar3 = uVar3 & 0x3fffffff;
    }
    plVar5 = (longlong *)FUN_140002c10((ulonglong)(uVar3 + 0x31));
    if (plVar5 == (longlong *)0x0) {
      if (*(char *)(param_1 + 99) != '\0') {
        return (longlong *)0x0;
      }
      if (*(char *)(param_1 + 100) != '\0') {
        return (longlong *)0x0;
      }
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xe4)) {
        *(undefined4 *)(param_1 + 0x198) = 1;
      }
      *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
      *(undefined2 *)(param_1 + 0x1a4) = 0;
      if (*(longlong *)(param_1 + 0x160) == 0) {
        return (longlong *)0x0;
      }
      *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
      return (longlong *)0x0;
    }
    pbVar7 = (byte *)(plVar5 + 6);
    FUN_1400d2d90((undefined8 *)pbVar7,(undefined8 *)param_2,(ulonglong)(uVar3 + 1));
    plVar5[1] = (longlong)pbVar7;
    *plVar5 = param_3;
    plVar5[3] = param_4;
    plVar5[4] = param_5;
    plVar5[5] = 0;
    *(undefined4 *)(plVar5 + 2) = 1;
  }
  plVar6 = (longlong *)FUN_14004e370((uint *)(param_1 + 0x220),pbVar7,(longlong)plVar5);
  if (plVar6 == (longlong *)0x0) {
    return plVar5;
  }
  if (plVar6 == plVar5) {
    if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xe4)) {
        *(undefined4 *)(param_1 + 0x198) = 1;
      }
      *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
      *(undefined2 *)(param_1 + 0x1a4) = 0;
      if (*(longlong *)(param_1 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
      }
    }
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)plVar6);
      return (longlong *)0x0;
    }
    if (plVar5 < *(longlong **)(param_1 + 0x1f0)) {
      if (*(longlong **)(param_1 + 0x1e0) <= plVar5) {
        *plVar6 = *(longlong *)(param_1 + 0x1d8);
        *(longlong **)(param_1 + 0x1d8) = plVar6;
        return (longlong *)0x0;
      }
      if (*(longlong **)(param_1 + 0x1e8) <= plVar5) {
        *plVar6 = *(longlong *)(param_1 + 0x1c8);
        *(longlong **)(param_1 + 0x1c8) = plVar6;
        return (longlong *)0x0;
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(plVar6);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(plVar6);
    return (longlong *)0x0;
  }
  puVar2 = (ulonglong *)plVar6[5];
  if (puVar2 == (ulonglong *)0x0) goto LAB_140053fd2;
  *(byte *)((longlong)puVar2 + 0x31) = *(byte *)((longlong)puVar2 + 0x31) | 0x40;
  if (*(longlong *)(param_1 + 0x300) == 0) {
    piVar1 = (int *)((longlong)puVar2 + 0x2c);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 == 0) goto LAB_140053ef2;
  }
  else {
LAB_140053ef2:
    FUN_140054e50(param_1,puVar2);
  }
  plVar6[5] = 0;
LAB_140053fd2:
  FUN_1400301e0(param_1,plVar6);
  return plVar5;
}

