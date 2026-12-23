
void FUN_1400123c0(longlong *param_1)

{
  int *piVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined2 uVar4;
  int iVar5;
  longlong *plVar6;
  
  lVar2 = *param_1;
  plVar6 = (longlong *)param_1[0x30];
LAB_1400123f2:
  if (plVar6 == (longlong *)0x0) goto LAB_1400124b2;
  param_1[0x30] = *plVar6;
  (*(code *)plVar6[2])(lVar2,plVar6[1]);
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)plVar6);
      plVar6 = (longlong *)param_1[0x30];
      goto LAB_1400123f2;
    }
    if (plVar6 < *(longlong **)(lVar2 + 0x1f0)) {
      if (plVar6 < *(longlong **)(lVar2 + 0x1e0)) {
        if (plVar6 < *(longlong **)(lVar2 + 0x1e8)) goto LAB_140012440;
        *plVar6 = *(longlong *)(lVar2 + 0x1c8);
        *(longlong **)(lVar2 + 0x1c8) = plVar6;
        plVar6 = (longlong *)param_1[0x30];
      }
      else {
        *plVar6 = *(longlong *)(lVar2 + 0x1d8);
        *(longlong **)(lVar2 + 0x1d8) = plVar6;
        plVar6 = (longlong *)param_1[0x30];
      }
      goto LAB_1400123f2;
    }
  }
LAB_140012440:
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(plVar6);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(plVar6);
  plVar6 = (longlong *)param_1[0x30];
  goto LAB_1400123f2;
LAB_1400124b2:
  puVar3 = (undefined8 *)param_1[10];
  if (puVar3 == (undefined8 *)0x0) goto LAB_140012522;
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)puVar3);
      goto LAB_140012522;
    }
    if (puVar3 < *(undefined8 **)(lVar2 + 0x1f0)) {
      if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar3) {
        *puVar3 = *(undefined8 *)(lVar2 + 0x1d8);
        *(undefined8 **)(lVar2 + 0x1d8) = puVar3;
        goto LAB_140012522;
      }
      if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar3) {
        *puVar3 = *(undefined8 *)(lVar2 + 0x1c8);
        *(undefined8 **)(lVar2 + 0x1c8) = puVar3;
        goto LAB_140012522;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(puVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar3);
LAB_140012522:
  if ((int *)param_1[0xb] != (int *)0x0) {
    FUN_140055d40(lVar2,(int *)param_1[0xb]);
  }
  if (lVar2 != 0) {
    piVar1 = (int *)(lVar2 + 0x1a0);
    *piVar1 = *piVar1 - (uint)*(byte *)((longlong)param_1 + 0x24);
    if (*piVar1 == 0) {
      uVar4 = *(undefined2 *)(lVar2 + 0x1a6);
    }
    else {
      uVar4 = 0;
    }
    *(undefined2 *)(lVar2 + 0x1a4) = uVar4;
  }
  *(undefined1 *)((longlong)param_1 + 0x24) = 0;
  return;
}

