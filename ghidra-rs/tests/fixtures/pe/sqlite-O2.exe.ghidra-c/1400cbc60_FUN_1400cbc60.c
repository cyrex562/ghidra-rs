
void FUN_1400cbc60(longlong *param_1,undefined8 param_2,longlong param_3,longlong *param_4)

{
  int *piVar1;
  longlong lVar2;
  longlong *plVar3;
  ulonglong *puVar4;
  undefined8 *puVar5;
  int iVar6;
  undefined8 *puVar7;
  
  lVar2 = *param_1;
  plVar3 = (longlong *)param_1[2];
  if (plVar3 != (longlong *)0x0) {
    if ((*(int *)((longlong)plVar3 + 0x24) == 0x319c2973) ||
       (*(int *)((longlong)plVar3 + 0x24) == 0x2df20da3)) {
      FUN_14000ce70(plVar3,param_2,param_3,param_4);
    }
    FUN_1400302c0(plVar3);
  }
  puVar4 = (ulonglong *)param_1[0x27];
  if (puVar4 != (ulonglong *)0x0) {
    if ((lVar2 == 0) || (*(longlong *)(lVar2 + 0x300) == 0)) {
      piVar1 = (int *)((longlong)puVar4 + 0x2c);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 != 0) goto LAB_1400cbce3;
    }
    FUN_140054e50(lVar2,puVar4);
  }
LAB_1400cbce3:
  while (puVar7 = (undefined8 *)param_1[0x28], puVar7 != (undefined8 *)0x0) {
    param_1[0x28] = puVar7[5];
    FUN_14004fb50(lVar2,puVar7);
  }
  FUN_140001980(lVar2,(ulonglong *)param_1[0x29]);
  puVar7 = (undefined8 *)param_1[1];
  if (puVar7 == (undefined8 *)0x0) goto LAB_1400cbd72;
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)puVar7);
      goto LAB_1400cbd72;
    }
    if (puVar7 < *(undefined8 **)(lVar2 + 0x1f0)) {
      if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar7) {
        *puVar7 = *(undefined8 *)(lVar2 + 0x1d8);
        *(undefined8 **)(lVar2 + 0x1d8) = puVar7;
        goto LAB_1400cbd72;
      }
      if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar7) {
        *puVar7 = *(undefined8 *)(lVar2 + 0x1c8);
        *(undefined8 **)(lVar2 + 0x1c8) = puVar7;
        goto LAB_1400cbd72;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(puVar7);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar7);
LAB_1400cbd72:
  puVar7 = (undefined8 *)param_1[0x31];
LAB_1400cbd8b:
  if (puVar7 == (undefined8 *)0x0) {
    FUN_1400123c0(param_1);
    return;
  }
  puVar5 = (undefined8 *)puVar7[3];
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)puVar7);
      puVar7 = puVar5;
      goto LAB_1400cbd8b;
    }
    if (*(undefined8 **)(lVar2 + 0x1f0) <= puVar7) goto LAB_1400cbdd0;
    if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar7) {
      *puVar7 = *(undefined8 *)(lVar2 + 0x1d8);
      *(undefined8 **)(lVar2 + 0x1d8) = puVar7;
      puVar7 = puVar5;
      goto LAB_1400cbd8b;
    }
    if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar7) {
      *puVar7 = *(undefined8 *)(lVar2 + 0x1c8);
      *(undefined8 **)(lVar2 + 0x1c8) = puVar7;
      puVar7 = puVar5;
      goto LAB_1400cbd8b;
    }
  }
LAB_1400cbdd0:
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(puVar7);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar7);
  puVar7 = puVar5;
  goto LAB_1400cbd8b;
}

