
longlong * FUN_14007f740(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  longlong lVar2;
  int iVar3;
  longlong *plVar4;
  undefined8 *puVar5;
  longlong lVar6;
  undefined8 *puVar7;
  longlong lVar8;
  longlong lVar9;
  ulonglong uVar10;
  
  if (param_2 == (longlong *)0x0) {
    return (longlong *)0x0;
  }
  plVar4 = FUN_14001cfd0(param_1,0x10);
  if (plVar4 == (longlong *)0x0) {
    return (longlong *)0x0;
  }
  lVar8 = param_2[1];
  *(int *)(plVar4 + 1) = (int)lVar8;
  puVar5 = FUN_14001cfd0(param_1,(longlong)(int)lVar8 << 4);
  *plVar4 = (longlong)puVar5;
  if (puVar5 != (undefined8 *)0x0) {
    if ((int)param_2[1] < 1) {
      return plVar4;
    }
    lVar9 = 8;
    lVar8 = 0;
    do {
      lVar1 = *plVar4;
      lVar2 = *param_2;
      puVar5 = *(undefined8 **)(lVar2 + -8 + lVar9);
      if (puVar5 == (undefined8 *)0x0) {
        puVar7 = (undefined8 *)0x0;
      }
      else {
        lVar6 = FUN_1400d1d60((longlong)puVar5);
        uVar10 = lVar6 + 1;
        if (param_1 == 0) {
          puVar7 = (undefined8 *)FUN_140002c10(uVar10);
        }
        else {
          puVar7 = FUN_14001cfd0(param_1,uVar10);
        }
        if (puVar7 == (undefined8 *)0x0) {
          puVar7 = (undefined8 *)0x0;
        }
        else {
          FUN_1400d2d90(puVar7,puVar5,uVar10);
        }
      }
      *(undefined8 **)(lVar1 + -8 + lVar9) = puVar7;
      *(undefined4 *)(lVar1 + lVar9) = *(undefined4 *)(lVar2 + lVar9);
      lVar8 = lVar8 + 1;
      lVar9 = lVar9 + 0x10;
    } while (lVar8 < (int)param_2[1]);
    return plVar4;
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)plVar4);
      return (longlong *)0x0;
    }
    if (plVar4 < *(longlong **)(param_1 + 0x1f0)) {
      if (*(longlong **)(param_1 + 0x1e0) <= plVar4) {
        *plVar4 = *(longlong *)(param_1 + 0x1d8);
        *(longlong **)(param_1 + 0x1d8) = plVar4;
        return (longlong *)0x0;
      }
      if (*(longlong **)(param_1 + 0x1e8) <= plVar4) {
        *plVar4 = *(longlong *)(param_1 + 0x1c8);
        *(longlong **)(param_1 + 0x1c8) = plVar4;
        return (longlong *)0x0;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar3 = (*DAT_14011ca60)(plVar4);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(plVar4);
  return (longlong *)0x0;
}

