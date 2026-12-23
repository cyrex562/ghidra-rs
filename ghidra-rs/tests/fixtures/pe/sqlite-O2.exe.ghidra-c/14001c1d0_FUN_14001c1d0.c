
undefined8 *
FUN_14001c1d0(undefined8 *param_1,undefined8 *param_2,longlong *param_3,longlong param_4,
             longlong param_5)

{
  uint uVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  undefined8 uVar6;
  undefined4 *puVar7;
  longlong lVar8;
  undefined8 *puVar9;
  longlong *plVar10;
  ulonglong uVar11;
  undefined8 *puVar12;
  longlong *plVar13;
  ulonglong uVar14;
  
  puVar12 = param_2;
  plVar13 = param_3;
  lVar8 = param_4;
  lVar3 = FUN_1400d1d60((longlong)param_1);
  lVar4 = FUN_1400d1d60((longlong)param_2);
  plVar10 = param_3;
  lVar5 = FUN_1400d1d60((longlong)param_3);
  lVar3 = lVar5 + lVar4 + lVar3 + 10;
  iVar2 = (int)param_4;
  uVar1 = iVar2 * 2;
  if (0 < iVar2) {
    uVar14 = 1;
    if (1 < (int)uVar1) {
      uVar14 = (ulonglong)uVar1;
    }
    uVar11 = 0;
    do {
      plVar10 = *(longlong **)(param_5 + uVar11 * 8);
      lVar4 = FUN_1400d1d60((longlong)plVar10);
      lVar3 = lVar3 + lVar4 + 1;
      uVar11 = uVar11 + 1;
    } while (uVar14 != uVar11);
  }
  uVar6 = FUN_1400020d0(plVar10,puVar12,plVar13,lVar8);
  if (((int)uVar6 != 0) ||
     (puVar7 = (undefined4 *)FUN_140002c10(lVar3), puVar7 == (undefined4 *)0x0)) {
    return (undefined8 *)0x0;
  }
  *puVar7 = 0;
  lVar8 = FUN_1400d1d60((longlong)param_1);
  FUN_1400d2d90((undefined8 *)(puVar7 + 1),param_1,lVar8 + 1);
  if (iVar2 < 1) {
    lVar8 = (longlong)puVar7 + lVar8 + 4;
  }
  else {
    uVar14 = 1;
    if (1 < (int)uVar1) {
      uVar14 = (ulonglong)uVar1;
    }
    uVar11 = 0;
    puVar12 = (undefined8 *)((longlong)puVar7 + lVar8 + 5);
    do {
      puVar9 = puVar12;
      puVar12 = *(undefined8 **)(param_5 + uVar11 * 8);
      lVar8 = FUN_1400d1d60((longlong)puVar12);
      FUN_1400d2d90(puVar9,puVar12,lVar8 + 1);
      uVar11 = uVar11 + 1;
      puVar12 = (undefined8 *)((longlong)puVar9 + lVar8 + 1);
    } while (uVar14 != uVar11);
    lVar8 = (longlong)puVar9 + lVar8;
  }
  *(undefined1 *)(lVar8 + 1) = 0;
  lVar3 = FUN_1400d1d60((longlong)param_2);
  FUN_1400d2d90((undefined8 *)(lVar8 + 2),param_2,lVar3 + 1);
  puVar12 = (undefined8 *)(lVar3 + lVar8 + 3);
  lVar8 = FUN_1400d1d60((longlong)param_3);
  FUN_1400d2d90(puVar12,param_3,lVar8 + 1);
  *(undefined2 *)(lVar8 + 1 + (longlong)puVar12) = 0;
  return (undefined8 *)(puVar7 + 1);
}

