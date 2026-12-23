
void FUN_140002b18(undefined8 *param_1,undefined8 *param_2,ulonglong param_3)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  undefined8 *puVar9;
  undefined8 *puVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  
  if (param_3 < 0x10) {
    if (param_3 < 4) {
      if (param_3 != 0) {
        uVar4 = *(undefined1 *)((longlong)param_2 + (param_3 - 1));
        uVar5 = *(undefined1 *)((longlong)param_2 + (param_3 >> 1));
        *(undefined1 *)param_1 = *(undefined1 *)param_2;
        *(undefined1 *)((longlong)param_1 + (param_3 >> 1)) = uVar5;
        *(undefined1 *)((longlong)param_1 + (param_3 - 1)) = uVar4;
      }
    }
    else {
      lVar7 = param_3 - 4;
      uVar1 = *(undefined4 *)((longlong)param_2 + lVar7);
      uVar6 = param_3 >> 1 & 4;
      uVar2 = *(undefined4 *)((longlong)param_2 + uVar6);
      uVar3 = *(undefined4 *)((longlong)param_2 + (lVar7 - uVar6));
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)((longlong)param_1 + uVar6) = uVar2;
      *(undefined4 *)((longlong)param_1 + (lVar7 - uVar6)) = uVar3;
      *(undefined4 *)((longlong)param_1 + lVar7) = uVar1;
    }
  }
  else if (param_3 < 0x40) {
    lVar7 = param_3 - 0x10;
    uVar11 = *param_2;
    uVar14 = ((undefined8 *)((longlong)param_2 + lVar7))[1];
    uVar13 = *(undefined8 *)((longlong)param_2 + lVar7);
    uVar6 = param_3 >> 1 & 0x10;
    uVar12 = ((undefined8 *)((longlong)param_2 + uVar6))[1];
    uVar15 = *(undefined8 *)((longlong)param_2 + uVar6);
    puVar9 = (undefined8 *)((longlong)param_2 + (lVar7 - uVar6));
    uVar17 = puVar9[1];
    uVar16 = *puVar9;
    param_1[1] = param_2[1];
    *param_1 = uVar11;
    ((undefined8 *)((longlong)param_1 + uVar6))[1] = uVar12;
    *(undefined8 *)((longlong)param_1 + uVar6) = uVar15;
    puVar9 = (undefined8 *)((longlong)param_1 + (lVar7 - uVar6));
    puVar9[1] = uVar17;
    *puVar9 = uVar16;
    ((undefined8 *)((longlong)param_1 + lVar7))[1] = uVar14;
    *(undefined8 *)((longlong)param_1 + lVar7) = uVar13;
  }
  else if (param_2 < param_1) {
    uVar15 = param_2[1];
    uVar14 = *param_2;
    uVar8 = param_3 + (longlong)param_1 & 0xfffffffffffffff0;
    puVar9 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
    uVar13 = puVar9[1];
    uVar11 = *puVar9;
    uVar6 = uVar8 - (longlong)param_1 >> 4;
    if (uVar6 != 0) {
      puVar9 = (undefined8 *)(uVar8 - 0x10);
      puVar10 = (undefined8 *)((longlong)param_2 + ((longlong)puVar9 - (longlong)param_1));
      do {
        uVar12 = *puVar10;
        uVar6 = uVar6 - 1;
        puVar9[1] = puVar10[1];
        *puVar9 = uVar12;
        puVar9 = puVar9 + -2;
        puVar10 = puVar10 + -2;
      } while (uVar6 != 0);
    }
    param_1[1] = uVar15;
    *param_1 = uVar14;
    puVar9 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
    puVar9[1] = uVar13;
    *puVar9 = uVar11;
  }
  else {
    lVar7 = 0x10 - ((ulonglong)param_2 & 0xf);
    uVar13 = param_2[1];
    uVar11 = *param_2;
    puVar9 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
    uVar15 = puVar9[1];
    uVar14 = *puVar9;
    uVar6 = param_3 - lVar7 >> 4;
    do {
      uVar12 = *(undefined8 *)((longlong)param_2 + lVar7);
      uVar6 = uVar6 - 1;
      ((undefined8 *)((longlong)param_1 + lVar7))[1] =
           ((undefined8 *)((longlong)param_2 + lVar7))[1];
      *(undefined8 *)((longlong)param_1 + lVar7) = uVar12;
      lVar7 = lVar7 + 0x10;
    } while (uVar6 != 0);
    puVar9 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
    puVar9[1] = uVar15;
    *puVar9 = uVar14;
    param_1[1] = uVar13;
    *param_1 = uVar11;
  }
  return;
}

