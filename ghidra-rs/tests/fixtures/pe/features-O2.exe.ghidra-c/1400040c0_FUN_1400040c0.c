
void FUN_1400040c0(undefined8 *param_1,undefined8 *param_2,ulonglong param_3)

{
  undefined8 *puVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  longlong lVar16;
  ulonglong uVar17;
  longlong lVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  
  if (param_3 < 0x10) {
    if (3 < param_3) {
      uVar17 = (ulonglong)((uint)(param_3 >> 1) & 4);
      lVar18 = (param_3 - 4) - uVar17;
      uVar6 = *(undefined4 *)((longlong)param_2 + uVar17);
      uVar7 = *(undefined4 *)((longlong)param_2 + lVar18);
      uVar8 = *(undefined4 *)((longlong)param_2 + (param_3 - 4));
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)((longlong)param_1 + uVar17) = uVar6;
      *(undefined4 *)((longlong)param_1 + lVar18) = uVar7;
      *(undefined4 *)((longlong)param_1 + (param_3 - 4)) = uVar8;
      return;
    }
    if (param_3 == 0) {
      return;
    }
    uVar4 = *(undefined1 *)((longlong)param_2 + (param_3 >> 1));
    uVar5 = *(undefined1 *)((longlong)param_2 + (param_3 - 1));
    *(undefined1 *)param_1 = *(undefined1 *)param_2;
    *(undefined1 *)((longlong)param_1 + (param_3 >> 1)) = uVar4;
    *(undefined1 *)((longlong)param_1 + (param_3 - 1)) = uVar5;
    return;
  }
  if (param_3 < 0x40) {
    uVar17 = (ulonglong)((uint)(param_3 >> 1) & 0x10);
    lVar18 = (param_3 - 0x10) - uVar17;
    uVar9 = param_2[1];
    uVar10 = *(undefined8 *)((longlong)param_2 + uVar17);
    uVar11 = ((undefined8 *)((longlong)param_2 + uVar17))[1];
    puVar1 = (undefined8 *)((longlong)param_2 + lVar18);
    uVar12 = *puVar1;
    uVar13 = puVar1[1];
    puVar1 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
    uVar14 = *puVar1;
    uVar15 = puVar1[1];
    *param_1 = *param_2;
    param_1[1] = uVar9;
    *(undefined8 *)((longlong)param_1 + uVar17) = uVar10;
    ((undefined8 *)((longlong)param_1 + uVar17))[1] = uVar11;
    puVar1 = (undefined8 *)((longlong)param_1 + lVar18);
    *puVar1 = uVar12;
    puVar1[1] = uVar13;
    puVar1 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
    *puVar1 = uVar14;
    puVar1[1] = uVar15;
    return;
  }
  if (param_2 < param_1) {
    puVar1 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
    uVar9 = *puVar1;
    uVar10 = puVar1[1];
    uVar11 = *param_2;
    uVar12 = param_2[1];
    uVar17 = param_3 + (longlong)param_1 & 0xfffffffffffffff0;
    uVar19 = uVar17 - (longlong)param_1;
    uVar20 = uVar19 >> 4;
    if (uVar20 != 0) {
      lVar18 = 1;
      if (0x3f < uVar19) {
        lVar16 = -0x10;
        do {
          puVar1 = (undefined8 *)((longlong)param_2 + lVar16 + uVar19);
          uVar13 = puVar1[1];
          *(undefined8 *)(uVar17 + lVar16) = *puVar1;
          ((undefined8 *)(uVar17 + lVar16))[1] = uVar13;
          puVar1 = (undefined8 *)((longlong)param_2 + lVar16 + (uVar19 - 0x10));
          uVar13 = puVar1[1];
          puVar3 = (undefined8 *)((uVar17 - 0x10) + lVar16);
          *puVar3 = *puVar1;
          puVar3[1] = uVar13;
          puVar1 = (undefined8 *)((longlong)param_2 + lVar16 + (uVar19 - 0x20));
          uVar13 = puVar1[1];
          puVar3 = (undefined8 *)((uVar17 - 0x20) + lVar16);
          *puVar3 = *puVar1;
          puVar3[1] = uVar13;
          puVar1 = (undefined8 *)((longlong)param_2 + lVar16 + (uVar19 - 0x30));
          uVar13 = puVar1[1];
          puVar3 = (undefined8 *)((uVar17 - 0x30) + lVar16);
          *puVar3 = *puVar1;
          puVar3[1] = uVar13;
          lVar16 = lVar16 + -0x40;
          lVar2 = lVar18 - (uVar20 & 0xfffffffffffffffc);
          lVar18 = lVar18 + 4;
        } while (lVar2 != -3);
        if ((uVar20 & 3) == 0) goto LAB_140004286;
      }
      lVar16 = 0;
      do {
        puVar1 = (undefined8 *)((longlong)param_2 + lVar16 + uVar19 + lVar18 * -0x10);
        uVar13 = puVar1[1];
        puVar3 = (undefined8 *)(uVar17 + lVar18 * -0x10 + lVar16);
        *puVar3 = *puVar1;
        puVar3[1] = uVar13;
        lVar16 = lVar16 + -0x10;
      } while ((ulonglong)(((uint)uVar20 & 3) << 4) + lVar16 != 0);
    }
LAB_140004286:
    *param_1 = uVar11;
    param_1[1] = uVar12;
    puVar1 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
    *puVar1 = uVar9;
    puVar1[1] = uVar10;
    return;
  }
  uVar9 = *param_2;
  uVar10 = param_2[1];
  puVar1 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
  uVar11 = *puVar1;
  uVar12 = puVar1[1];
  uVar17 = (ulonglong)((uint)param_2 & 0xf);
  uVar19 = (param_3 + uVar17) - 0x10 >> 4;
  if (uVar19 - 1 < 3) {
    uVar20 = 0;
  }
  else {
    uVar20 = 0;
    lVar18 = -uVar17;
    do {
      lVar16 = lVar18 + 0x40;
      puVar1 = (undefined8 *)((longlong)param_2 + lVar18 + 0x10);
      uVar13 = puVar1[1];
      puVar3 = (undefined8 *)((longlong)param_1 + lVar18 + 0x10);
      *puVar3 = *puVar1;
      puVar3[1] = uVar13;
      puVar1 = (undefined8 *)((longlong)param_2 + lVar18 + 0x20);
      uVar13 = puVar1[1];
      puVar3 = (undefined8 *)((longlong)param_1 + lVar18 + 0x20);
      *puVar3 = *puVar1;
      puVar3[1] = uVar13;
      puVar1 = (undefined8 *)((longlong)param_2 + lVar18 + 0x30);
      uVar13 = puVar1[1];
      puVar3 = (undefined8 *)((longlong)param_1 + lVar18 + 0x30);
      *puVar3 = *puVar1;
      puVar3[1] = uVar13;
      uVar13 = ((undefined8 *)((longlong)param_2 + lVar16))[1];
      *(undefined8 *)((longlong)param_1 + lVar16) = *(undefined8 *)((longlong)param_2 + lVar16);
      ((undefined8 *)((longlong)param_1 + lVar16))[1] = uVar13;
      uVar20 = uVar20 + 4;
      lVar18 = lVar16;
    } while ((uVar19 & 0xfffffffffffffffc) != uVar20);
    if ((uVar19 & 3) == 0) goto LAB_140004363;
  }
  lVar18 = uVar20 * 0x10 - uVar17;
  uVar17 = 0;
  do {
    puVar1 = (undefined8 *)((longlong)param_2 + uVar17 + lVar18 + 0x10);
    uVar13 = puVar1[1];
    puVar3 = (undefined8 *)((longlong)param_1 + uVar17 + lVar18 + 0x10);
    *puVar3 = *puVar1;
    puVar3[1] = uVar13;
    uVar17 = uVar17 + 0x10;
  } while (((uint)uVar19 & 3) << 4 != uVar17);
LAB_140004363:
  puVar1 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
  *puVar1 = uVar11;
  puVar1[1] = uVar12;
  *param_1 = uVar9;
  param_1[1] = uVar10;
  return;
}

