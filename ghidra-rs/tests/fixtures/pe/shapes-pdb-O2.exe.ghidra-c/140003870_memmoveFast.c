
uchar * __cdecl memmoveFast(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  longlong lVar1;
  undefined8 *puVar2;
  uchar uVar3;
  uchar uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  longlong lVar15;
  ulonglong uVar16;
  longlong lVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  
  if (param_3 < 0x10) {
    if (3 < param_3) {
      uVar16 = (ulonglong)((uint)(param_3 >> 1) & 4);
      lVar17 = (param_3 - 4) - uVar16;
      uVar5 = *(undefined4 *)(param_2 + uVar16);
      uVar6 = *(undefined4 *)(param_2 + lVar17);
      uVar7 = *(undefined4 *)(param_2 + (param_3 - 4));
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + uVar16) = uVar5;
      *(undefined4 *)(param_1 + lVar17) = uVar6;
      *(undefined4 *)(param_1 + (param_3 - 4)) = uVar7;
      return param_1;
    }
    if (param_3 == 0) {
      return param_1;
    }
    uVar3 = param_2[param_3 >> 1];
    uVar4 = param_2[param_3 - 1];
    *param_1 = *param_2;
    param_1[param_3 >> 1] = uVar3;
    param_1[param_3 - 1] = uVar4;
    return param_1;
  }
  if (param_3 < 0x40) {
    uVar16 = (ulonglong)((uint)(param_3 >> 1) & 0x10);
    lVar17 = (param_3 - 0x10) - uVar16;
    uVar8 = *(undefined8 *)(param_2 + 8);
    uVar9 = *(undefined8 *)(param_2 + uVar16);
    uVar10 = *(undefined8 *)(param_2 + uVar16 + 8);
    uVar11 = *(undefined8 *)(param_2 + lVar17);
    uVar12 = *(undefined8 *)(param_2 + lVar17 + 8);
    uVar13 = *(undefined8 *)(param_2 + (param_3 - 0x10));
    uVar14 = *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
    *(undefined8 *)param_1 = *(undefined8 *)param_2;
    *(undefined8 *)(param_1 + 8) = uVar8;
    *(undefined8 *)(param_1 + uVar16) = uVar9;
    *(undefined8 *)(param_1 + uVar16 + 8) = uVar10;
    *(undefined8 *)(param_1 + lVar17) = uVar11;
    *(undefined8 *)(param_1 + lVar17 + 8) = uVar12;
    *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar13;
    *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) = uVar14;
    return param_1;
  }
  if (param_2 < param_1) {
    uVar8 = *(undefined8 *)(param_2 + (param_3 - 0x10));
    uVar9 = *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
    uVar10 = *(undefined8 *)param_2;
    uVar11 = *(undefined8 *)(param_2 + 8);
    uVar16 = (ulonglong)(param_1 + param_3) & 0xfffffffffffffff0;
    uVar18 = uVar16 - (longlong)param_1;
    uVar19 = uVar18 >> 4;
    if (uVar19 != 0) {
      lVar17 = 1;
      if (0x3f < uVar18) {
        lVar15 = -0x10;
        do {
          uVar12 = *(undefined8 *)(param_2 + lVar15 + uVar18 + 8);
          *(undefined8 *)(uVar16 + lVar15) = *(undefined8 *)(param_2 + lVar15 + uVar18);
          ((undefined8 *)(uVar16 + lVar15))[1] = uVar12;
          uVar12 = *(undefined8 *)(param_2 + lVar15 + (uVar18 - 0x10) + 8);
          puVar2 = (undefined8 *)((uVar16 - 0x10) + lVar15);
          *puVar2 = *(undefined8 *)(param_2 + lVar15 + (uVar18 - 0x10));
          puVar2[1] = uVar12;
          uVar12 = *(undefined8 *)(param_2 + lVar15 + (uVar18 - 0x20) + 8);
          puVar2 = (undefined8 *)((uVar16 - 0x20) + lVar15);
          *puVar2 = *(undefined8 *)(param_2 + lVar15 + (uVar18 - 0x20));
          puVar2[1] = uVar12;
          uVar12 = *(undefined8 *)(param_2 + lVar15 + (uVar18 - 0x30) + 8);
          puVar2 = (undefined8 *)((uVar16 - 0x30) + lVar15);
          *puVar2 = *(undefined8 *)(param_2 + lVar15 + (uVar18 - 0x30));
          puVar2[1] = uVar12;
          lVar15 = lVar15 + -0x40;
          lVar1 = lVar17 - (uVar19 & 0xfffffffffffffffc);
          lVar17 = lVar17 + 4;
        } while (lVar1 != -3);
        if ((uVar19 & 3) == 0) goto LAB_140003a36;
      }
      lVar15 = 0;
      do {
        uVar12 = *(undefined8 *)(param_2 + lVar15 + uVar18 + lVar17 * -0x10 + 8);
        puVar2 = (undefined8 *)(uVar16 + lVar17 * -0x10 + lVar15);
        *puVar2 = *(undefined8 *)(param_2 + lVar15 + uVar18 + lVar17 * -0x10);
        puVar2[1] = uVar12;
        lVar15 = lVar15 + -0x10;
      } while ((ulonglong)(((uint)uVar19 & 3) << 4) + lVar15 != 0);
    }
LAB_140003a36:
    *(undefined8 *)param_1 = uVar10;
    *(undefined8 *)(param_1 + 8) = uVar11;
    *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar8;
    *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) = uVar9;
    return param_1;
  }
  uVar8 = *(undefined8 *)param_2;
  uVar9 = *(undefined8 *)(param_2 + 8);
  uVar10 = *(undefined8 *)(param_2 + (param_3 - 0x10));
  uVar11 = *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
  uVar16 = (ulonglong)((uint)param_2 & 0xf);
  uVar18 = (param_3 + uVar16) - 0x10 >> 4;
  if (uVar18 - 1 < 3) {
    uVar19 = 0;
  }
  else {
    uVar19 = 0;
    lVar17 = -uVar16;
    do {
      lVar15 = lVar17 + 0x40;
      uVar12 = *(undefined8 *)(param_2 + lVar17 + 0x10 + 8);
      *(undefined8 *)(param_1 + lVar17 + 0x10) = *(undefined8 *)(param_2 + lVar17 + 0x10);
      *(undefined8 *)(param_1 + lVar17 + 0x10 + 8) = uVar12;
      uVar12 = *(undefined8 *)(param_2 + lVar17 + 0x20 + 8);
      *(undefined8 *)(param_1 + lVar17 + 0x20) = *(undefined8 *)(param_2 + lVar17 + 0x20);
      *(undefined8 *)(param_1 + lVar17 + 0x20 + 8) = uVar12;
      uVar12 = *(undefined8 *)(param_2 + lVar17 + 0x30 + 8);
      *(undefined8 *)(param_1 + lVar17 + 0x30) = *(undefined8 *)(param_2 + lVar17 + 0x30);
      *(undefined8 *)(param_1 + lVar17 + 0x30 + 8) = uVar12;
      uVar12 = *(undefined8 *)(param_2 + lVar15 + 8);
      *(undefined8 *)(param_1 + lVar15) = *(undefined8 *)(param_2 + lVar15);
      *(undefined8 *)(param_1 + lVar15 + 8) = uVar12;
      uVar19 = uVar19 + 4;
      lVar17 = lVar15;
    } while ((uVar18 & 0xfffffffffffffffc) != uVar19);
    if ((uVar18 & 3) == 0) goto LAB_140003b13;
  }
  lVar17 = uVar19 * 0x10 - uVar16;
  uVar16 = 0;
  do {
    uVar12 = *(undefined8 *)(param_2 + uVar16 + lVar17 + 0x10 + 8);
    *(undefined8 *)(param_1 + uVar16 + lVar17 + 0x10) =
         *(undefined8 *)(param_2 + uVar16 + lVar17 + 0x10);
    *(undefined8 *)(param_1 + uVar16 + lVar17 + 0x10 + 8) = uVar12;
    uVar16 = uVar16 + 0x10;
  } while (((uint)uVar18 & 3) << 4 != uVar16);
LAB_140003b13:
  *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar10;
  *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) = uVar11;
  *(undefined8 *)param_1 = uVar8;
  *(undefined8 *)(param_1 + 8) = uVar9;
  return param_1;
}

