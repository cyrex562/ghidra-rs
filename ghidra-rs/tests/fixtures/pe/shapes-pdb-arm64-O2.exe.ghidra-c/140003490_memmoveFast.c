
uchar * memmoveFast(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  uchar uVar4;
  uchar uVar5;
  ulonglong uVar6;
  longlong lVar7;
  undefined8 *puVar8;
  uchar *puVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  
  if (param_3 < 0x10) {
    if (param_3 < 4) {
      if (param_3 != 0) {
        uVar4 = param_2[param_3 - 1];
        uVar5 = param_2[param_3 >> 1];
        *param_1 = *param_2;
        param_1[param_3 >> 1] = uVar5;
        param_1[param_3 - 1] = uVar4;
      }
    }
    else {
      lVar7 = param_3 - 4;
      uVar1 = *(undefined4 *)(param_2 + lVar7);
      uVar6 = param_3 >> 1 & 4;
      uVar2 = *(undefined4 *)(param_2 + uVar6);
      uVar3 = *(undefined4 *)(param_2 + (lVar7 - uVar6));
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + uVar6) = uVar2;
      *(undefined4 *)(param_1 + (lVar7 - uVar6)) = uVar3;
      *(undefined4 *)(param_1 + lVar7) = uVar1;
    }
  }
  else if (param_3 < 0x40) {
    lVar7 = param_3 - 0x10;
    uVar10 = *(undefined8 *)param_2;
    uVar13 = *(undefined8 *)(param_2 + lVar7 + 8);
    uVar12 = *(undefined8 *)(param_2 + lVar7);
    uVar6 = param_3 >> 1 & 0x10;
    uVar11 = *(undefined8 *)(param_2 + uVar6 + 8);
    uVar14 = *(undefined8 *)(param_2 + uVar6);
    uVar16 = *(undefined8 *)(param_2 + (lVar7 - uVar6) + 8);
    uVar15 = *(undefined8 *)(param_2 + (lVar7 - uVar6));
    *(undefined8 *)(param_1 + 8) = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)param_1 = uVar10;
    *(undefined8 *)(param_1 + uVar6 + 8) = uVar11;
    *(undefined8 *)(param_1 + uVar6) = uVar14;
    *(undefined8 *)(param_1 + (lVar7 - uVar6) + 8) = uVar16;
    *(undefined8 *)(param_1 + (lVar7 - uVar6)) = uVar15;
    *(undefined8 *)(param_1 + lVar7 + 8) = uVar13;
    *(undefined8 *)(param_1 + lVar7) = uVar12;
  }
  else if (param_2 < param_1) {
    uVar14 = *(undefined8 *)(param_2 + 8);
    uVar13 = *(undefined8 *)param_2;
    uVar12 = *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
    uVar10 = *(undefined8 *)(param_2 + (param_3 - 0x10));
    uVar6 = ((ulonglong)(param_1 + param_3) & 0xfffffffffffffff0) - (longlong)param_1 >> 4;
    if (uVar6 != 0) {
      puVar8 = (undefined8 *)(((ulonglong)(param_1 + param_3) & 0xfffffffffffffff0) - 0x10);
      puVar9 = param_2 + ((longlong)puVar8 - (longlong)param_1);
      do {
        uVar11 = *(undefined8 *)puVar9;
        uVar6 = uVar6 - 1;
        puVar8[1] = *(undefined8 *)(puVar9 + 8);
        *puVar8 = uVar11;
        puVar8 = puVar8 + -2;
        puVar9 = puVar9 + -0x10;
      } while (uVar6 != 0);
    }
    *(undefined8 *)(param_1 + 8) = uVar14;
    *(undefined8 *)param_1 = uVar13;
    *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) = uVar12;
    *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar10;
  }
  else {
    lVar7 = 0x10 - ((ulonglong)param_2 & 0xf);
    uVar12 = *(undefined8 *)(param_2 + 8);
    uVar10 = *(undefined8 *)param_2;
    uVar14 = *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
    uVar13 = *(undefined8 *)(param_2 + (param_3 - 0x10));
    uVar6 = param_3 - lVar7 >> 4;
    do {
      uVar11 = *(undefined8 *)(param_2 + lVar7);
      uVar6 = uVar6 - 1;
      *(undefined8 *)(param_1 + lVar7 + 8) = *(undefined8 *)(param_2 + lVar7 + 8);
      *(undefined8 *)(param_1 + lVar7) = uVar11;
      lVar7 = lVar7 + 0x10;
    } while (uVar6 != 0);
    *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) = uVar14;
    *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar13;
    *(undefined8 *)(param_1 + 8) = uVar12;
    *(undefined8 *)param_1 = uVar10;
  }
  return param_1;
}

