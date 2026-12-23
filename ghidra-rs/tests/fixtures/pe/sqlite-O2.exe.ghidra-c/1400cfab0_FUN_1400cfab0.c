
undefined8
FUN_1400cfab0(undefined8 param_1,char *param_2,undefined8 *param_3,uint param_4,uint *param_5)

{
  uint uVar1;
  int iVar2;
  undefined8 *puVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  
  *param_3 = 0;
  param_3[1] = 0;
  param_3[2] = 0;
  if (param_2 != (char *)0x0) {
    uVar1 = FUN_1400d1d60((longlong)param_2);
    lVar4 = DAT_14011ea90;
    uVar1 = uVar1 & 0x3fffffff;
    if ((1 < uVar1) && (*param_2 == '/')) {
      lVar5 = (longlong)DAT_14011ea88;
      if (0 < lVar5) {
        lVar6 = 0;
        do {
          puVar3 = *(undefined8 **)(lVar4 + lVar6 * 8);
          iVar2 = strcmp((char *)puVar3[8],param_2);
          if (iVar2 == 0) {
            *(int *)(puVar3 + 7) = *(int *)(puVar3 + 7) + 1;
            goto LAB_1400cfc3e;
          }
          lVar6 = lVar6 + 1;
        } while (lVar5 != lVar6);
      }
      puVar3 = (undefined8 *)FUN_140002c10((ulonglong)(uVar1 + 0x4b));
      if (puVar3 == (undefined8 *)0x0) {
        return 7;
      }
      lVar4 = FUN_140002de0(DAT_14011ea90,(longlong)DAT_14011ea88 * 8 + 8);
      if (lVar4 == 0) {
        if (DAT_14011ca28 != 0) {
          iVar2 = (*DAT_14011ca60)(puVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar3);
        return 7;
      }
      lVar5 = (longlong)DAT_14011ea88;
      DAT_14011ea88 = DAT_14011ea88 + 1;
      *(undefined8 **)(lVar4 + lVar5 * 8) = puVar3;
      DAT_14011ea90 = lVar4;
      puVar3[4] = 0;
      puVar3[5] = 0;
      puVar3[6] = 0;
      puVar3[7] = 0;
      puVar3[2] = 0;
      puVar3[3] = 0;
      *puVar3 = 0;
      puVar3[1] = 0;
      puVar3[8] = 0;
      *(undefined4 *)((longlong)puVar3 + 0x2c) = 3;
      puVar3[2] = DAT_14011cbb0;
      puVar3[8] = puVar3 + 9;
      FUN_1400d2d90(puVar3 + 9,(undefined8 *)param_2,(ulonglong)(uVar1 + 1));
      puVar3[4] = 8;
      *(undefined4 *)(puVar3 + 7) = 1;
      goto LAB_1400cfc3e;
    }
  }
  puVar3 = (undefined8 *)FUN_140002c10(0x48);
  if (puVar3 == (undefined8 *)0x0) {
    return 7;
  }
  puVar3[4] = 0;
  puVar3[5] = 0;
  puVar3[6] = 0;
  puVar3[7] = 0;
  puVar3[2] = 0;
  puVar3[3] = 0;
  *puVar3 = 0;
  puVar3[1] = 0;
  puVar3[8] = 0;
  *(undefined4 *)((longlong)puVar3 + 0x2c) = 3;
  puVar3[2] = DAT_14011cbb0;
LAB_1400cfc3e:
  param_3[1] = puVar3;
  if (param_5 != (uint *)0x0) {
    *param_5 = param_4 | 0x80;
  }
  *param_3 = &DAT_1400fe5a8;
  return 0;
}

