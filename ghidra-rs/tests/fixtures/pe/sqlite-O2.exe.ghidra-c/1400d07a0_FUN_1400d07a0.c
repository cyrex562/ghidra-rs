
undefined8 * FUN_1400d07a0(longlong *param_1,uint param_2,int param_3)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  int iVar4;
  int iVar5;
  undefined8 *puVar6;
  longlong lVar7;
  uint uVar8;
  longlong lVar9;
  undefined8 *puVar10;
  undefined8 *puVar11;
  undefined8 *puVar12;
  ulonglong uVar13;
  
  lVar9 = *param_1;
  if (param_3 == 1) {
    uVar8 = *(uint *)(param_1 + 7) - *(uint *)((longlong)param_1 + 0x34);
    if (*(uint *)(lVar9 + 0x10) <= uVar8) {
      return (undefined8 *)0x0;
    }
    if (*(uint *)(param_1 + 5) <= uVar8) {
      return (undefined8 *)0x0;
    }
    if ((DAT_14011eaf8 == 0) ||
       (DAT_14011eaf4 < *(int *)((longlong)param_1 + 0x14) + (int)param_1[2])) {
      iVar5 = DAT_14011ea68;
    }
    else {
      iVar5 = DAT_14011eb24;
    }
    if (iVar5 != 0 && *(uint *)((longlong)param_1 + 0x34) < uVar8) {
      return (undefined8 *)0x0;
    }
  }
  if (*(uint *)((longlong)param_1 + 0x3c) <= *(uint *)(param_1 + 7)) {
    FUN_1400d04d0((longlong)param_1);
  }
  iVar5 = *(int *)((longlong)param_1 + 0x1c);
  if ((iVar5 != 0) &&
     (puVar11 = *(undefined8 **)(lVar9 + 0x48), *(short *)((longlong)puVar11 + 0x16) == 0)) {
    if ((int)param_1[7] + 1U < *(uint *)((longlong)param_1 + 0x24)) {
      iVar4 = DAT_14011ea68;
      if ((DAT_14011eaf8 != 0) &&
         (*(int *)((longlong)param_1 + 0x14) + (int)param_1[2] <= DAT_14011eaf4)) {
        iVar4 = DAT_14011eb24;
      }
      if (iVar4 == 0) goto LAB_1400d0843;
    }
    lVar7 = puVar11[4];
    puVar6 = (undefined8 *)
             (((ulonglong)*(uint *)(puVar11 + 2) % (ulonglong)*(uint *)(lVar7 + 0x3c)) * 8 +
             *(longlong *)(lVar7 + 0x40));
    do {
      puVar10 = puVar6;
      puVar12 = (undefined8 *)*puVar10;
      puVar6 = puVar12 + 3;
    } while (puVar12 != puVar11);
    *puVar10 = *puVar6;
    lVar1 = puVar11[5];
    lVar2 = puVar11[6];
    *(longlong *)(lVar2 + 0x28) = lVar1;
    *(longlong *)(lVar1 + 0x30) = lVar2;
    puVar11[5] = 0;
    *(ulonglong *)(lVar7 + 0x34) =
         CONCAT44((int)((ulonglong)*(undefined8 *)(lVar7 + 0x34) >> 0x20) + -1,
                  (int)*(undefined8 *)(lVar7 + 0x34) + -1);
    if (*(int *)(lVar7 + 0x18) == (int)param_1[3]) {
      *(int *)(lVar9 + 0x14) = *(int *)(lVar9 + 0x14) + (iVar5 - *(int *)(lVar7 + 0x1c));
      goto LAB_1400d08d6;
    }
    FUN_1400d06d0(puVar11);
  }
LAB_1400d0843:
  puVar11 = (undefined8 *)param_1[9];
  if (puVar11 == (undefined8 *)0x0) {
    if ((((int)param_1[7] == 0) && (DAT_14011eaf0 != 0)) &&
       (2 < *(uint *)((longlong)param_1 + 0x24))) {
      if (DAT_14011ea70 != (code *)0x0) {
        (*DAT_14011ea70)();
      }
      if ((int)DAT_14011eaf0 < 1) {
        lVar7 = (longlong)(int)DAT_14011eaf0 * -0x400;
        lVar9 = (longlong)(int)param_1[3];
      }
      else {
        lVar9 = (longlong)(int)param_1[3];
        lVar7 = (ulonglong)DAT_14011eaf0 * lVar9;
      }
      lVar9 = (ulonglong)*(uint *)((longlong)param_1 + 0x24) * lVar9;
      if (lVar7 < lVar9) {
        lVar9 = lVar7;
      }
      puVar6 = (undefined8 *)FUN_140002c10(lVar9);
      param_1[10] = (longlong)puVar6;
      if (DAT_14011ea78 != (code *)0x0) {
        (*DAT_14011ea78)();
      }
      if (puVar6 == (undefined8 *)0x0) {
        puVar11 = (undefined8 *)param_1[9];
        if (puVar11 == (undefined8 *)0x0) goto LAB_1400d0868;
      }
      else {
        puVar11 = puVar6;
        iVar5 = (*DAT_14011ca60)();
        lVar7 = (longlong)(int)param_1[3];
        uVar3 = (longlong)iVar5 / (longlong)(int)param_1[3];
        lVar9 = (longlong)(int)param_1[2];
        puVar12 = (undefined8 *)param_1[9];
        if ((uVar3 & 1) == 0) {
          uVar13 = uVar3 & 0xffffffff;
        }
        else {
          puVar11 = (undefined8 *)((longlong)puVar6 + lVar9);
          *(undefined8 **)((longlong)puVar6 + lVar9) = puVar6;
          *(longlong *)((longlong)puVar6 + lVar9 + 8) = (longlong)puVar6 + lVar9 + 0x38;
          *(undefined4 *)((longlong)puVar6 + lVar9 + 0x14) = 1;
          *(undefined8 **)((longlong)puVar6 + lVar9 + 0x18) = puVar12;
          *(undefined8 *)((longlong)puVar6 + lVar9 + 0x30) = 0;
          puVar6 = (undefined8 *)((longlong)puVar6 + lVar7);
          uVar13 = (ulonglong)((int)uVar3 - 1);
          puVar12 = puVar11;
        }
        if ((int)uVar3 != 1) {
          lVar1 = lVar7 + lVar9;
          do {
            *(undefined8 **)((longlong)puVar6 + lVar9) = puVar6;
            *(longlong *)((longlong)puVar6 + lVar9 + 8) = (longlong)puVar6 + lVar9 + 0x38;
            *(undefined4 *)((longlong)puVar6 + lVar9 + 0x14) = 1;
            *(undefined8 **)((longlong)puVar6 + lVar9 + 0x18) = puVar12;
            *(undefined8 *)((longlong)puVar6 + lVar9 + 0x30) = 0;
            lVar2 = (longlong)puVar6 + lVar7;
            puVar12 = (undefined8 *)(lVar2 + lVar9);
            *(longlong *)((longlong)puVar6 + lVar1) = lVar2;
            *(longlong *)((longlong)puVar6 + lVar1 + 8) = (longlong)puVar6 + lVar1 + 0x38;
            *(undefined4 *)((longlong)puVar6 + lVar1 + 0x14) = 1;
            *(longlong *)((longlong)puVar6 + lVar1 + 0x18) = (longlong)puVar6 + lVar9;
            *(undefined8 *)((longlong)puVar6 + lVar1 + 0x30) = 0;
            puVar6 = (undefined8 *)(lVar2 + lVar7);
            uVar8 = (int)uVar13 - 2;
            uVar13 = (ulonglong)uVar8;
          } while (uVar8 != 0);
          puVar11 = (undefined8 *)((longlong)puVar6 + (lVar9 - lVar7));
        }
      }
      goto LAB_1400d084c;
    }
LAB_1400d0868:
    if (param_3 == 1) {
      if (DAT_14011ea70 != (code *)0x0) {
        (*DAT_14011ea70)();
      }
      puVar6 = FUN_1400298a0((int)param_1[3]);
      if (DAT_14011ea78 != (code *)0x0) {
        (*DAT_14011ea78)();
      }
    }
    else {
      puVar6 = FUN_1400298a0((int)param_1[3]);
    }
    if (puVar6 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    lVar9 = (longlong)(int)param_1[2];
    puVar11 = (undefined8 *)((longlong)puVar6 + lVar9);
    *(undefined8 **)((longlong)puVar6 + lVar9) = puVar6;
    *(longlong *)((longlong)puVar6 + lVar9 + 8) = (longlong)puVar6 + lVar9 + 0x38;
    *(undefined4 *)((longlong)puVar6 + lVar9 + 0x14) = 0;
    *(undefined8 *)((longlong)puVar6 + lVar9 + 0x30) = 0;
  }
  else {
LAB_1400d084c:
    param_1[9] = puVar11[3];
    puVar11[3] = 0;
  }
  *(int *)param_1[1] = *(int *)param_1[1] + 1;
LAB_1400d08d6:
  uVar3 = (ulonglong)param_2 % (ulonglong)*(uint *)((longlong)param_1 + 0x3c);
  *(int *)(param_1 + 7) = (int)param_1[7] + 1;
  *(uint *)(puVar11 + 2) = param_2;
  puVar11[3] = *(undefined8 *)(param_1[8] + uVar3 * 8);
  puVar11[4] = param_1;
  puVar11[5] = 0;
  *(undefined8 *)puVar11[1] = 0;
  *(undefined8 **)(param_1[8] + uVar3 * 8) = puVar11;
  if (*(uint *)((longlong)param_1 + 0x2c) < param_2) {
    *(uint *)((longlong)param_1 + 0x2c) = param_2;
  }
  return puVar11;
}

