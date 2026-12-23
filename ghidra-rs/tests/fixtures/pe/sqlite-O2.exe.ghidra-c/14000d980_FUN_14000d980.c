
undefined8
FUN_14000d980(longlong *param_1,undefined8 *param_2,longlong param_3,char param_4,undefined *param_5
             )

{
  char cVar1;
  char cVar2;
  longlong lVar3;
  undefined4 uVar4;
  uint uVar5;
  longlong lVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  undefined1 uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ushort uVar12;
  ulonglong uVar13;
  
  if (param_2 == (undefined8 *)0x0) {
    if ((*(byte *)((longlong)param_1 + 9) & 0x24) == 0) {
      *(undefined2 *)(param_1 + 1) = 1;
      return 0;
    }
    FUN_140032c20(param_1);
    return 0;
  }
  lVar3 = param_1[5];
  if (lVar3 == 0) {
    uVar11 = 1000000000;
  }
  else {
    uVar11 = (ulonglong)*(int *)(lVar3 + 0x88);
  }
  uVar12 = 2;
  if (param_4 == '\0') {
    uVar12 = 0x10;
  }
  if (param_3 < 0) {
    if (param_4 == '\x01') {
      lVar6 = FUN_1400d1d60((longlong)param_2);
LAB_14000dae5:
      param_3 = lVar6;
    }
    else {
      if (-1 < (longlong)uVar11) {
        lVar6 = (uVar11 & 0x7ffffffffffffffe) + 2;
        param_3 = 0;
        do {
          if (*(char *)((longlong)param_2 + param_3 + 1) == '\0' &&
              *(char *)((longlong)param_2 + param_3) == '\0') goto LAB_14000daec;
          param_3 = param_3 + 2;
        } while (param_3 <= (longlong)uVar11);
        goto LAB_14000dae5;
      }
      param_3 = 0;
    }
LAB_14000daec:
    uVar12 = uVar12 | 0x200;
    if (param_5 != (undefined *)0xffffffffffffffff) goto LAB_14000da00;
LAB_14000db01:
    lVar6 = 0;
    if ((uVar12 & 0x200) != 0) {
      lVar6 = (ulonglong)(param_4 != '\x01') + 1;
    }
    if ((longlong)uVar11 < param_3) {
      if (lVar3 == 0) {
        return 0x12;
      }
      lVar3 = *(longlong *)(lVar3 + 0x160);
      goto joined_r0x00014000dc66;
    }
    uVar13 = lVar6 + param_3;
    uVar10 = 0x20;
    if (0x20 < (longlong)uVar13) {
      uVar10 = uVar13;
    }
    if ((int)param_1[4] < (int)uVar10) {
      uVar7 = FUN_140032d90(param_1,(int)uVar10,0);
      if ((int)uVar7 != 0) {
        return 7;
      }
      puVar8 = (undefined8 *)param_1[2];
    }
    else {
      puVar8 = (undefined8 *)param_1[3];
      param_1[2] = (longlong)puVar8;
      *(ushort *)(param_1 + 1) = *(ushort *)(param_1 + 1) & 0x2d;
    }
    FUN_1400d2d90(puVar8,param_2,uVar13);
  }
  else {
    if (param_5 == (undefined *)0xffffffffffffffff) goto LAB_14000db01;
LAB_14000da00:
    if (((*(byte *)((longlong)param_1 + 9) & 0x24) != 0) || ((int)param_1[4] != 0)) {
      FUN_140032b50(param_1);
    }
    param_1[2] = (longlong)param_2;
    if ((code *)param_5 == FUN_14000e210) {
      param_1[3] = (longlong)param_2;
      lVar3 = param_1[5];
      if ((lVar3 == 0) || (*(undefined8 **)(lVar3 + 0x1f0) <= param_2)) {
LAB_14000da92:
        uVar4 = (*DAT_14011ca60)(param_2);
      }
      else {
        uVar4 = 0x80;
        if (param_2 < *(undefined8 **)(lVar3 + 0x1e0)) {
          if (*(undefined8 **)(lVar3 + 0x1e8) <= param_2) {
            *(uint *)(param_1 + 4) = (uint)*(ushort *)(lVar3 + 0x1a6);
            goto LAB_14000db97;
          }
          goto LAB_14000da92;
        }
      }
      *(undefined4 *)(param_1 + 4) = uVar4;
    }
    else {
      param_1[6] = (longlong)param_5;
      uVar12 = (ushort)(param_5 == (undefined *)0x0) * 0x400 + uVar12 + 0x400;
    }
  }
LAB_14000db97:
  uVar5 = (uint)param_3 & 0x7fffffff;
  *(uint *)((longlong)param_1 + 0xc) = uVar5;
  *(ushort *)(param_1 + 1) = uVar12;
  if (param_4 == '\0') {
    *(undefined1 *)((longlong)param_1 + 10) = *(undefined1 *)(param_1[5] + 0x60);
  }
  else {
    *(char *)((longlong)param_1 + 10) = param_4;
    if ((param_4 != '\x01') && (1 < uVar5)) {
      cVar1 = *(char *)param_1[2];
      cVar2 = ((char *)param_1[2])[1];
      uVar9 = 2;
      if ((cVar2 == -2 && cVar1 == -1) || (uVar9 = 3, cVar2 == -1 && cVar1 == -2)) {
        uVar7 = FUN_14000d550(param_1);
        if ((int)uVar7 != 0) {
          return 7;
        }
        uVar10 = (longlong)*(int *)((longlong)param_1 + 0xc) - 2;
        *(int *)((longlong)param_1 + 0xc) = (int)uVar10;
        FUN_1400d2ad0((undefined8 *)param_1[2],(undefined8 *)(param_1[2] + 2),uVar10);
        *(undefined1 *)(param_1[2] + (longlong)*(int *)((longlong)param_1 + 0xc)) = 0;
        *(undefined1 *)(param_1[2] + 1 + (longlong)*(int *)((longlong)param_1 + 0xc)) = 0;
        *(byte *)((longlong)param_1 + 9) = *(byte *)((longlong)param_1 + 9) | 2;
        *(undefined1 *)((longlong)param_1 + 10) = uVar9;
      }
    }
  }
  if (param_3 <= (longlong)uVar11) {
    return 0;
  }
  if (param_1[5] == 0) {
    return 0x12;
  }
  lVar3 = *(longlong *)(param_1[5] + 0x160);
joined_r0x00014000dc66:
  if (lVar3 != 0) {
    *(undefined4 *)(lVar3 + 0x18) = 0x12;
    *(int *)(lVar3 + 0x30) = *(int *)(lVar3 + 0x30) + 1;
  }
  return 0x12;
}

