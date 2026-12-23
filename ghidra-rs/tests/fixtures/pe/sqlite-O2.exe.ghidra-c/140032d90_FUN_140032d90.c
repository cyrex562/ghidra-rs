
undefined8 FUN_140032d90(longlong *param_1,int param_2,int param_3)

{
  ushort uVar1;
  undefined8 *puVar2;
  longlong lVar3;
  uint uVar4;
  int iVar5;
  undefined8 *puVar6;
  bool bVar7;
  
  if (param_3 == 0 || (int)param_1[4] < 1) {
    if (0 < (int)param_1[4]) {
      puVar6 = (undefined8 *)param_1[3];
      goto LAB_140032dec;
    }
    goto LAB_140032e5d;
  }
  puVar2 = (undefined8 *)param_1[2];
  puVar6 = (undefined8 *)param_1[3];
  if (puVar2 == puVar6) {
    if (param_1[5] == 0) {
      puVar6 = (undefined8 *)FUN_140002de0((longlong)puVar2,(longlong)param_2);
      param_1[3] = (longlong)puVar6;
      if (puVar6 == (undefined8 *)0x0) {
        lVar3 = param_1[2];
        if (lVar3 == 0) {
          puVar6 = (undefined8 *)0x0;
        }
        else {
          if (DAT_14011ca28 != 0) {
            iVar5 = (*DAT_14011ca60)(lVar3);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(lVar3);
          puVar6 = (undefined8 *)param_1[3];
        }
      }
    }
    else {
      puVar6 = FUN_140032fe0(param_1[5],puVar2,(longlong)param_2);
      param_1[3] = (longlong)puVar6;
    }
    param_1[2] = (longlong)puVar6;
    bVar7 = true;
  }
  else {
LAB_140032dec:
    lVar3 = param_1[5];
    if (lVar3 == 0) {
LAB_140032e2c:
      if (puVar6 != (undefined8 *)0x0) {
        if (DAT_14011ca28 != 0) {
          iVar5 = (*DAT_14011ca60)(puVar6);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar6);
      }
    }
    else if (*(longlong *)(lVar3 + 0x300) == 0) {
      if (*(undefined8 **)(lVar3 + 0x1f0) <= puVar6) goto LAB_140032e2c;
      if (puVar6 < *(undefined8 **)(lVar3 + 0x1e0)) {
        if (puVar6 < *(undefined8 **)(lVar3 + 0x1e8)) goto LAB_140032e2c;
        *puVar6 = *(undefined8 *)(lVar3 + 0x1c8);
        *(undefined8 **)(lVar3 + 0x1c8) = puVar6;
      }
      else {
        *puVar6 = *(undefined8 *)(lVar3 + 0x1d8);
        *(undefined8 **)(lVar3 + 0x1d8) = puVar6;
      }
    }
    else {
      FUN_14001cf80(lVar3,(ulonglong)puVar6);
    }
LAB_140032e5d:
    if (param_1[5] == 0) {
      puVar6 = (undefined8 *)FUN_140002c10((longlong)param_2);
    }
    else {
      puVar6 = FUN_14001cfd0(param_1[5],(longlong)param_2);
    }
    param_1[3] = (longlong)puVar6;
    bVar7 = param_3 == 0;
  }
  if (puVar6 == (undefined8 *)0x0) {
    if ((*(byte *)((longlong)param_1 + 9) & 0x24) == 0) {
      *(undefined2 *)(param_1 + 1) = 1;
    }
    else {
      FUN_140032c20(param_1);
    }
    param_1[2] = 0;
    *(undefined4 *)(param_1 + 4) = 0;
    return 7;
  }
  lVar3 = param_1[5];
  if ((lVar3 != 0) && (puVar6 < *(undefined8 **)(lVar3 + 0x1f0))) {
    uVar4 = 0x80;
    if (*(undefined8 **)(lVar3 + 0x1e0) <= puVar6) goto LAB_140032ec2;
    if (*(undefined8 **)(lVar3 + 0x1e8) <= puVar6) {
      uVar4 = (uint)*(ushort *)(lVar3 + 0x1a6);
      goto LAB_140032ec2;
    }
  }
  uVar4 = (*DAT_14011ca60)(puVar6);
LAB_140032ec2:
  *(uint *)(param_1 + 4) = uVar4;
  if ((!bVar7) && ((undefined8 *)param_1[2] != (undefined8 *)0x0)) {
    FUN_1400d2d90((undefined8 *)param_1[3],(undefined8 *)param_1[2],
                  (longlong)*(int *)((longlong)param_1 + 0xc));
  }
  uVar1 = *(ushort *)(param_1 + 1);
  if ((uVar1 & 0x400) != 0) {
    (*(code *)param_1[6])(param_1[2]);
    uVar1 = *(ushort *)(param_1 + 1);
  }
  param_1[2] = param_1[3];
  *(ushort *)(param_1 + 1) = uVar1 & 0xe3ff;
  return 0;
}

