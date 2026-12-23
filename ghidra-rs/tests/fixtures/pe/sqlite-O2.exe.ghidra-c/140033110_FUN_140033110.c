
ulonglong FUN_140033110(ulonglong *param_1,byte param_2)

{
  ulonglong uVar1;
  bool bVar2;
  ushort uVar3;
  uint uVar4;
  undefined8 uVar5;
  ulonglong uVar6;
  int iVar7;
  undefined8 *puVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  byte local_58;
  undefined1 auStack_57 [15];
  undefined4 local_48;
  ulonglong local_44;
  undefined2 local_3c;
  
  uVar3 = (ushort)param_1[1];
  if ((uVar3 & 0x12) != 0) {
    if (((uVar3 & 0x4000) != 0) &&
       ((iVar7 = (int)*param_1 + *(int *)((longlong)param_1 + 0xc),
        iVar7 != 0 && SCARRY4((int)*param_1,*(int *)((longlong)param_1 + 0xc)) == iVar7 < 0 ||
        (iVar7 = 1, (uVar3 & 0x10) != 0)))) {
      uVar5 = FUN_140032d90((longlong *)param_1,iVar7,1);
      if ((int)uVar5 != 0) {
        return 0;
      }
      FUN_1400d1de0((undefined1 (*) [16])((longlong)*(int *)((longlong)param_1 + 0xc) + param_1[2]),
                    0,(longlong)(int)*param_1);
      *(int *)((longlong)param_1 + 0xc) = *(int *)((longlong)param_1 + 0xc) + (int)*param_1;
      uVar3 = (ushort)param_1[1] & 0xbdff;
    }
    *(ushort *)(param_1 + 1) = uVar3 | 2;
    if ((param_2 & 0xf7) != *(byte *)((longlong)param_1 + 10)) {
      FUN_140033500((longlong *)param_1,param_2 & 0xf7);
    }
    if ((((param_2 & 8) != 0) && ((param_1[2] & 1) != 0)) &&
       (uVar5 = FUN_14000d550((longlong *)param_1), (int)uVar5 != 0)) {
      return 0;
    }
    if ((param_1[1] & 0x202) == 2) {
      FUN_140033b70((longlong *)param_1);
    }
    goto LAB_14003333b;
  }
  if ((int)param_1[4] < 0x20) {
    uVar5 = FUN_140032d90((longlong *)param_1,0x20,0);
    if ((int)uVar5 != 0) {
      *(undefined1 *)((longlong)param_1 + 10) = 0;
      goto LAB_14003333b;
    }
    puVar8 = (undefined8 *)param_1[2];
    if ((param_1[1] & 4) == 0) goto LAB_140033212;
LAB_140033250:
    uVar1 = *param_1;
    uVar6 = -uVar1;
    if ((longlong)-uVar1 < 0) {
      uVar6 = uVar1;
    }
    local_44._0_2_ = (ushort)(byte)local_44;
    lVar11 = 0x1400000000;
    lVar10 = 0x14;
    do {
      lVar9 = lVar10;
      lVar11 = lVar11 + -0x100000000;
      auStack_57[lVar9 + -1] = (char)uVar6 + (char)(uVar6 / 10) * -10 | 0x30;
      lVar10 = lVar9 + -1;
      bVar2 = 9 < uVar6;
      uVar6 = uVar6 / 10;
    } while (bVar2);
    if ((longlong)uVar1 < 0) {
      lVar10 = lVar9 + -2;
      auStack_57[(lVar11 >> 0x20) + -1] = 0x2d;
    }
    FUN_1400d2d90(puVar8,(undefined8 *)(auStack_57 + (int)lVar10),0x15 - (longlong)(int)lVar10);
  }
  else {
    puVar8 = (undefined8 *)param_1[3];
    param_1[2] = (ulonglong)puVar8;
    *(ushort *)(param_1 + 1) = uVar3 & 0x2d;
    if ((uVar3 & 4) != 0) goto LAB_140033250;
LAB_140033212:
    _local_58 = 0;
    local_48 = 0x20;
    local_44 = 0;
    local_3c = 0;
    auStack_57._7_8_ = puVar8;
    FUN_1400058e0();
    *(undefined1 *)((longlong)puVar8 + (local_44 >> 0x20)) = 0;
  }
  uVar4 = FUN_1400d1d60(param_1[2]);
  *(uint *)((longlong)param_1 + 0xc) = uVar4 & 0x3fffffff;
  *(undefined1 *)((longlong)param_1 + 10) = 1;
  *(ushort *)(param_1 + 1) = (ushort)param_1[1] | 0x202;
  if (param_2 != 1) {
    FUN_140033500((longlong *)param_1,param_2);
  }
LAB_14003333b:
  if (*(byte *)((longlong)param_1 + 10) == (param_2 & 0xf7)) {
    return param_1[2];
  }
  return 0;
}

