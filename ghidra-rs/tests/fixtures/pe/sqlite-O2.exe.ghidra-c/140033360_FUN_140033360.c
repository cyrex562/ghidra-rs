
undefined8 FUN_140033360(ulonglong *param_1,char param_2,char param_3)

{
  undefined8 *puVar1;
  ulonglong uVar2;
  bool bVar3;
  ushort uVar4;
  ulonglong uVar5;
  uint uVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  undefined1 local_58 [8];
  undefined8 *local_50;
  undefined4 local_48;
  ulonglong local_44;
  undefined2 local_3c;
  
  if ((int)param_1[4] < 0x20) {
    uVar7 = FUN_140032d90((longlong *)param_1,0x20,0);
    if ((int)uVar7 != 0) {
      *(undefined1 *)((longlong)param_1 + 10) = 0;
      return 7;
    }
    puVar1 = (undefined8 *)param_1[2];
    uVar4 = (ushort)param_1[1];
    uVar5 = local_44;
  }
  else {
    puVar1 = (undefined8 *)param_1[3];
    param_1[2] = (ulonglong)puVar1;
    uVar4 = (ushort)param_1[1];
    *(ushort *)(param_1 + 1) = uVar4 & 0x2d;
    uVar5 = local_44;
  }
  if ((uVar4 & 4) == 0) {
    local_58 = (undefined1  [8])0x0;
    local_48 = 0x20;
    local_44 = 0;
    local_3c = 0;
    local_50 = puVar1;
    FUN_1400058e0();
    *(undefined1 *)((longlong)puVar1 + (local_44 >> 0x20)) = 0;
  }
  else {
    uVar2 = *param_1;
    uVar8 = -uVar2;
    if ((longlong)-uVar2 < 0) {
      uVar8 = uVar2;
    }
    local_44._2_6_ = (undefined6)(uVar5 >> 0x10);
    local_44._0_2_ = (ushort)(byte)uVar5;
    lVar11 = 0x1400000000;
    lVar10 = 0x14;
    do {
      lVar9 = lVar10;
      lVar11 = lVar11 + -0x100000000;
      local_58[lVar9] = (char)uVar8 + (char)(uVar8 / 10) * -10 | 0x30;
      lVar10 = lVar9 + -1;
      bVar3 = 9 < uVar8;
      uVar8 = uVar8 / 10;
    } while (bVar3);
    if ((longlong)uVar2 < 0) {
      lVar10 = lVar9 + -2;
      local_58[lVar11 >> 0x20] = 0x2d;
    }
    FUN_1400d2d90(puVar1,(undefined8 *)(local_58 + (longlong)(int)lVar10 + 1),
                  0x15 - (longlong)(int)lVar10);
  }
  uVar6 = FUN_1400d1d60(param_1[2]);
  *(uint *)((longlong)param_1 + 0xc) = uVar6 & 0x3fffffff;
  *(undefined1 *)((longlong)param_1 + 10) = 1;
  uVar4 = (ushort)param_1[1] & 0xffd3;
  if (param_3 == '\0') {
    uVar4 = (ushort)param_1[1];
  }
  *(ushort *)(param_1 + 1) = uVar4 | 0x202;
  if (param_2 != '\x01') {
    FUN_140033500((longlong *)param_1,param_2);
  }
  return 0;
}

