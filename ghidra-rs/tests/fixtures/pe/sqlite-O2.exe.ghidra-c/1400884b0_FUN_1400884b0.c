
undefined1 FUN_1400884b0(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  longlong lVar4;
  undefined8 *puVar5;
  longlong lVar6;
  ulonglong uVar7;
  undefined1 uVar8;
  
  lVar1 = *(longlong *)(param_2 + 0x28);
  if (*param_1 == 0) {
    puVar3 = (undefined8 *)FUN_140002c10(0x68);
  }
  else {
    puVar3 = FUN_14001cfd0(*param_1,0x68);
  }
  if (puVar3 == (undefined8 *)0x0) {
    *(undefined8 *)(param_2 + 0x20) = 0;
    uVar8 = 7;
  }
  else {
    puVar3[10] = 0;
    puVar3[0xb] = 0;
    puVar3[8] = 0;
    puVar3[9] = 0;
    puVar3[6] = 0;
    puVar3[7] = 0;
    puVar3[4] = 0;
    puVar3[5] = 0;
    puVar3[2] = 0;
    puVar3[3] = 0;
    *puVar3 = 0;
    puVar3[1] = 0;
    puVar3[0xc] = 0;
    *(undefined8 **)(param_2 + 0x20) = puVar3;
    *(undefined4 *)((longlong)puVar3 + 0x2c) = 1;
    puVar2 = *(undefined8 **)(param_2 + 0x18);
    lVar6 = *param_1;
    if (puVar2 == (undefined8 *)0x0) {
      puVar5 = (undefined8 *)FUN_140011980();
    }
    else {
      lVar4 = FUN_1400d1d60((longlong)puVar2);
      uVar7 = lVar4 + 1;
      if (lVar6 == 0) {
        puVar5 = (undefined8 *)FUN_140002c10(uVar7);
      }
      else {
        puVar5 = FUN_14001cfd0(lVar6,uVar7);
      }
      if (puVar5 == (undefined8 *)0x0) {
        puVar5 = (undefined8 *)0x0;
      }
      else {
        FUN_1400d2d90(puVar5,puVar2,uVar7);
      }
    }
    *puVar3 = puVar5;
    do {
      lVar6 = lVar1;
      lVar1 = *(longlong *)(lVar6 + 0x50);
    } while (lVar1 != 0);
    FUN_140088f80(param_1,*(uint **)(lVar6 + 0x20),(undefined2 *)((longlong)puVar3 + 0x36),
                  puVar3 + 1);
    *(undefined2 *)((longlong)puVar3 + 0x34) = 0xffff;
    *(undefined2 *)((longlong)puVar3 + 0x3a) = 200;
    *(byte *)((longlong)puVar3 + 0x31) = *(byte *)((longlong)puVar3 + 0x31) | 0x42;
    uVar8 = (int)param_1[6] != 0;
  }
  return uVar8;
}

