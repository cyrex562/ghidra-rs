
undefined8 * FUN_14006fa50(longlong param_1,undefined8 *param_2,longlong param_3,int param_4)

{
  byte bVar1;
  bool bVar2;
  byte *pbVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  byte *pbVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  undefined8 *puVar10;
  
  if (param_1 == 0) {
    puVar5 = (undefined8 *)FUN_140002c10(0x60);
  }
  else {
    puVar5 = FUN_14001cfd0(param_1,0x60);
  }
  if (puVar5 == (undefined8 *)0x0) {
    if (param_2 != (undefined8 *)0x0) {
      FUN_140050200(param_1,param_2,1);
    }
  }
  else {
    *(undefined8 *)((longlong)puVar5 + 0x12) = 0;
    *(undefined8 *)((longlong)puVar5 + 0x1a) = 0;
    *(undefined8 *)((longlong)puVar5 + 2) = 0;
    *(undefined8 *)((longlong)puVar5 + 10) = 0;
    puVar5[10] = 0;
    puVar5[0xb] = 0;
    *(undefined8 *)((longlong)puVar5 + 0x42) = 0;
    *(undefined8 *)((longlong)puVar5 + 0x4a) = 0;
    *(undefined8 *)((longlong)puVar5 + 0x32) = 0;
    *(undefined8 *)((longlong)puVar5 + 0x3a) = 0;
    *(undefined8 *)((longlong)puVar5 + 0x22) = 0;
    *(undefined8 *)((longlong)puVar5 + 0x2a) = 0;
    *(undefined2 *)puVar5 = 0xb89;
    puVar5[2] = param_2;
    uVar7 = (param_4 - (int)param_3) + 1;
    puVar4 = (undefined8 *)(param_3 + -1);
    do {
      puVar10 = puVar4;
      uVar7 = uVar7 - 1;
      puVar4 = (undefined8 *)((longlong)puVar10 + 1);
    } while (((&DAT_1400fd560)[*(byte *)((longlong)puVar10 + 1)] & 1) != 0);
    if (0 < (int)uVar7) {
      do {
        if (((&DAT_1400fd560)[*(byte *)((longlong)puVar10 + (ulonglong)uVar7)] & 1) == 0)
        goto LAB_14006fb05;
        uVar8 = uVar7 - 1;
        bVar2 = 0 < (int)uVar7;
        uVar7 = uVar8;
      } while (uVar8 != 0 && bVar2);
      uVar7 = 0;
    }
LAB_14006fb05:
    uVar9 = (ulonglong)(int)uVar7;
    pbVar6 = (byte *)FUN_14001cfd0(param_1,uVar9 + 1);
    if (pbVar6 != (byte *)0x0) {
      FUN_1400d2d90((undefined8 *)pbVar6,(undefined8 *)((longlong)puVar10 + 1),uVar9);
      pbVar6[uVar9] = 0;
      bVar1 = *pbVar6;
      pbVar3 = pbVar6;
      while (bVar1 != 0) {
        if (((&DAT_1400fd560)[bVar1] & 1) != 0) {
          *pbVar3 = 0x20;
        }
        bVar1 = pbVar3[1];
        pbVar3 = pbVar3 + 1;
      }
    }
    puVar5[9] = pbVar6;
  }
  return puVar5;
}

