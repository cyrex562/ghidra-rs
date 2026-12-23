
void FUN_140062460(longlong param_1,int param_2,byte *param_3)

{
  uint uVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  uint local_34;
  
  if (param_3 == (byte *)0x0) {
    local_34 = 0;
    uVar1 = 0;
  }
  else {
    uVar1 = FUN_1400d1d60((longlong)param_3);
    uVar1 = uVar1 & 0x3fffffff;
    local_34 = 0;
    if (param_2 == 0x9a) {
      uVar2 = FUN_14004f7b0(param_3,&local_34);
      uVar4 = 0;
      if ((int)uVar2 != 0) goto LAB_1400624c8;
    }
  }
  uVar4 = (ulonglong)(uVar1 + 1);
LAB_1400624c8:
  puVar3 = FUN_14001cfd0(param_1,uVar4 + 0x48);
  if (puVar3 != (undefined8 *)0x0) {
    *puVar3 = 0;
    puVar3[1] = 0;
    puVar3[6] = 0;
    puVar3[7] = 0;
    puVar3[4] = 0;
    puVar3[5] = 0;
    puVar3[2] = 0;
    puVar3[3] = 0;
    puVar3[8] = 0;
    *(char *)puVar3 = (char)param_2;
    *(undefined2 *)((longlong)puVar3 + 0x32) = 0xffff;
    if ((int)uVar4 == 0) {
      *(uint *)((longlong)puVar3 + 4) = (uint)(local_34 == 0) * 0x10000000 + 0x10800400;
      *(uint *)(puVar3 + 1) = local_34;
    }
    else {
      puVar5 = puVar3 + 9;
      puVar3[1] = puVar5;
      if (uVar1 == 0) {
        uVar4 = 0;
      }
      else {
        uVar4 = (ulonglong)uVar1;
        FUN_1400d2d90(puVar5,(undefined8 *)param_3,uVar4);
      }
      *(undefined1 *)((longlong)puVar5 + uVar4) = 0;
    }
    *(undefined4 *)(puVar3 + 5) = 1;
  }
  return;
}

