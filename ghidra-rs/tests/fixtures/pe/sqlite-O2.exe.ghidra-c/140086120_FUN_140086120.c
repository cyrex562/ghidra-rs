
undefined8 * FUN_140086120(longlong *param_1,undefined8 *param_2,undefined8 *param_3)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  
  if (param_3 != (undefined8 *)0x0) {
    uVar1 = FUN_1400d1d60((longlong)param_3);
    uVar1 = uVar1 & 0x3fffffff;
    if (uVar1 != 0) {
      puVar2 = FUN_14001cfd0(*param_1,uVar1 + 0x49);
      if (puVar2 != (undefined8 *)0x0) {
        *puVar2 = 0;
        puVar2[1] = 0;
        puVar2[6] = 0;
        puVar2[7] = 0;
        puVar2[4] = 0;
        puVar2[5] = 0;
        puVar2[2] = 0;
        puVar2[3] = 0;
        puVar2[8] = 0;
        *(undefined1 *)puVar2 = 0x70;
        *(undefined2 *)((longlong)puVar2 + 0x32) = 0xffff;
        puVar2[1] = puVar2 + 9;
        FUN_1400d2d90(puVar2 + 9,param_3,uVar1);
        *(undefined1 *)((longlong)puVar2 + uVar1 + 0x48) = 0;
        *(undefined4 *)(puVar2 + 5) = 1;
        puVar2[2] = param_2;
        *(undefined4 *)((longlong)puVar2 + 4) = 0x1100;
        param_2 = puVar2;
      }
    }
  }
  return param_2;
}

