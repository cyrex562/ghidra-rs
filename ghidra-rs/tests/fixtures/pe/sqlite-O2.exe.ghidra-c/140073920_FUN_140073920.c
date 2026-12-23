
longlong FUN_140073920(longlong *param_1,longlong param_2,int *param_3,int *param_4,
                      undefined8 *param_5)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  
  if (param_2 == 0) {
    if (param_3 != (int *)0x0) {
      FUN_140055d40(*param_1,param_3);
    }
    if (param_4 == (int *)0x0) {
      return 0;
    }
    FUN_140055d40(*param_1,param_4);
    return 0;
  }
  *(int **)(param_2 + 0x10) = param_3;
  *(int **)(param_2 + 0x18) = param_4;
  if (param_5 == (undefined8 *)0x0) {
    return param_2;
  }
  puVar1 = (undefined8 *)*param_5;
  if (puVar1 != (undefined8 *)0x0) {
    uVar3 = (ulonglong)*(uint *)(param_5 + 1);
    puVar2 = FUN_14001cfd0(*param_1,uVar3 + 1);
    if (puVar2 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar2,puVar1,uVar3);
      *(undefined1 *)((longlong)puVar2 + uVar3) = 0;
      goto LAB_1400739b0;
    }
  }
  puVar2 = (undefined8 *)0x0;
LAB_1400739b0:
  *(undefined8 **)(param_2 + 8) = puVar2;
  return param_2;
}

