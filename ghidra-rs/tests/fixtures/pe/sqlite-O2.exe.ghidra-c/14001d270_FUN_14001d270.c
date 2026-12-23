
undefined8 * FUN_14001d270(longlong *param_1)

{
  undefined8 *puVar1;
  ulonglong uVar2;
  
  uVar2 = (ulonglong)((int)param_1[3] + 1);
  if (*param_1 == 0) {
    puVar1 = (undefined8 *)FUN_140002c10(uVar2);
  }
  else {
    puVar1 = FUN_14001cfd0(*param_1,uVar2);
  }
  if (puVar1 == (undefined8 *)0x0) {
    *(undefined1 *)((longlong)param_1 + 0x1c) = 7;
    if (*(int *)((longlong)param_1 + 0x14) != 0) {
      FUN_140005c40(param_1);
    }
  }
  else {
    FUN_1400d2d90(puVar1,(undefined8 *)param_1[1],(ulonglong)((int)param_1[3] + 1));
    *(byte *)((longlong)param_1 + 0x1d) = *(byte *)((longlong)param_1 + 0x1d) | 4;
  }
  param_1[1] = (longlong)puVar1;
  return puVar1;
}

