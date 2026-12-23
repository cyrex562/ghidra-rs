
undefined8 * FUN_14001cfd0(longlong param_1,ulonglong param_2)

{
  undefined8 *puVar1;
  
  if (*(ushort *)(param_1 + 0x1a4) < param_2) {
    if (*(int *)(param_1 + 0x1a0) == 0) {
      *(int *)(param_1 + 0x1b4) = *(int *)(param_1 + 0x1b4) + 1;
    }
    else if (*(char *)(param_1 + 99) != '\0') {
      return (undefined8 *)0x0;
    }
    puVar1 = (undefined8 *)FUN_14001d200(param_1,param_2);
    return puVar1;
  }
  if (param_2 < 0x81) {
    puVar1 = *(undefined8 **)(param_1 + 0x1d8);
    if (puVar1 != (undefined8 *)0x0) {
      *(undefined8 *)(param_1 + 0x1d8) = *puVar1;
      goto LAB_14001d067;
    }
    puVar1 = *(undefined8 **)(param_1 + 0x1d0);
    if (puVar1 != (undefined8 *)0x0) {
      *(undefined8 *)(param_1 + 0x1d0) = *puVar1;
      goto LAB_14001d067;
    }
  }
  puVar1 = *(undefined8 **)(param_1 + 0x1c8);
  if (puVar1 == (undefined8 *)0x0) {
    puVar1 = *(undefined8 **)(param_1 + 0x1c0);
    if (puVar1 == (undefined8 *)0x0) {
      *(int *)(param_1 + 0x1b8) = *(int *)(param_1 + 0x1b8) + 1;
      puVar1 = (undefined8 *)FUN_14001d200(param_1,param_2);
      return puVar1;
    }
    *(undefined8 *)(param_1 + 0x1c0) = *puVar1;
  }
  else {
    *(undefined8 *)(param_1 + 0x1c8) = *puVar1;
  }
LAB_14001d067:
  *(int *)(param_1 + 0x1b0) = *(int *)(param_1 + 0x1b0) + 1;
  return puVar1;
}

