
undefined8 * FUN_1400b0080(longlong param_1,char *param_2)

{
  undefined8 *puVar1;
  
  if (*(ushort *)(param_1 + 0x1a4) < 0xa8) {
    if (*(int *)(param_1 + 0x1a0) == 0) {
      *(int *)(param_1 + 0x1b4) = *(int *)(param_1 + 0x1b4) + 1;
LAB_1400b00f3:
      puVar1 = (undefined8 *)FUN_14001d200(param_1,0xa8);
      if (puVar1 != (undefined8 *)0x0) goto LAB_1400b010e;
    }
    else if (*(char *)(param_1 + 99) == '\0') goto LAB_1400b00f3;
    if (param_2 != (char *)0x0) {
      FUN_14004fd70(param_1,param_2);
    }
    puVar1 = (undefined8 *)0x0;
  }
  else {
    puVar1 = *(undefined8 **)(param_1 + 0x1c8);
    if (puVar1 == (undefined8 *)0x0) {
      puVar1 = *(undefined8 **)(param_1 + 0x1c0);
      if (puVar1 == (undefined8 *)0x0) {
        *(int *)(param_1 + 0x1b8) = *(int *)(param_1 + 0x1b8) + 1;
        goto LAB_1400b00f3;
      }
      *(undefined8 *)(param_1 + 0x1c0) = *puVar1;
    }
    else {
      *(undefined8 *)(param_1 + 0x1c8) = *puVar1;
    }
    *(int *)(param_1 + 0x1b0) = *(int *)(param_1 + 0x1b0) + 1;
LAB_1400b010e:
    *puVar1 = 0x400000001;
    puVar1[2] = 0;
    puVar1[3] = 0;
    puVar1[4] = 0;
    puVar1[1] = param_2;
  }
  return puVar1;
}

