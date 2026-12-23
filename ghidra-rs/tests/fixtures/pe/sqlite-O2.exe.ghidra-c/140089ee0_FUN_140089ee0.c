
undefined8 FUN_140089ee0(char *param_1,int *param_2)

{
  undefined8 uVar1;
  int local_14;
  
  uVar1 = 0;
  if (param_1 != (char *)0x0) {
    while ((param_1[5] & 4U) == 0) {
      if (*param_1 != -0x53) {
        if (*param_1 != -0x54) {
          return 0;
        }
        local_14 = 0;
        uVar1 = FUN_140089ee0(*(char **)(param_1 + 0x10),&local_14);
        if ((int)uVar1 == 0) {
          return 0;
        }
        *param_2 = -local_14;
        goto LAB_140089f50;
      }
      param_1 = *(char **)(param_1 + 0x10);
      if (param_1 == (char *)0x0) {
        return 0;
      }
    }
    *param_2 = *(int *)(param_1 + 8);
LAB_140089f50:
    uVar1 = 1;
  }
  return uVar1;
}

