
undefined8 FUN_1400a44b0(longlong param_1,char *param_2)

{
  undefined8 uVar1;
  
  uVar1 = 0;
  if ((*param_2 == -0x55) && ((param_2[6] & 8U) == 0)) {
    *(undefined2 *)(param_1 + 0x24) = 0;
    uVar1 = 2;
  }
  return uVar1;
}

