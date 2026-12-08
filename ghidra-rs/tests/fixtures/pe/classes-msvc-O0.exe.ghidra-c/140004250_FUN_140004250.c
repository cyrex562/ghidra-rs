
void FUN_140004250(longlong *param_1,longlong param_2,longlong param_3,longlong param_4)

{
  undefined8 uVar1;
  
  uVar1 = FUN_140004420(param_1);
  FUN_140002550();
  if (*param_1 != 0) {
    FUN_140002560();
    FUN_140004ac0(uVar1,(void *)*param_1,param_1[2] - *param_1 >> 2);
  }
  *param_1 = param_2;
  param_1[1] = param_2 + param_3 * 4;
  param_1[2] = param_2 + param_4 * 4;
  return;
}

