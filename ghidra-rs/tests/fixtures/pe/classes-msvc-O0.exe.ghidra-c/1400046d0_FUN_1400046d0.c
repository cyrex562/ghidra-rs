
void FUN_1400046d0(longlong *param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_140004420(param_1);
  FUN_140002550();
  if (*param_1 != 0) {
    FUN_140002560();
    FUN_140004ac0(uVar1,(void *)*param_1,param_1[2] - *param_1 >> 2);
    *param_1 = 0;
    param_1[1] = 0;
    param_1[2] = 0;
  }
  return;
}

