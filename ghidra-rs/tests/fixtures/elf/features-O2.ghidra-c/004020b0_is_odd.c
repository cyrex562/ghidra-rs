
undefined8 is_odd(int param_1)

{
  undefined8 uVar1;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar1 = is_even(param_1 + -1);
  return uVar1;
}

