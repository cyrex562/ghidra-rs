
undefined8 is_even(int param_1)

{
  undefined8 uVar1;
  
  if (param_1 == 0) {
    return 1;
  }
  uVar1 = is_odd(param_1 + -1);
  return uVar1;
}

