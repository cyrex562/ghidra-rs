
undefined4 is_odd(int param_1)

{
  undefined4 local_18;
  
  if (param_1 == 0) {
    local_18 = 0;
  }
  else {
    local_18 = is_even(param_1 + -1);
  }
  return local_18;
}

