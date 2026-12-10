
undefined4 is_even(int param_1)

{
  undefined4 local_18;
  
  if (param_1 == 0) {
    local_18 = 1;
  }
  else {
    local_18 = is_odd(param_1 + -1);
  }
  return local_18;
}

