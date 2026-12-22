
long div64(long param_1,long param_2)

{
  if (param_2 == 0) {
    param_1 = 0;
  }
  else {
    param_1 = param_1 / param_2;
    if (param_2 == 0) {
      trap(7);
    }
  }
  return param_1;
}

