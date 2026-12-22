
long doubleToInt64(double param_1)

{
  long lVar1;
  
  if (param_1 <= -9.223372036854776e+18) {
    lVar1 = -0x8000000000000000;
  }
  else {
    lVar1 = 0x7fffffffffffffff;
    if (param_1 < 9.223372036854776e+18) {
      return (long)param_1;
    }
  }
  return lVar1;
}

