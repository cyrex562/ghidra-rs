
long doubleToInt64(double param_1)

{
  long lVar1;
  long lVar2;
  
  lVar1 = 0x7fffffffffffffff;
  if (param_1 < 9.223372036854776e+18) {
    lVar1 = (long)param_1;
  }
  lVar2 = -0x8000000000000000;
  if (-9.223372036854776e+18 < param_1) {
    lVar2 = lVar1;
  }
  return lVar2;
}

