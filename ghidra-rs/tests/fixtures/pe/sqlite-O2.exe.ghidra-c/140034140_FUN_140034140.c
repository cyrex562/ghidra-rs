
longlong FUN_140034140(double param_1)

{
  longlong lVar1;
  
  lVar1 = 0x7fffffffffffffff;
  if (-9.223372036854776e+18 < param_1) {
    if (param_1 < 9.223372036854776e+18) {
      lVar1 = (longlong)param_1;
    }
    return lVar1;
  }
  return -0x8000000000000000;
}

