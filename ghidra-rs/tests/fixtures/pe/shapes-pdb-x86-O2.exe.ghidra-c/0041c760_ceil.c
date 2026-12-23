
double __cdecl ceil(double param_1)

{
  uint uVar1;
  double dVar2;
  uint uStack_14;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (param_1 != 0.0 && uVar1 < 0x433) {
    if (-1 < (longlong)param_1) {
      dVar2 = param_1 + 4503599627370496.0 + -4503599627370496.0;
    }
    else {
      dVar2 = param_1 + -4503599627370496.0 + 4503599627370496.0;
    }
    if (uVar1 < 0x3ff) {
      if (-1 < (longlong)param_1) {
        param_1 = 1.0;
      }
      else {
        param_1 = -0.0;
      }
    }
    else {
      dVar2 = dVar2 - param_1;
      param_1 = param_1 + dVar2;
      if (dVar2 < 0.0) {
        param_1 = param_1 + 1.0;
      }
    }
  }
  return param_1;
}

