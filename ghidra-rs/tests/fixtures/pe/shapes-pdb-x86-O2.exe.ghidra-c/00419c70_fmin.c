
double __cdecl fmin(double param_1,double param_2)

{
  double dVar1;
  uint uStack_14;
  uint uStack_c;
  
  if (!NAN(param_1)) {
    dVar1 = param_1;
    if (!NAN(param_2)) {
      uStack_c = (uint)((ulonglong)param_1 >> 0x20);
      uStack_14 = (uint)((ulonglong)param_2 >> 0x20);
      if ((int)(uStack_14 ^ uStack_c) < 0) {
        dVar1 = param_1;
        if (-1 < (longlong)param_1) {
          dVar1 = param_2;
        }
      }
      else {
        dVar1 = param_1;
        if (param_2 <= param_1) {
          dVar1 = param_2;
        }
      }
    }
    param_2 = dVar1;
  }
  return param_2;
}

