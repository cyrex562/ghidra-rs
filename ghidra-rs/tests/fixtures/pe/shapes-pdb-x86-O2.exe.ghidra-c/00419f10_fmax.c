
double __cdecl fmax(double param_1,double param_2)

{
  uint uStack_14;
  uint uStack_c;
  
  if (NAN(param_1)) {
    return param_2;
  }
  if (!NAN(param_2)) {
    uStack_c = (uint)((ulonglong)param_1 >> 0x20);
    uStack_14 = (uint)((ulonglong)param_2 >> 0x20);
    if (-1 < (int)(uStack_14 ^ uStack_c)) {
      if (param_1 < param_2) {
        return param_2;
      }
      return param_1;
    }
    if ((longlong)param_1 < 0) {
      return param_2;
    }
  }
  return param_1;
}

