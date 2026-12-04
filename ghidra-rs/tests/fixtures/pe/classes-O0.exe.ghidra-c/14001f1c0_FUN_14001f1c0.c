
double FUN_14001f1c0(double param_1)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (uVar1 < 0x433) {
    dVar2 = ABS(param_1);
    if (0x3fd < uVar1) {
      dVar3 = (dVar2 + 4503599627370496.0 + -4503599627370496.0) - dVar2;
      if (dVar3 <= 0.5) {
        dVar2 = dVar2 + dVar3;
        if (dVar3 <= -0.5) {
          dVar2 = dVar2 + 1.0;
        }
      }
      else {
        dVar2 = dVar2 + dVar3 + -1.0;
      }
      if ((longlong)param_1 < 0) {
        return -dVar2;
      }
      return dVar2;
    }
    param_1 = param_1 * 0.0;
  }
  return param_1;
}

