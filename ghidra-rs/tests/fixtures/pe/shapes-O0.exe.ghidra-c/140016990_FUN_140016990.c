
double FUN_140016990(double param_1)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  dVar2 = param_1;
  if (param_1 != 0.0 && uVar1 < 0x433) {
    if ((longlong)param_1 < 0) {
      dVar3 = param_1 + -4503599627370496.0 + 4503599627370496.0;
    }
    else {
      dVar3 = param_1 + 4503599627370496.0 + -4503599627370496.0;
    }
    if (uVar1 < 0x3ff) {
      dVar2 = 0.0;
      if ((longlong)param_1 < 0) {
        return -1.0;
      }
    }
    else {
      dVar2 = param_1 + (dVar3 - param_1);
      if (0.0 < dVar3 - param_1) {
        return dVar2 + -1.0;
      }
    }
  }
  return dVar2;
}

