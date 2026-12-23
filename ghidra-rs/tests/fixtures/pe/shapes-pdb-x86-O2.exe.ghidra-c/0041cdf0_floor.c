
double __cdecl floor(double param_1)

{
  uint uVar1;
  bool bVar2;
  double dVar3;
  uint uStack_14;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (param_1 != 0.0 && uVar1 < 0x433) {
    bVar2 = -1 < (longlong)param_1;
    if (bVar2) {
      dVar3 = param_1 + 4503599627370496.0 + -4503599627370496.0;
    }
    else {
      dVar3 = param_1 + -4503599627370496.0 + 4503599627370496.0;
    }
    if (uVar1 < 0x3ff) {
      param_1 = 0.0;
      if (!bVar2) {
        param_1 = -1.0;
      }
    }
    else {
      dVar3 = dVar3 - param_1;
      param_1 = param_1 + dVar3;
      if (0.0 < dVar3) {
        param_1 = param_1 + -1.0;
      }
    }
  }
  return param_1;
}

