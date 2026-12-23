
double FUN_14001485c(double param_1)

{
  bool bVar1;
  ulonglong uVar2;
  double dVar3;
  
  if ((param_1 != 0.0) && (uVar2 = (ulonglong)param_1 >> 0x34 & 0x7ff, uVar2 < 0x433)) {
    dVar3 = param_1 + 4503599627370496.0 + -4503599627370496.0;
    if (0x7fffffffffffffff < (ulonglong)param_1) {
      dVar3 = param_1 + -4503599627370496.0 + 4503599627370496.0;
    }
    dVar3 = dVar3 - param_1;
    if (uVar2 < 0x3ff) {
      bVar1 = 0x7fffffffffffffff < (ulonglong)param_1;
      param_1 = 0.0;
      if (bVar1) {
        param_1 = -1.0;
      }
    }
    else {
      param_1 = param_1 + dVar3;
      if (0.0 < dVar3) {
        param_1 = param_1 + -1.0;
      }
    }
  }
  return param_1;
}

