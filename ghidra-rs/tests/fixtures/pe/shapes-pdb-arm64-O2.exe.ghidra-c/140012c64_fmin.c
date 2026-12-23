
double fmin(double param_1,double param_2)

{
  bool bVar1;
  double dVar2;
  
  dVar2 = param_2;
  if (!NAN(param_1)) {
    if (NAN(param_2)) {
      return param_1;
    }
    if ((longlong)((ulonglong)param_2 ^ (ulonglong)param_1) < 0) {
      bVar1 = (longlong)param_1 < 0;
    }
    else {
      bVar1 = param_1 < param_2;
    }
    dVar2 = param_1;
    if (!bVar1) {
      dVar2 = param_2;
    }
  }
  return dVar2;
}

