
double FUN_1400211c0(double param_1,double param_2)

{
  if (!NAN(param_1)) {
    if (NAN(param_2)) {
      return param_1;
    }
    if ((longlong)((ulonglong)param_2 ^ (ulonglong)param_1) < 0) {
      if (-1 < (longlong)param_1) {
        return param_1;
      }
    }
    else if (param_2 <= param_1) {
      param_2 = param_1;
    }
  }
  return param_2;
}

