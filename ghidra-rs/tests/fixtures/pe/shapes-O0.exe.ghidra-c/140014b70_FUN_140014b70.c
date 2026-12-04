
double FUN_140014b70(double param_1,double param_2)

{
  if (!NAN(param_1)) {
    if (!NAN(param_2)) {
      if ((longlong)((ulonglong)param_2 ^ (ulonglong)param_1) < 0) {
        if (-1 < (longlong)param_1) {
          param_1 = param_2;
        }
      }
      else if (param_2 <= param_1) {
        param_1 = param_2;
      }
    }
    param_2 = param_1;
  }
  return param_2;
}

