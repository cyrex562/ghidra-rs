
float FUN_00414e30(float param_1,float param_2)

{
  if (NAN(param_1)) {
    return param_2;
  }
  if (!NAN(param_2)) {
    if ((int)((uint)param_2 ^ (uint)param_1) < 0) {
      if ((int)param_1 < 0) {
        param_1 = param_2;
      }
      return param_1;
    }
    if (param_1 < param_2) {
      param_1 = param_2;
    }
  }
  return param_1;
}

