
undefined8 FUN_140001560(double param_1,double param_2)

{
  if (param_1 < param_2) {
    return 0xffffffff;
  }
  if (param_1 <= param_2) {
    if (param_1 == param_2) {
      return 0;
    }
    return 2;
  }
  return 1;
}

