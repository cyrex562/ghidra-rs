
int float_to_int_clamped(double param_1)

{
  int iVar1;
  
  iVar1 = 1000;
  if (param_1 <= 1000.0) {
    if (-1000.0 <= param_1) {
      return (int)param_1;
    }
    iVar1 = -1000;
  }
  return iVar1;
}

