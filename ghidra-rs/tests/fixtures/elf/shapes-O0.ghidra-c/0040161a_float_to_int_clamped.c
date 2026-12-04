
int float_to_int_clamped(double param_1)

{
  int iVar1;
  
  if (param_1 <= 1000.0) {
    if (-1000.0 <= param_1) {
      iVar1 = (int)param_1;
    }
    else {
      iVar1 = -1000;
    }
  }
  else {
    iVar1 = 1000;
  }
  return iVar1;
}

