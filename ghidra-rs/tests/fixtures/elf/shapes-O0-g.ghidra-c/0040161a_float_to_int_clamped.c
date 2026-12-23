
int float_to_int_clamped(double d)

{
  int iVar1;
  double d_local;
  
  if (d <= 1000.0) {
    if (-1000.0 <= d) {
      iVar1 = (int)d;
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

