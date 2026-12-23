
int float_to_int_clamped(double d)

{
  int iVar1;
  
  iVar1 = 1000;
  if (d <= 1000.0) {
    if (-1000.0 <= d) {
      return (int)d;
    }
    iVar1 = -1000;
  }
  return iVar1;
}

