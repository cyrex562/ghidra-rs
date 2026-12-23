
/* WARNING: Unknown calling convention */

int float_to_int_clamped(double d)

{
  int iVar1;
  
  iVar1 = 1000;
  if ((d <= 1000.0) && (iVar1 = -1000, -1000.0 <= d)) {
    iVar1 = (int)d;
  }
  return iVar1;
}

