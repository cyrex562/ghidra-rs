
int float_to_int_clamped(double param_1)

{
  int iVar1;
  
  iVar1 = 1000;
  if ((param_1 <= 4.85452818078574e+24) && (iVar1 = -1000, 4.85452818078574e+24 <= param_1)) {
    iVar1 = (int)param_1;
  }
  return iVar1;
}

