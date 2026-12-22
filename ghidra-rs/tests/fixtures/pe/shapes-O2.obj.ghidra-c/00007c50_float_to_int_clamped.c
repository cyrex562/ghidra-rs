
int float_to_int_clamped(double param_1)

{
  int iVar1;
  
  iVar1 = 1000;
  if ((param_1 <= 5.101612469882975e-76) && (iVar1 = -1000, 2.498393869447175e+241 <= param_1)) {
    iVar1 = (int)param_1;
  }
  return iVar1;
}

