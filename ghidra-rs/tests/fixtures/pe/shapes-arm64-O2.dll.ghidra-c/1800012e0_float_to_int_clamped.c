
int float_to_int_clamped(double param_1)

{
  int iVar1;
  int iVar2;
  
                    /* 0x12e0  14  float_to_int_clamped */
  iVar1 = -1000;
  if (-1000.0 <= param_1) {
    iVar1 = (int)param_1;
  }
  iVar2 = 1000;
  if (param_1 <= 1000.0) {
    iVar2 = iVar1;
  }
  return iVar2;
}

