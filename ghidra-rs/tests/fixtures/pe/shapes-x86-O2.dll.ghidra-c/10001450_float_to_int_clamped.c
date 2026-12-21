
int __cdecl float_to_int_clamped(double param_1)

{
  int iVar1;
  
                    /* 0x1450  14  float_to_int_clamped */
  iVar1 = 1000;
  if ((param_1 <= 1000.0) && (iVar1 = -1000, -1000.0 <= param_1)) {
    iVar1 = (int)param_1;
  }
  return iVar1;
}

