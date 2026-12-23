
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* float_to_int_clamped */

int __cdecl float_to_int_clamped(double param_1)

{
  int iVar1;
  
  iVar1 = 1000;
  if ((param_1 <= _DAT_00000088) && (iVar1 = -1000, _DAT_00000090 <= param_1)) {
    iVar1 = (int)param_1;
  }
  return iVar1;
}

