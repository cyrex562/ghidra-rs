
/* WARNING: Removing unreachable block (ram,0x00014002ca90) */

compiler_rt_comparef_Order __cdecl __cmpdf2(double param_1,double param_2)

{
  compiler_rt_comparef_Order *pcVar1;
  
  if (0x7ff0000000000000 < (ulonglong)ABS(param_2) || 0x7ff0000000000000 < (ulonglong)ABS(param_1))
  {
    return gt;
  }
  if (ABS(param_2) == 0.0 && ABS(param_1) == 0.0) {
    pcVar1 = &DAT_1400600d8;
    goto LAB_14002cac7;
  }
  if ((longlong)((ulonglong)param_2 & (ulonglong)param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14002cad1;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14002cad1:
    pcVar1 = &DAT_1400600f8;
    if (param_1 == param_2) {
      pcVar1 = &DAT_1400600d8;
    }
    if ((pcVar1[1] & gt) == eq) {
      return gt;
    }
    goto LAB_14002cac7;
  }
  pcVar1 = &DAT_1400600e8;
LAB_14002cac7:
  return *pcVar1;
}

