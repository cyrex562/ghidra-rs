
compiler_rt_comparef_Order __cdecl __gedf2(double param_1,double param_2)

{
  compiler_rt_comparef_Order *pcVar1;
  
  if (0x7ff0000000000000 < (ulonglong)ABS(param_2) || 0x7ff0000000000000 < (ulonglong)ABS(param_1))
  {
    pcVar1 = &DAT_140033348;
    goto LAB_14002031f;
  }
  if (ABS(param_2) == 0.0 && ABS(param_1) == 0.0) {
    pcVar1 = &DAT_140033358;
    goto LAB_14002031f;
  }
  if ((longlong)((ulonglong)param_2 & (ulonglong)param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14002030d;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14002030d:
    pcVar1 = &DAT_140033378;
    if (param_1 == param_2) {
      pcVar1 = &DAT_140033358;
    }
    goto LAB_14002031f;
  }
  pcVar1 = &DAT_140033368;
LAB_14002031f:
  return -(ulonglong)((pcVar1[1] & gt) == eq) | *pcVar1;
}

