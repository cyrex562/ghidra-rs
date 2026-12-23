
compiler_rt_comparef_Order __cdecl __gesf2(float param_1,float param_2)

{
  compiler_rt_comparef_Order *pcVar1;
  
  if (0x7f800000 < (uint)ABS(param_2) || 0x7f800000 < (uint)ABS(param_1)) {
    pcVar1 = &DAT_140033348;
    goto LAB_140020496;
  }
  if (ABS(param_2) == 0.0 && ABS(param_1) == 0.0) {
    pcVar1 = &DAT_140033358;
    goto LAB_140020496;
  }
  if ((int)((uint)param_2 & (uint)param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_140020484;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_140020484:
    pcVar1 = &DAT_140033378;
    if (param_1 == param_2) {
      pcVar1 = &DAT_140033358;
    }
    goto LAB_140020496;
  }
  pcVar1 = &DAT_140033368;
LAB_140020496:
  return -(ulonglong)((pcVar1[1] & gt) == eq) | *pcVar1;
}

