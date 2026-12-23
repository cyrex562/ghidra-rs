
/* WARNING: Removing unreachable block (ram,0x00014002cbfa) */

compiler_rt_comparef_Order __cdecl __cmpsf2(float param_1,float param_2)

{
  compiler_rt_comparef_Order *pcVar1;
  
  if (0x7f800000 < (uint)ABS(param_2) || 0x7f800000 < (uint)ABS(param_1)) {
    return gt;
  }
  if (ABS(param_2) == 0.0 && ABS(param_1) == 0.0) {
    pcVar1 = &DAT_1400600d8;
    goto LAB_14002cc2f;
  }
  if ((int)((uint)param_2 & (uint)param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14002cc38;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14002cc38:
    pcVar1 = &DAT_1400600f8;
    if (param_1 == param_2) {
      pcVar1 = &DAT_1400600d8;
    }
    if ((pcVar1[1] & gt) == eq) {
      return gt;
    }
    goto LAB_14002cc2f;
  }
  pcVar1 = &DAT_1400600e8;
LAB_14002cc2f:
  return *pcVar1;
}

