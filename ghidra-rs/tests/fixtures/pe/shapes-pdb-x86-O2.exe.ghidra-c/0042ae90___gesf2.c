
compiler_rt_comparef_Order __cdecl __gesf2(float param_1,float param_2)

{
  compiler_rt_comparef_Order *pcVar1;
  
  pcVar1 = &DAT_0043f428;
  if ((uint)ABS(param_2) < 0x7f800001 && (uint)ABS(param_1) < 0x7f800001) {
    if (ABS(param_2) == 0.0 && ABS(param_1) == 0.0) {
      pcVar1 = &DAT_0043f430;
    }
    else {
      pcVar1 = &DAT_0043f438;
      if ((int)((uint)param_2 & (uint)param_1) < 0) {
        if ((int)param_2 < (int)param_1) goto LAB_0042aef1;
      }
      else if ((int)param_1 < (int)param_2) goto LAB_0042aef1;
      pcVar1 = &DAT_0043f440;
      if (param_1 == param_2) {
        pcVar1 = &DAT_0043f430;
      }
    }
  }
LAB_0042aef1:
  return -(uint)((pcVar1[1] & gt) == eq) | *pcVar1;
}

