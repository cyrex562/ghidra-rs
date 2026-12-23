
compiler_rt_comparef_Order __cdecl __cmpsf2(float param_1,float param_2)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_comparef_Order *pcVar2;
  
  pcVar2 = &DAT_0043f428;
  if ((uint)ABS(param_2) < 0x7f800001 && (uint)ABS(param_1) < 0x7f800001) {
    if (ABS(param_2) == 0.0 && ABS(param_1) == 0.0) {
      pcVar2 = &DAT_0043f430;
    }
    else {
      pcVar2 = &DAT_0043f438;
      if ((int)((uint)param_2 & (uint)param_1) < 0) {
        if ((int)param_2 < (int)param_1) goto LAB_0042af71;
      }
      else if ((int)param_1 < (int)param_2) goto LAB_0042af71;
      pcVar2 = &DAT_0043f440;
      if (param_1 == param_2) {
        pcVar2 = &DAT_0043f430;
      }
    }
  }
LAB_0042af71:
  cVar1 = gt;
  if ((pcVar2[1] & gt) != eq) {
    cVar1 = *pcVar2;
  }
  return cVar1;
}

