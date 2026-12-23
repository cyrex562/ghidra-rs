
compiler_rt_comparef_Order __cdecl __cmphf2(float2 param_1,float2 param_2)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_comparef_Order *pcVar2;
  
  pcVar2 = &DAT_0043f428;
  if ((ushort)ABS(param_2) < 0x7c01 && (ushort)ABS(param_1) < 0x7c01) {
    if (ABS(param_2) == FLOAT_UNKNOWN && ABS(param_1) == FLOAT_UNKNOWN) {
      pcVar2 = &DAT_0043f430;
    }
    else {
      pcVar2 = &DAT_0043f438;
      if ((short)((ushort)param_2 & (ushort)param_1) < 0) {
        if ((short)param_2 < (short)param_1) goto LAB_0042a757;
      }
      else if ((short)param_1 < (short)param_2) goto LAB_0042a757;
      pcVar2 = &DAT_0043f440;
      if (param_1 == param_2) {
        pcVar2 = &DAT_0043f430;
      }
    }
  }
LAB_0042a757:
  cVar1 = gt;
  if ((pcVar2[1] & gt) != eq) {
    cVar1 = *pcVar2;
  }
  return cVar1;
}

