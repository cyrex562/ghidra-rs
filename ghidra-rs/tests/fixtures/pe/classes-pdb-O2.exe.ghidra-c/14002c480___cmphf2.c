
/* WARNING: Removing unreachable block (ram,0x00014002c4cd) */

compiler_rt_comparef_Order __cdecl __cmphf2(float2 param_1,float2 param_2)

{
  compiler_rt_comparef_Order *pcVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    return gt;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    pcVar1 = &DAT_1400600d8;
    goto LAB_14002c505;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14002c50f;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14002c50f:
    pcVar1 = &DAT_1400600f8;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      pcVar1 = &DAT_1400600d8;
    }
    if ((pcVar1[1] & gt) == eq) {
      return gt;
    }
    goto LAB_14002c505;
  }
  pcVar1 = &DAT_1400600e8;
LAB_14002c505:
  return *pcVar1;
}

