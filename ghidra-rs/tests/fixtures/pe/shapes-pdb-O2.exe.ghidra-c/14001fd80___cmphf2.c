
/* WARNING: Removing unreachable block (ram,0x00014001fdcd) */

compiler_rt_comparef_Order __cdecl __cmphf2(float2 param_1,float2 param_2)

{
  compiler_rt_comparef_Order *pcVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    return gt;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    pcVar1 = &DAT_140033358;
    goto LAB_14001fe05;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14001fe0f;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14001fe0f:
    pcVar1 = &DAT_140033378;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      pcVar1 = &DAT_140033358;
    }
    if ((pcVar1[1] & gt) == eq) {
      return gt;
    }
    goto LAB_14001fe05;
  }
  pcVar1 = &DAT_140033368;
LAB_14001fe05:
  return *pcVar1;
}

