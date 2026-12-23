
compiler_rt_comparef_Order __cdecl __gehf2(float2 param_1,float2 param_2)

{
  compiler_rt_comparef_Order *pcVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    pcVar1 = &DAT_1400600c8;
    goto LAB_14002cd1d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    pcVar1 = &DAT_1400600d8;
    goto LAB_14002cd1d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14002cd0b;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14002cd0b:
    pcVar1 = &DAT_1400600f8;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      pcVar1 = &DAT_1400600d8;
    }
    goto LAB_14002cd1d;
  }
  pcVar1 = &DAT_1400600e8;
LAB_14002cd1d:
  return -(ulonglong)((pcVar1[1] & gt) == eq) | *pcVar1;
}

