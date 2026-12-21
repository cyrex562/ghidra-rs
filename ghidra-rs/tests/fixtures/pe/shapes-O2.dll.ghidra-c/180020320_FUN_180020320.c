
ulonglong FUN_180020320(void)

{
  ulonglong *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    puVar1 = &DAT_1800331d8;
    goto LAB_18002039d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_1800331e8;
    goto LAB_18002039d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_18002038b;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_18002038b:
    puVar1 = &DAT_180033208;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_1800331e8;
    }
    goto LAB_18002039d;
  }
  puVar1 = &DAT_1800331f8;
LAB_18002039d:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

