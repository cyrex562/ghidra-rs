
ulonglong FUN_140020df0(void)

{
  ulonglong *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    puVar1 = &DAT_1400346b8;
    goto LAB_140020e6d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_1400346c8;
    goto LAB_140020e6d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_140020e5b;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_140020e5b:
    puVar1 = &DAT_1400346e8;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_1400346c8;
    }
    goto LAB_140020e6d;
  }
  puVar1 = &DAT_1400346d8;
LAB_140020e6d:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

