
ulonglong FUN_14001fad0(void)

{
  ulonglong *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    puVar1 = &DAT_1400331f8;
    goto LAB_14001fb4d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_140033208;
    goto LAB_14001fb4d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14001fb3b;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14001fb3b:
    puVar1 = &DAT_140033228;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_140033208;
    }
    goto LAB_14001fb4d;
  }
  puVar1 = &DAT_140033218;
LAB_14001fb4d:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

