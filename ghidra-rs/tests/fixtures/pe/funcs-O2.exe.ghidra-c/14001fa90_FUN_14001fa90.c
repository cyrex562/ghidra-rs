
ulonglong FUN_14001fa90(void)

{
  ulonglong *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    puVar1 = &DAT_140033218;
    goto LAB_14001fb0d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_140033228;
    goto LAB_14001fb0d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14001fafb;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14001fafb:
    puVar1 = &DAT_140033248;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_140033228;
    }
    goto LAB_14001fb0d;
  }
  puVar1 = &DAT_140033238;
LAB_14001fb0d:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

