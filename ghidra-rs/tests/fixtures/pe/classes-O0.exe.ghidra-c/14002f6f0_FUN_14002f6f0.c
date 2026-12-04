
ulonglong FUN_14002f6f0(void)

{
  ulonglong *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    puVar1 = &DAT_140063128;
    goto LAB_14002f76d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_140063138;
    goto LAB_14002f76d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14002f75b;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14002f75b:
    puVar1 = &DAT_140063158;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_140063138;
    }
    goto LAB_14002f76d;
  }
  puVar1 = &DAT_140063148;
LAB_14002f76d:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

