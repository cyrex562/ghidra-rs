
ulonglong FUN_14002cca0(void)

{
  ulonglong *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    puVar1 = &DAT_1400600c8;
    goto LAB_14002cd1d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_1400600d8;
    goto LAB_14002cd1d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14002cd0b;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14002cd0b:
    puVar1 = &DAT_1400600f8;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_1400600d8;
    }
    goto LAB_14002cd1d;
  }
  puVar1 = &DAT_1400600e8;
LAB_14002cd1d:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

