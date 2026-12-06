
ulonglong FUN_1400217c0(void)

{
  ulonglong *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    puVar1 = &DAT_140034648;
    goto LAB_14002183d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_140034658;
    goto LAB_14002183d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14002182b;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14002182b:
    puVar1 = &DAT_140034678;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_140034658;
    }
    goto LAB_14002183d;
  }
  puVar1 = &DAT_140034668;
LAB_14002183d:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

