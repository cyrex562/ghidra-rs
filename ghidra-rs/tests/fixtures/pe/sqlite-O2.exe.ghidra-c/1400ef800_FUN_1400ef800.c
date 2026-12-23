
ulonglong FUN_1400ef800(void)

{
  ulonglong *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    puVar1 = &DAT_140111f78;
    goto LAB_1400ef87d;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_140111f88;
    goto LAB_1400ef87d;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_1400ef86b;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_1400ef86b:
    puVar1 = &DAT_140111fa8;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_140111f88;
    }
    goto LAB_1400ef87d;
  }
  puVar1 = &DAT_140111f98;
LAB_1400ef87d:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

