
/* WARNING: Removing unreachable block (ram,0x00014002061d) */

undefined8 FUN_1400205d0(void)

{
  undefined8 *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    return 1;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_1400346c8;
    goto LAB_140020655;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14002065f;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14002065f:
    puVar1 = &DAT_1400346e8;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_1400346c8;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_140020655;
  }
  puVar1 = &DAT_1400346d8;
LAB_140020655:
  return *puVar1;
}

