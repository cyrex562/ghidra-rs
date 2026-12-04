
/* WARNING: Removing unreachable block (ram,0x00014002008d) */

undefined8 FUN_140020040(void)

{
  undefined8 *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    return 1;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_140033328;
    goto LAB_1400200c5;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_1400200cf;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_1400200cf:
    puVar1 = &DAT_140033348;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_140033328;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_1400200c5;
  }
  puVar1 = &DAT_140033338;
LAB_1400200c5:
  return *puVar1;
}

