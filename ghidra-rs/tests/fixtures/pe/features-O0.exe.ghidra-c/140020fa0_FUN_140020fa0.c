
/* WARNING: Removing unreachable block (ram,0x000140020fed) */

undefined8 FUN_140020fa0(void)

{
  undefined8 *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    return 1;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_140034658;
    goto LAB_140021025;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14002102f;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14002102f:
    puVar1 = &DAT_140034678;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_140034658;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_140021025;
  }
  puVar1 = &DAT_140034668;
LAB_140021025:
  return *puVar1;
}

