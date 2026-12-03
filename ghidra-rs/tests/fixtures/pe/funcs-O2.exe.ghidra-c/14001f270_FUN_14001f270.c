
/* WARNING: Removing unreachable block (ram,0x00014001f2bd) */

undefined8 FUN_14001f270(void)

{
  undefined8 *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    return 1;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_140033228;
    goto LAB_14001f2f5;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14001f2ff;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14001f2ff:
    puVar1 = &DAT_140033248;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_140033228;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_14001f2f5;
  }
  puVar1 = &DAT_140033238;
LAB_14001f2f5:
  return *puVar1;
}

