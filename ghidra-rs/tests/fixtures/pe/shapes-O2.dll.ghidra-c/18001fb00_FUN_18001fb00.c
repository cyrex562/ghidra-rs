
/* WARNING: Removing unreachable block (ram,0x00018001fb4d) */

undefined8 FUN_18001fb00(void)

{
  undefined8 *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    return 1;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_1800331e8;
    goto LAB_18001fb85;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_18001fb8f;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_18001fb8f:
    puVar1 = &DAT_180033208;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_1800331e8;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_18001fb85;
  }
  puVar1 = &DAT_1800331f8;
LAB_18001fb85:
  return *puVar1;
}

