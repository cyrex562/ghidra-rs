
/* WARNING: Removing unreachable block (ram,0x00014002c4cd) */

undefined8 FUN_14002c480(void)

{
  undefined8 *puVar1;
  ushort in_XMM0_Wa;
  ushort in_XMM1_Wa;
  
  if (0x7c00 < (in_XMM1_Wa & 0x7fff) || 0x7c00 < (in_XMM0_Wa & 0x7fff)) {
    return 1;
  }
  if ((in_XMM1_Wa & 0x7fff) == 0 && (in_XMM0_Wa & 0x7fff) == 0) {
    puVar1 = &DAT_1400600d8;
    goto LAB_14002c505;
  }
  if ((short)(in_XMM1_Wa & in_XMM0_Wa) < 0) {
    if ((short)in_XMM0_Wa <= (short)in_XMM1_Wa) goto LAB_14002c50f;
  }
  else if ((short)in_XMM1_Wa <= (short)in_XMM0_Wa) {
LAB_14002c50f:
    puVar1 = &DAT_1400600f8;
    if (in_XMM0_Wa == in_XMM1_Wa) {
      puVar1 = &DAT_1400600d8;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_14002c505;
  }
  puVar1 = &DAT_1400600e8;
LAB_14002c505:
  return *puVar1;
}

