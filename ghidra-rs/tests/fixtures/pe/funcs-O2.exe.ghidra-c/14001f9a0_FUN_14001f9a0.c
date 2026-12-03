
/* WARNING: Removing unreachable block (ram,0x00014001f9ea) */

undefined8 FUN_14001f9a0(uint param_1,uint param_2)

{
  undefined8 *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140033228;
    goto LAB_14001fa1f;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14001fa28;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14001fa28:
    puVar1 = &DAT_140033248;
    if (param_1 == param_2) {
      puVar1 = &DAT_140033228;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_14001fa1f;
  }
  puVar1 = &DAT_140033238;
LAB_14001fa1f:
  return *puVar1;
}

