
/* WARNING: Removing unreachable block (ram,0x000140020d4a) */

undefined8 FUN_140020d00(uint param_1,uint param_2)

{
  undefined8 *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_1400346c8;
    goto LAB_140020d7f;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_140020d88;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_140020d88:
    puVar1 = &DAT_1400346e8;
    if (param_1 == param_2) {
      puVar1 = &DAT_1400346c8;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_140020d7f;
  }
  puVar1 = &DAT_1400346d8;
LAB_140020d7f:
  return *puVar1;
}

