
/* WARNING: Removing unreachable block (ram,0x00014002cbfa) */

undefined8 FUN_14002cbb0(uint param_1,uint param_2)

{
  undefined8 *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_1400600d8;
    goto LAB_14002cc2f;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14002cc38;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14002cc38:
    puVar1 = &DAT_1400600f8;
    if (param_1 == param_2) {
      puVar1 = &DAT_1400600d8;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_14002cc2f;
  }
  puVar1 = &DAT_1400600e8;
LAB_14002cc2f:
  return *puVar1;
}

