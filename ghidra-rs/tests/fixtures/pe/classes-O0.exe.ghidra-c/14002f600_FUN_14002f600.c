
/* WARNING: Removing unreachable block (ram,0x00014002f64a) */

undefined8 FUN_14002f600(uint param_1,uint param_2)

{
  undefined8 *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140063138;
    goto LAB_14002f67f;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14002f688;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14002f688:
    puVar1 = &DAT_140063158;
    if (param_1 == param_2) {
      puVar1 = &DAT_140063138;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_14002f67f;
  }
  puVar1 = &DAT_140063148;
LAB_14002f67f:
  return *puVar1;
}

