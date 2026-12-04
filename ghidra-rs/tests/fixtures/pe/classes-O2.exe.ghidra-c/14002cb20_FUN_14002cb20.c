
ulonglong FUN_14002cb20(uint param_1,uint param_2)

{
  ulonglong *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    puVar1 = &DAT_1400600c8;
    goto LAB_14002cb96;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_1400600d8;
    goto LAB_14002cb96;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14002cb84;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14002cb84:
    puVar1 = &DAT_1400600f8;
    if (param_1 == param_2) {
      puVar1 = &DAT_1400600d8;
    }
    goto LAB_14002cb96;
  }
  puVar1 = &DAT_1400600e8;
LAB_14002cb96:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

