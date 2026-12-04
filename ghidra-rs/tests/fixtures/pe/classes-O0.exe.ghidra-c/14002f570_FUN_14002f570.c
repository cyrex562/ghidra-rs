
ulonglong FUN_14002f570(uint param_1,uint param_2)

{
  ulonglong *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    puVar1 = &DAT_140063128;
    goto LAB_14002f5e6;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140063138;
    goto LAB_14002f5e6;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14002f5d4;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14002f5d4:
    puVar1 = &DAT_140063158;
    if (param_1 == param_2) {
      puVar1 = &DAT_140063138;
    }
    goto LAB_14002f5e6;
  }
  puVar1 = &DAT_140063148;
LAB_14002f5e6:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

