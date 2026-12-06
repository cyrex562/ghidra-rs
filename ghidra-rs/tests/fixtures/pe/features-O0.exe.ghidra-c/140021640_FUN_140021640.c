
ulonglong FUN_140021640(uint param_1,uint param_2)

{
  ulonglong *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    puVar1 = &DAT_140034648;
    goto LAB_1400216b6;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140034658;
    goto LAB_1400216b6;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_1400216a4;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_1400216a4:
    puVar1 = &DAT_140034678;
    if (param_1 == param_2) {
      puVar1 = &DAT_140034658;
    }
    goto LAB_1400216b6;
  }
  puVar1 = &DAT_140034668;
LAB_1400216b6:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

