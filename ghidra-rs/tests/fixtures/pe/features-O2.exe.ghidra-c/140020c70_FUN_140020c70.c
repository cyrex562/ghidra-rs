
ulonglong FUN_140020c70(uint param_1,uint param_2)

{
  ulonglong *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    puVar1 = &DAT_1400346b8;
    goto LAB_140020ce6;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_1400346c8;
    goto LAB_140020ce6;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_140020cd4;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_140020cd4:
    puVar1 = &DAT_1400346e8;
    if (param_1 == param_2) {
      puVar1 = &DAT_1400346c8;
    }
    goto LAB_140020ce6;
  }
  puVar1 = &DAT_1400346d8;
LAB_140020ce6:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

