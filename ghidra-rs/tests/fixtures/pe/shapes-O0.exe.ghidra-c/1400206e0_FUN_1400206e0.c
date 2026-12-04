
ulonglong FUN_1400206e0(uint param_1,uint param_2)

{
  ulonglong *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    puVar1 = &DAT_140033318;
    goto LAB_140020756;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140033328;
    goto LAB_140020756;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_140020744;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_140020744:
    puVar1 = &DAT_140033348;
    if (param_1 == param_2) {
      puVar1 = &DAT_140033328;
    }
    goto LAB_140020756;
  }
  puVar1 = &DAT_140033338;
LAB_140020756:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

