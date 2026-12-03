
ulonglong FUN_14001f950(uint param_1,uint param_2)

{
  ulonglong *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    puVar1 = &DAT_1400331f8;
    goto LAB_14001f9c6;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140033208;
    goto LAB_14001f9c6;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14001f9b4;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14001f9b4:
    puVar1 = &DAT_140033228;
    if (param_1 == param_2) {
      puVar1 = &DAT_140033208;
    }
    goto LAB_14001f9c6;
  }
  puVar1 = &DAT_140033218;
LAB_14001f9c6:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

