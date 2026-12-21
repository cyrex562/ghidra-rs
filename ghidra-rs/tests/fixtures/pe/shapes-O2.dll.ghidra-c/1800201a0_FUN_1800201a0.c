
ulonglong FUN_1800201a0(uint param_1,uint param_2)

{
  ulonglong *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    puVar1 = &DAT_1800331d8;
    goto LAB_180020216;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_1800331e8;
    goto LAB_180020216;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_180020204;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_180020204:
    puVar1 = &DAT_180033208;
    if (param_1 == param_2) {
      puVar1 = &DAT_1800331e8;
    }
    goto LAB_180020216;
  }
  puVar1 = &DAT_1800331f8;
LAB_180020216:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

