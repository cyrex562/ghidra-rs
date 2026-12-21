
ulonglong FUN_180020020(ulonglong param_1,ulonglong param_2)

{
  ulonglong *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    puVar1 = &DAT_1800331d8;
    goto LAB_18002009f;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_1800331e8;
    goto LAB_18002009f;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_18002008d;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_18002008d:
    puVar1 = &DAT_180033208;
    if (param_1 == param_2) {
      puVar1 = &DAT_1800331e8;
    }
    goto LAB_18002009f;
  }
  puVar1 = &DAT_1800331f8;
LAB_18002009f:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

