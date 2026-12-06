
ulonglong FUN_140020af0(ulonglong param_1,ulonglong param_2)

{
  ulonglong *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    puVar1 = &DAT_1400346b8;
    goto LAB_140020b6f;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_1400346c8;
    goto LAB_140020b6f;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_140020b5d;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_140020b5d:
    puVar1 = &DAT_1400346e8;
    if (param_1 == param_2) {
      puVar1 = &DAT_1400346c8;
    }
    goto LAB_140020b6f;
  }
  puVar1 = &DAT_1400346d8;
LAB_140020b6f:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

