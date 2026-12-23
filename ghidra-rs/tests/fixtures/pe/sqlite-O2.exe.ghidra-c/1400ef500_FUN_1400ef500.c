
ulonglong FUN_1400ef500(ulonglong param_1,ulonglong param_2)

{
  ulonglong *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    puVar1 = &DAT_140111f78;
    goto LAB_1400ef57f;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_140111f88;
    goto LAB_1400ef57f;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_1400ef56d;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_1400ef56d:
    puVar1 = &DAT_140111fa8;
    if (param_1 == param_2) {
      puVar1 = &DAT_140111f88;
    }
    goto LAB_1400ef57f;
  }
  puVar1 = &DAT_140111f98;
LAB_1400ef57f:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

