
ulonglong FUN_14002f3f0(ulonglong param_1,ulonglong param_2)

{
  ulonglong *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    puVar1 = &DAT_140063128;
    goto LAB_14002f46f;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_140063138;
    goto LAB_14002f46f;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14002f45d;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14002f45d:
    puVar1 = &DAT_140063158;
    if (param_1 == param_2) {
      puVar1 = &DAT_140063138;
    }
    goto LAB_14002f46f;
  }
  puVar1 = &DAT_140063148;
LAB_14002f46f:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

