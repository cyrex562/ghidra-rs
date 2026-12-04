
ulonglong FUN_140020420(uint param_1,uint param_2)

{
  ulonglong *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    puVar1 = &DAT_140033348;
    goto LAB_140020496;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140033358;
    goto LAB_140020496;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_140020484;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_140020484:
    puVar1 = &DAT_140033378;
    if (param_1 == param_2) {
      puVar1 = &DAT_140033358;
    }
    goto LAB_140020496;
  }
  puVar1 = &DAT_140033368;
LAB_140020496:
  return -(ulonglong)((puVar1[1] & 1) == 0) | *puVar1;
}

