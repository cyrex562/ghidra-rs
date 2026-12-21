
/* WARNING: Removing unreachable block (ram,0x00018002027a) */

undefined8 FUN_180020230(uint param_1,uint param_2)

{
  undefined8 *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_1800331e8;
    goto LAB_1800202af;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_1800202b8;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_1800202b8:
    puVar1 = &DAT_180033208;
    if (param_1 == param_2) {
      puVar1 = &DAT_1800331e8;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_1800202af;
  }
  puVar1 = &DAT_1800331f8;
LAB_1800202af:
  return *puVar1;
}

