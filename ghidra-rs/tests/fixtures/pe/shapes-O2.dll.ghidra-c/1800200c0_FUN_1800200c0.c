
/* WARNING: Removing unreachable block (ram,0x000180020110) */

undefined8 FUN_1800200c0(ulonglong param_1,ulonglong param_2)

{
  undefined8 *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_1800331e8;
    goto LAB_180020147;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_180020151;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_180020151:
    puVar1 = &DAT_180033208;
    if (param_1 == param_2) {
      puVar1 = &DAT_1800331e8;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_180020147;
  }
  puVar1 = &DAT_1800331f8;
LAB_180020147:
  return *puVar1;
}

