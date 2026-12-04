
/* WARNING: Removing unreachable block (ram,0x000140020650) */

undefined8 FUN_140020600(ulonglong param_1,ulonglong param_2)

{
  undefined8 *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_140033328;
    goto LAB_140020687;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_140020691;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_140020691:
    puVar1 = &DAT_140033348;
    if (param_1 == param_2) {
      puVar1 = &DAT_140033328;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_140020687;
  }
  puVar1 = &DAT_140033338;
LAB_140020687:
  return *puVar1;
}

