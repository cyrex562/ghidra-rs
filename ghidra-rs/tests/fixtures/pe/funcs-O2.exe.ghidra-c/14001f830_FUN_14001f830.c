
/* WARNING: Removing unreachable block (ram,0x00014001f880) */

undefined8 FUN_14001f830(ulonglong param_1,ulonglong param_2)

{
  undefined8 *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_140033228;
    goto LAB_14001f8b7;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14001f8c1;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14001f8c1:
    puVar1 = &DAT_140033248;
    if (param_1 == param_2) {
      puVar1 = &DAT_140033228;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_14001f8b7;
  }
  puVar1 = &DAT_140033238;
LAB_14001f8b7:
  return *puVar1;
}

