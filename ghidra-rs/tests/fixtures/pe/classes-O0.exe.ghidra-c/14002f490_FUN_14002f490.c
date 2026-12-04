
/* WARNING: Removing unreachable block (ram,0x00014002f4e0) */

undefined8 FUN_14002f490(ulonglong param_1,ulonglong param_2)

{
  undefined8 *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_140063138;
    goto LAB_14002f517;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14002f521;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14002f521:
    puVar1 = &DAT_140063158;
    if (param_1 == param_2) {
      puVar1 = &DAT_140063138;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_14002f517;
  }
  puVar1 = &DAT_140063148;
LAB_14002f517:
  return *puVar1;
}

