
/* WARNING: Removing unreachable block (ram,0x0001400ef5f0) */

undefined8 FUN_1400ef5a0(ulonglong param_1,ulonglong param_2)

{
  undefined8 *puVar1;
  
  if (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff) ||
      0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar1 = &DAT_140111f88;
    goto LAB_1400ef627;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_1400ef631;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_1400ef631:
    puVar1 = &DAT_140111fa8;
    if (param_1 == param_2) {
      puVar1 = &DAT_140111f88;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_1400ef627;
  }
  puVar1 = &DAT_140111f98;
LAB_1400ef627:
  return *puVar1;
}

