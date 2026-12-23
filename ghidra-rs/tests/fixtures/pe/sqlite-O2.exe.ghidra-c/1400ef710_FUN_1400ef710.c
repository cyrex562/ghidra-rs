
/* WARNING: Removing unreachable block (ram,0x0001400ef75a) */

undefined8 FUN_1400ef710(uint param_1,uint param_2)

{
  undefined8 *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140111f88;
    goto LAB_1400ef78f;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_1400ef798;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_1400ef798:
    puVar1 = &DAT_140111fa8;
    if (param_1 == param_2) {
      puVar1 = &DAT_140111f88;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_1400ef78f;
  }
  puVar1 = &DAT_140111f98;
LAB_1400ef78f:
  return *puVar1;
}

