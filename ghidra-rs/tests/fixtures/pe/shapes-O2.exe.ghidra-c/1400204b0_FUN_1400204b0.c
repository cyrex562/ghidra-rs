
/* WARNING: Removing unreachable block (ram,0x0001400204fa) */

undefined8 FUN_1400204b0(uint param_1,uint param_2)

{
  undefined8 *puVar1;
  
  if (0x7f800000 < (param_2 & 0x7fffffff) || 0x7f800000 < (param_1 & 0x7fffffff)) {
    return 1;
  }
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar1 = &DAT_140033358;
    goto LAB_14002052f;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_140020538;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_140020538:
    puVar1 = &DAT_140033378;
    if (param_1 == param_2) {
      puVar1 = &DAT_140033358;
    }
    if ((*(byte *)(puVar1 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_14002052f;
  }
  puVar1 = &DAT_140033368;
LAB_14002052f:
  return *puVar1;
}

