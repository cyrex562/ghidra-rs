
undefined4 FUN_14001bc94(uint param_1,uint param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c2d0;
  if (((0x7f800000 < (param_1 & 0x7fffffff)) || (0x7f800000 < (param_2 & 0x7fffffff))) ||
     (puVar2 = &DAT_14002c2d8, (param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0))
  goto LAB_14001bd08;
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14001bcfc;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14001bcfc:
    puVar2 = &DAT_14002c2d8;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c2e8;
    }
    goto LAB_14001bd08;
  }
  puVar2 = &DAT_14002c2e0;
LAB_14001bd08:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

