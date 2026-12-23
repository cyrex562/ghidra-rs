
undefined4 FUN_18001c47c(uint param_1,uint param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_18002c1e0;
  if (((0x7f800000 < (param_1 & 0x7fffffff)) || (0x7f800000 < (param_2 & 0x7fffffff))) ||
     (puVar2 = &DAT_18002c1e8, (param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0))
  goto LAB_18001c4f0;
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_18001c4e4;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_18001c4e4:
    puVar2 = &DAT_18002c1e8;
    if (param_1 != param_2) {
      puVar2 = &DAT_18002c1f8;
    }
    goto LAB_18001c4f0;
  }
  puVar2 = &DAT_18002c1f0;
LAB_18001c4f0:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 1;
  }
  return uVar1;
}

