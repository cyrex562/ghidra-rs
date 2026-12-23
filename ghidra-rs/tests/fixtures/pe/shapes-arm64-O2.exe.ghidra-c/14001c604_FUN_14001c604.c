
undefined4 FUN_14001c604(uint param_1,uint param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c350;
  if (((0x7f800000 < (param_1 & 0x7fffffff)) || (0x7f800000 < (param_2 & 0x7fffffff))) ||
     (puVar2 = &DAT_14002c358, (param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0))
  goto LAB_14001c678;
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_14001c66c;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_14001c66c:
    puVar2 = &DAT_14002c358;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c368;
    }
    goto LAB_14001c678;
  }
  puVar2 = &DAT_14002c360;
LAB_14001c678:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

