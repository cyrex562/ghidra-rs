
undefined4 FUN_14001c54c(ulonglong param_1,ulonglong param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c350;
  if (((0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) ||
      (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff))) ||
     (puVar2 = &DAT_14002c358,
     (param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0))
  goto LAB_14001c5c0;
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14001c5b4;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14001c5b4:
    puVar2 = &DAT_14002c358;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c368;
    }
    goto LAB_14001c5c0;
  }
  puVar2 = &DAT_14002c360;
LAB_14001c5c0:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 1;
  }
  return uVar1;
}

