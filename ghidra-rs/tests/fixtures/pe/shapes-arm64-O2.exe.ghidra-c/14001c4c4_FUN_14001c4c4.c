
undefined4 FUN_14001c4c4(ulonglong param_1,ulonglong param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c350;
  if (((0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) ||
      (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff))) ||
     (puVar2 = &DAT_14002c358,
     (param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0))
  goto LAB_14001c538;
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14001c52c;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14001c52c:
    puVar2 = &DAT_14002c358;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c368;
    }
    goto LAB_14001c538;
  }
  puVar2 = &DAT_14002c360;
LAB_14001c538:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

