
undefined4 FUN_14001bb54(ulonglong param_1,ulonglong param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c2d0;
  if (((0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) ||
      (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff))) ||
     (puVar2 = &DAT_14002c2d8,
     (param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0))
  goto LAB_14001bbc8;
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_14001bbbc;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_14001bbbc:
    puVar2 = &DAT_14002c2d8;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c2e8;
    }
    goto LAB_14001bbc8;
  }
  puVar2 = &DAT_14002c2e0;
LAB_14001bbc8:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

