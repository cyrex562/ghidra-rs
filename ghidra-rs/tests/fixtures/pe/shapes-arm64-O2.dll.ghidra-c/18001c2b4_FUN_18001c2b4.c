
undefined4 FUN_18001c2b4(ulonglong param_1,ulonglong param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_18002c1e0;
  if (((0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) ||
      (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff))) ||
     (puVar2 = &DAT_18002c1e8,
     (param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0))
  goto LAB_18001c328;
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_18001c31c;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_18001c31c:
    puVar2 = &DAT_18002c1e8;
    if (param_1 != param_2) {
      puVar2 = &DAT_18002c1f8;
    }
    goto LAB_18001c328;
  }
  puVar2 = &DAT_18002c1f0;
LAB_18001c328:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

