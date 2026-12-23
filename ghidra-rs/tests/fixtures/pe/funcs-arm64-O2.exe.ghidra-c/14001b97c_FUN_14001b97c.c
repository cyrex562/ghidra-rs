
undefined4 FUN_14001b97c(ulonglong param_1,ushort param_2,ulonglong param_3,ushort param_4)

{
  undefined4 uVar1;
  
  if (((((param_2 ^ 0xffff) & 0x7fff) == 0) && (param_1 != 0x8000000000000000)) ||
     ((((param_4 ^ 0xffff) & 0x7fff) == 0 && (param_3 != 0x8000000000000000)))) {
    return 0xffffffff;
  }
  if (((param_1 == 0 && param_3 == 0) && ((param_4 | param_2) & 0x7fff) == 0) ||
     ((param_1 == param_3 && (param_2 == param_4)))) {
    return 0;
  }
  if ((param_2 & 0x8000) == (param_4 & 0x8000)) {
    uVar1 = 1;
    if (((param_2 & 0x8000) != 0) !=
        (!CARRY8((ulonglong)param_2,~(ulonglong)param_4) &&
        !CARRY8((ulonglong)param_2 + ~(ulonglong)param_4,(ulonglong)(param_3 <= param_1)))) {
      uVar1 = 0xffffffff;
    }
    return uVar1;
  }
  uVar1 = 1;
  if ((short)param_2 < (short)param_4) {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

