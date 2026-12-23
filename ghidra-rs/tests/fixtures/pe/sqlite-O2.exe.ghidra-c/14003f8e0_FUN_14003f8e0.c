
undefined8 FUN_14003f8e0(ulonglong *param_1,longlong param_2)

{
  ulonglong uVar1;
  
  uVar1 = *param_1;
  if (param_2 == -0x8000000000000000) {
    if (-1 < (longlong)uVar1) {
      return 1;
    }
    uVar1 = uVar1 & 0x7fffffffffffffff;
  }
  else {
    if (param_2 < 1) {
      if ((0 < (longlong)uVar1) && (0x7fffffffffffffff - uVar1 < (ulonglong)-param_2)) {
        return 1;
      }
    }
    else if (((longlong)uVar1 < 0) && (1 - param_2 < (longlong)(-0x7fffffffffffffff - uVar1))) {
      return 1;
    }
    uVar1 = uVar1 - param_2;
  }
  *param_1 = uVar1;
  return 0;
}

