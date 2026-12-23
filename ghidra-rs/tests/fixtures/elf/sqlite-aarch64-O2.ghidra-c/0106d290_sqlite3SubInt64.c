
undefined8 sqlite3SubInt64(ulong *param_1,long param_2)

{
  ulong uVar1;
  
  uVar1 = *param_1;
  if (param_2 == -0x8000000000000000) {
    if (-1 < (long)uVar1) {
      return 1;
    }
    uVar1 = uVar1 & 0x7fffffffffffffff;
  }
  else {
    if (param_2 < 1) {
      if ((0 < (long)uVar1) && ((uVar1 ^ 0x7fffffffffffffff) < (ulong)-param_2)) {
        return 1;
      }
    }
    else if (((long)uVar1 < 0) && (1 - param_2 < (long)(-0x7fffffffffffffff - uVar1))) {
      return 1;
    }
    uVar1 = uVar1 - param_2;
  }
  *param_1 = uVar1;
  return 0;
}

