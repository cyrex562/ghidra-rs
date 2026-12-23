
undefined8 sqlite3MulInt64(ulong *param_1,ulong param_2)

{
  ulong uVar1;
  ulong uVar2;
  
  uVar2 = *param_1;
  if ((long)param_2 < 1) {
    if ((long)param_2 < 0) {
      if ((long)uVar2 < 1) {
        if ((long)uVar2 < 0) {
          if (param_2 == 0x8000000000000000) {
            return 1;
          }
          if (uVar2 == 0x8000000000000000) {
            return 1;
          }
          uVar1 = 0;
          if (-param_2 != 0) {
            uVar1 = 0x7fffffffffffffff / -param_2;
          }
          if (uVar1 < -uVar2) {
            return 1;
          }
        }
      }
      else {
        uVar1 = 0;
        if (uVar2 != 0) {
          uVar1 = 0x8000000000000000 / uVar2;
        }
        if (param_2 < -uVar1) {
          return 1;
        }
      }
    }
  }
  else {
    uVar1 = 0;
    if (param_2 != 0) {
      uVar1 = 0x7fffffffffffffff / param_2;
    }
    if ((long)uVar1 < (long)uVar2) {
      return 1;
    }
    uVar1 = 0;
    if (param_2 != 0) {
      uVar1 = 0x8000000000000000 / param_2;
    }
    if ((long)uVar2 < (long)-uVar1) {
      return 1;
    }
  }
  *param_1 = uVar2 * param_2;
  return 0;
}

