
undefined8 FUN_14003f960(ulonglong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  
  uVar1 = *param_1;
  if ((longlong)param_2 < 1) {
    if ((longlong)param_2 < 0) {
      if ((longlong)uVar1 < 1) {
        if ((longlong)uVar1 < 0) {
          if (SBORROW8(0,param_2)) {
            return 1;
          }
          if (uVar1 == 0x8000000000000000) {
            return 1;
          }
          if (0x7fffffffffffffff / -param_2 < -uVar1) {
            return 1;
          }
        }
      }
      else if (param_2 < -(0x8000000000000000 / uVar1)) {
        return 1;
      }
    }
  }
  else {
    if ((longlong)(0x7fffffffffffffff / param_2) < (longlong)uVar1) {
      return 1;
    }
    if ((longlong)uVar1 < (longlong)-(0x8000000000000000 / param_2)) {
      return 1;
    }
  }
  *param_1 = uVar1 * param_2;
  return 0;
}

