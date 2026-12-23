
ulonglong mod64(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  
                    /* 0x16bc  24  mod64 */
  if (param_2 != 0) {
    uVar1 = 0;
    if (param_2 != 0) {
      uVar1 = param_1 / param_2;
    }
    param_1 = param_1 - uVar1 * param_2;
  }
  return param_1;
}

