
longlong div64(longlong param_1,longlong param_2)

{
  longlong lVar1;
  
                    /* 0x16a8  9  div64 */
  if (param_2 == 0) {
    return 0;
  }
  lVar1 = 0;
  if (param_2 != 0) {
    lVar1 = param_1 / param_2;
  }
  return lVar1;
}

