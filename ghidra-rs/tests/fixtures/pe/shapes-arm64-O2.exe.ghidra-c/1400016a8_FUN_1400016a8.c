
longlong FUN_1400016a8(longlong param_1,longlong param_2)

{
  longlong lVar1;
  
  if (param_2 == 0) {
    return 0;
  }
  lVar1 = 0;
  if (param_2 != 0) {
    lVar1 = param_1 / param_2;
  }
  return lVar1;
}

