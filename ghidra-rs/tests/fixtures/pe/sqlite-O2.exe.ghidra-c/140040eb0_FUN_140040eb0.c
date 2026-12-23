
ulonglong FUN_140040eb0(byte *param_1,undefined4 *param_2)

{
  ulonglong uVar1;
  
  if ((*param_1 == 0) && ((param_1[1] & 8) != 0)) {
    *param_2 = 0;
  }
  else {
    uVar1 = FUN_140046290(param_1);
    if ((int)uVar1 == 0x10) {
      *param_2 = 1;
    }
    else {
      if ((int)uVar1 != 0) {
        return uVar1;
      }
      *param_2 = 0;
      uVar1 = FUN_1400472e0((longlong)param_1);
      if ((int)uVar1 != 0) {
        param_1[1] = param_1[1] & 0xf7;
        return uVar1;
      }
      param_1[1] = param_1[1] | 8;
    }
  }
  return 0;
}

