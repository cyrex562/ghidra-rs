
longlong FUN_140001710(int param_1,int param_2)

{
  ulonglong uVar1;
  
  uVar1 = (ulonglong)(uint)param_2;
  if (param_1 != 0) {
    do {
      while ((int)uVar1 == 0) {
        uVar1 = 1;
        param_2 = 1;
        param_1 = param_1 + -1;
        if (param_1 == 0) goto LAB_140001750;
      }
      uVar1 = FUN_140001710(param_1,(int)uVar1 + -1);
      param_2 = (int)uVar1;
      param_1 = param_1 + -1;
    } while (param_1 != 0);
  }
LAB_140001750:
  return (longlong)(param_2 + 1);
}

