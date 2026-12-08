
longlong FUN_140001040(ulonglong param_1,int param_2)

{
  ulonglong uVar1;
  uint uVar2;
  
  uVar1 = (ulonglong)(uint)param_2;
  uVar2 = (uint)param_1;
  while (uVar2 != 0) {
    uVar2 = (int)param_1 - 1;
    if ((int)uVar1 == 0) {
      uVar1 = 1;
    }
    else {
      uVar1 = FUN_140001040(param_1,(int)uVar1 + -1);
    }
    param_2 = (int)uVar1;
    param_1 = (ulonglong)uVar2;
  }
  return (longlong)(param_2 + 1);
}

