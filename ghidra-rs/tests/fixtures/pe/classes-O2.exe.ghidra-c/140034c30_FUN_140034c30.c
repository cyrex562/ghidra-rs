
longlong FUN_140034c30(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong local_18;
  
  uVar1 = param_1;
  if (-1 < (longlong)-param_1) {
    uVar1 = -param_1;
  }
  if (-1 < (longlong)-param_2) {
    param_2 = -param_2;
  }
  FUN_140034e70(uVar1,param_2,&local_18);
  return (local_18 ^ (longlong)param_1 >> 0x3f) - ((longlong)param_1 >> 0x3f);
}

