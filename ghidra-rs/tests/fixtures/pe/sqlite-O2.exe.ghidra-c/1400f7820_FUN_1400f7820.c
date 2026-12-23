
longlong FUN_1400f7820(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar2 = (longlong)(param_2 ^ param_1) >> 0x3f;
  if (-1 < (longlong)-param_1) {
    param_1 = -param_1;
  }
  if (-1 < (longlong)-param_2) {
    param_2 = -param_2;
  }
  uVar1 = FUN_1400f79d0(param_1,param_2,(ulonglong *)0x0);
  return (uVar1 ^ uVar2) - uVar2;
}

