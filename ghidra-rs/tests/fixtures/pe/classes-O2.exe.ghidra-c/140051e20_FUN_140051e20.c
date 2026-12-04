
longlong FUN_140051e20(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  bool bVar1;
  ulonglong uVar2;
  undefined7 extraout_var;
  ulonglong uVar3;
  LARGE_INTEGER local_18;
  
  if (DAT_14006f228 == '\0') {
    bVar1 = FUN_140054400(&DAT_14006f228,param_2,param_3,param_4);
    if ((int)CONCAT71(extraout_var,bVar1) != 0) {
      QueryPerformanceFrequency(&local_18);
      DAT_14006f460 = local_18.QuadPart;
      FUN_1400544d3(&DAT_14006f228,param_2,param_3,param_4);
    }
  }
  QueryPerformanceCounter(&local_18);
  if ((local_18.QuadPart | DAT_14006f460) >> 0x20 == 0) {
    uVar2 = (local_18.QuadPart & 0xffffffffU) / (DAT_14006f460 & 0xffffffff);
    uVar3 = (local_18.QuadPart & 0xffffffffU) % (DAT_14006f460 & 0xffffffff);
  }
  else {
    uVar2 = local_18.QuadPart / (longlong)DAT_14006f460;
    uVar3 = local_18.QuadPart % (longlong)DAT_14006f460;
  }
  uVar3 = uVar3 * 1000000000;
  if ((uVar3 | DAT_14006f460) >> 0x20 == 0) {
    uVar3 = (uVar3 & 0xffffffff) / (DAT_14006f460 & 0xffffffff);
  }
  else {
    uVar3 = (longlong)uVar3 / (longlong)DAT_14006f460;
  }
  return uVar3 + uVar2 * 1000000000;
}

