
ulonglong FUN_1400237dc(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar1 = (uint)param_1;
  if ((int)param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar2 = (ulonglong)(uVar1 << (ulonglong)(param_2 & 0x1f));
    uVar1 = (int)(param_1 >> 0x20) << (ulonglong)(param_2 & 0x1f) |
            uVar1 >> (ulonglong)(-param_2 & 0x1f);
  }
  else {
    uVar1 = uVar1 << (ulonglong)(param_2 & 0x1f);
    uVar2 = 0;
  }
  return uVar2 | (ulonglong)uVar1 << 0x20;
}

