
long64 __lshrdi3(long64 param_1,int param_2)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x20);
  if (param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar2 = (ulonglong)(uVar1 >> (ulonglong)(param_2 & 0x1f)) << 0x20;
    uVar1 = uVar1 << (ulonglong)(-param_2 & 0x1f) | (uint)param_1 >> (ulonglong)(param_2 & 0x1f);
  }
  else {
    uVar1 = uVar1 >> (ulonglong)(param_2 & 0x1f);
    uVar2 = 0;
  }
  return uVar2 | uVar1;
}

