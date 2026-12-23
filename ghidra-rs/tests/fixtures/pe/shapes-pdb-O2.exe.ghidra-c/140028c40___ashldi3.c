
long64 __cdecl __ashldi3(long64 param_1,int param_2)

{
  uint uVar1;
  byte bVar2;
  ulonglong uVar3;
  
  bVar2 = (byte)param_2;
  uVar1 = (uint)param_1;
  if (param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar3 = (ulonglong)(uVar1 << (bVar2 & 0x1f));
    uVar1 = uVar1 >> (-bVar2 & 0x1f) | (int)((ulonglong)param_1 >> 0x20) << (bVar2 & 0x1f);
  }
  else {
    uVar1 = uVar1 << (bVar2 & 0x1f);
    uVar3 = 0;
  }
  return (ulonglong)uVar1 << 0x20 | uVar3;
}

