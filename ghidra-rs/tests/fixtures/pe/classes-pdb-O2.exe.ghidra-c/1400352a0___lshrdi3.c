
long64 __cdecl __lshrdi3(long64 param_1,int param_2)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  
  bVar1 = (byte)param_2;
  uVar2 = (uint)((ulonglong)param_1 >> 0x20);
  if (param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar3 = (uint)param_1 >> (bVar1 & 0x1f) | uVar2 << (-bVar1 & 0x1f);
    uVar4 = (ulonglong)(uVar2 >> (bVar1 & 0x1f)) << 0x20;
  }
  else {
    uVar3 = uVar2 >> (bVar1 & 0x1f);
    uVar4 = 0;
  }
  return uVar3 | uVar4;
}

