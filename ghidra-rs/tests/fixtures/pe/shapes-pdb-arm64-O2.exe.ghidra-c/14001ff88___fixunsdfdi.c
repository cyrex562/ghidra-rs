
ulong64 __fixunsdfdi(double param_1)

{
  ulong64 uVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar1 = 0;
  if ((-1 < (longlong)param_1) &&
     (uVar4 = (uint)((ulonglong)param_1 >> 0x20), uVar3 = uVar4 >> 0x14 & 0x7ff, 0x3fe < uVar3)) {
    if (0xffffffbf < uVar3 - 0x43f) {
      uVar2 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
      uVar4 = uVar4 >> 0x14;
      if (uVar3 < 0x433) {
        return uVar2 >> ((ulonglong)(0x33 - uVar4) & 0x3f);
      }
      return uVar2 << ((ulonglong)(uVar4 + 0xd) & 0x3f);
    }
    uVar1 = 0xffffffffffffffff;
  }
  return uVar1;
}

